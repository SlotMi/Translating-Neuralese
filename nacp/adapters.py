"""Plug-and-play NACP adapters for MCP, A2A, and multi-agent frameworks."""

import cbor2
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .constants import (
    OP_INTENT,
    OP_PROPOSE,
    OP_TOOL_CALL,
    OP_ACCEPT,
    QUANT_INT8,
    MAC_SIZE,
    FLAG_TRACE_REQUIRED,
    FLAG_HAS_AUDIT_ENVELOPE,
)
from .codec import encode_packet, decode_packet
from .handshake import IdentityKeypair, HandshakeSession
from .replay import ReplayWindow
from .audit import seal_audit_record
from .trace import Codebook, project_to_trace


class NACPBridge:
    """Two-line NACP wrapper for any agent framework (LangGraph, AutoGen, custom)."""

    def __init__(
        self,
        identity: IdentityKeypair,
        session_id: bytes,
        codebook: Codebook,
        auditor_pub_bytes: bytes | None = None,
    ):
        self.identity = identity
        self.session_id = session_id
        self.codebook = codebook
        self.auditor_pub_bytes = auditor_pub_bytes
        self.handshake = HandshakeSession(identity, session_id)
        self.replay = ReplayWindow()
        self._keys: dict | None = None
        self._seq = 0

    def create_hello(self):
        return self.handshake.create_hello()

    def connect(self, peer_hello) -> None:
        self._keys = self.handshake.complete(peer_hello)

    def send_vector(
        self,
        vector: np.ndarray,
        *,
        opcode: int = OP_INTENT,
        confidence: float = 0.95,
        quant_scheme: int = QUANT_INT8,
        aux_obj: dict | None = None,
        intent_summary: str | None = None,
    ) -> tuple[bytes, bytes | None]:
        if self._keys is None:
            raise RuntimeError("Call connect(peer_hello) before sending packets")
        self._seq += 1
        aux_data = cbor2.dumps(aux_obj, canonical=True) if aux_obj is not None else b""
        flags = (
            (FLAG_TRACE_REQUIRED | FLAG_HAS_AUDIT_ENVELOPE)
            if self.auditor_pub_bytes
            else 0
        )
        pkt = encode_packet(
            opcode=opcode,
            flags=flags,
            sender_id=self.identity.sender_id,
            session_id=self.session_id,
            seq_no=self._seq,
            sender_salt=self._keys["tx_salt"],
            tx_key=self._keys["tx_key"],
            codebook_id=self.codebook.codebook_id,
            alignment_map_id=1,
            confidence=int(round(confidence * 65535)),
            vector=vector,
            quant_scheme=quant_scheme,
            aux_data=aux_data,
        )
        audit_pkt = None
        if self.auditor_pub_bytes:
            trace = {
                "intent": intent_summary or "latent-vector-message",
                "top_concepts": self.codebook.top_k(vector, k=3),
                "confidence": confidence,
                "ref_seq_no": self._seq,
            }
            audit_pkt = seal_audit_record(
                auditor_pub_bytes=self.auditor_pub_bytes,
                sender_id=self.identity.sender_id,
                session_id=self.session_id,
                seq_no=self._seq,
                sender_salt=self._keys["tx_salt"],
                ref_session_id=self.session_id,
                ref_seq_no=self._seq,
                main_packet_mac=pkt[-MAC_SIZE:],
                trace=trace,
            )
        return pkt, audit_pkt

    def receive(self, pkt: bytes) -> dict:
        if self._keys is None:
            raise RuntimeError("Call connect(peer_hello) before receiving packets")
        hdr, fields, vec = decode_packet(pkt, self._keys["rx_key"], self.replay)
        aux_obj = cbor2.loads(fields["aux_data"]) if fields["aux_data"] else None
        trace = project_to_trace(fields, vec, self.codebook)
        return {
            "opcode": hdr.opcode,
            "seq_no": hdr.seq_no,
            "confidence": fields["confidence"] / 65535.0,
            "vector": vec,
            "aux": aux_obj,
            "trace": trace,
        }


class MCPToolBridge:
    """Encodes/decodes MCP-style tool calls over NACP OP_TOOL_CALL."""

    def __init__(self, bridge: NACPBridge):
        self.bridge = bridge

    def encode_tool_call(
        self, tool_name: str, arguments: dict, intent_vector: np.ndarray, confidence: float = 0.98
    ) -> tuple[bytes, bytes | None]:
        return self.bridge.send_vector(
            intent_vector,
            opcode=OP_TOOL_CALL,
            confidence=confidence,
            aux_obj={"mcp_tool": tool_name, "args": arguments},
            intent_summary=f"MCP tool_call: {tool_name}",
        )

    def decode_tool_call(self, pkt: bytes) -> dict:
        msg = self.bridge.receive(pkt)
        if msg["opcode"] != OP_TOOL_CALL:
            raise ValueError(f"Expected OP_TOOL_CALL, got {msg['opcode']:#x}")
        return msg


class A2AMessageBridge:
    """Encodes/decodes Agent-to-Agent (A2A) task proposals and acceptances over NACP."""

    def __init__(self, bridge: NACPBridge):
        self.bridge = bridge

    def propose_task(
        self, task_id: str, state_vector: np.ndarray, confidence: float = 0.92, summary: str = ""
    ) -> tuple[bytes, bytes | None]:
        return self.bridge.send_vector(
            state_vector,
            opcode=OP_PROPOSE,
            confidence=confidence,
            aux_obj={"a2a_task_id": task_id},
            intent_summary=summary or f"A2A propose task {task_id}",
        )

    def accept_task(
        self, task_id: str, ref_seq_no: int, state_vector: np.ndarray, confidence: float = 0.99
    ) -> tuple[bytes, bytes | None]:
        return self.bridge.send_vector(
            state_vector,
            opcode=OP_ACCEPT,
            confidence=confidence,
            aux_obj={"a2a_task_id": task_id, "ref_seq_no": ref_seq_no},
            intent_summary=f"A2A accept task {task_id} (ref_seq={ref_seq_no})",
        )
