import os
from .constants import (
    MAC_SIZE,
    FLAG_TRACE_REQUIRED,
    FLAG_HAS_AUDIT_ENVELOPE,
    QUANT_INT8,
)
from .crypto import derive_tx_key, derive_audit_key
from .codec import encode_packet, decode_packet
from .replay import ReplayWindow
from .audit import encode_audit_record
from .trace import Codebook, project_to_trace


class Agent:
    def __init__(self, name: str, sender_id: bytes, srk: bytes, srk_audit: bytes, codebook: Codebook):
        assert len(sender_id) == 16
        self.name = name
        self.sender_id = sender_id
        self.srk = srk
        self.srk_audit = srk_audit
        self.codebook = codebook
        self.sender_salt = os.urandom(4)
        self._seq = 0
        self._audit_seq = 0
        self.replay = ReplayWindow()

    def build(
        self,
        *,
        peer_session_id: bytes,
        opcode: int,
        vector,
        confidence: float = 0.9,
        codebook_id: int = 1,
        alignment_map_id: int = 1,
        aux_data: bytes = b"",
        quant_scheme: int = QUANT_INT8,
        trace: dict | None = None,
    ):
        self._seq += 1
        tx_key = derive_tx_key(self.srk, self.sender_id, peer_session_id)
        flags = (FLAG_TRACE_REQUIRED | FLAG_HAS_AUDIT_ENVELOPE) if trace is not None else 0
        main = encode_packet(
            opcode=opcode,
            flags=flags,
            sender_id=self.sender_id,
            session_id=peer_session_id,
            seq_no=self._seq,
            sender_salt=self.sender_salt,
            tx_key=tx_key,
            codebook_id=codebook_id,
            alignment_map_id=alignment_map_id,
            confidence=int(round(confidence * 65535)),
            vector=vector,
            quant_scheme=quant_scheme,
            aux_data=aux_data,
        )
        audit = None
        if trace is not None:
            self._audit_seq += 1
            audit = encode_audit_record(
                audit_key=derive_audit_key(self.srk_audit),
                sender_id=self.sender_id,
                session_id=peer_session_id,
                seq_no=self._audit_seq,
                sender_salt=self.sender_salt,
                ref_session_id=peer_session_id,
                ref_seq_no=self._seq,
                main_packet_mac=main[-MAC_SIZE:],
                trace=trace,
            )
        return main, audit

    def receive(self, data: bytes, peer_id: bytes, session_id: bytes, expect_opcode: int | None = None):
        tx_key = derive_tx_key(self.srk, peer_id, session_id)
        header, fields, vec = decode_packet(data, tx_key, replay_window=self.replay)
        if expect_opcode is not None and header.opcode != expect_opcode:
            raise ValueError(f"unexpected opcode {header.opcode:#x}")
        return header, fields, vec

    def trace_from(self, fields: dict, vector) -> dict:
        return project_to_trace(fields, vector, self.codebook)
