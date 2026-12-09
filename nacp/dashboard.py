"""Live Split-Panel Terminal Audit Dashboard for NACP (Wire vs. Glass-Box Auditor)."""

import os
import time
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .adapters import NACPBridge, MCPToolBridge, A2AMessageBridge
from .audit import unseal_audit_record
from .cli import OPCODE_NAMES
from .constants import OP_INTENT, OP_QUERY, QUANT_INT8, QUANT_INT4
from .embedder import OfflineHashEmbedder
from .handshake import IdentityKeypair
from .header import Header
from .trace import Codebook


def render_exchange_panel(
    step_num: int, sender_name: str, receiver_name: str, pkt: bytes, unsealed: dict
) -> str:
    hdr = Header.unpack(pkt[:56])
    op_name = OPCODE_NAMES.get(hdr.opcode, f"{hdr.opcode:#x}")
    ct_hex = pkt[56:-16].hex()[:36] + "..."
    mac_hex = pkt[-16:].hex()[:16] + "..."
    trace = unsealed["trace"]
    top_str = ", ".join(
        f"{c['label']}({c['weight']:.2f})" for c in trace.get("top_concepts", [])[:2]
    )
    mac_ok = unsealed["main_mac"] == pkt[-16:]

    sep = "=" * 96
    lines = [
        sep,
        f"[Exchange #{step_num}] {sender_name} ---> {receiver_name} | Opcode: {op_name} | Seq: {hdr.seq_no}",
        "-" * 96,
        f"  ON THE WIRE (Opaque AEAD)          |  GLASS-BOX AUDITOR (K_audit Unsealed)",
        f"  Size   : {len(pkt):4d} B (0 text tokens)   |  Intent  : {trace.get('intent', '')[:42]}",
        f"  Cipher : {ct_hex:<27} |  Concepts: {top_str[:42]}",
        f"  MAC    : {mac_hex:<27} |  Conf/MAC: {trace.get('confidence', 0):.2f} | MAC_OK={mac_ok}",
        sep,
    ]
    return "\n".join(lines)


def run_live_dashboard(delay_sec: float = 0.25) -> None:
    embedder = OfflineHashEmbedder(dim=128)
    concepts = {
        "route_opt": "optimize network routing latency",
        "security_chk": "verify cryptographic signature audit",
        "tool_exec": "execute database query tool",
        "task_accept": "accept proposal and confirm",
    }
    labels = list(concepts.keys())
    basis = np.stack([embedder.embed(concepts[k]) for k in labels])
    codebook = Codebook(labels, basis, codebook_id=1, dim=128)

    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    sess = os.urandom(8)
    alice = NACPBridge(IdentityKeypair.generate(), sess, codebook, auditor_pub)
    bob = NACPBridge(IdentityKeypair.generate(), sess, codebook, auditor_pub)
    alice.connect(bob.create_hello())
    bob.connect(alice.create_hello())

    alice_a2a = A2AMessageBridge(alice)
    alice_mcp = MCPToolBridge(alice)
    bob_a2a = A2AMessageBridge(bob)

    exchanges = [
        (
            "Alice",
            "Bob",
            alice.send_vector(
                embedder.embed("optimize network routing latency"),
                opcode=OP_INTENT,
                quant_scheme=QUANT_INT8,
                intent_summary="Declare route optimization intent",
            ),
            bob,
        ),
        (
            "Alice",
            "Bob",
            alice_a2a.propose_task(
                "task-42",
                embedder.embed("verify cryptographic signature audit"),
                summary="Propose security verification task-42",
            ),
            bob,
        ),
        (
            "Alice",
            "Bob",
            alice_mcp.encode_tool_call(
                "query_telemetry",
                {"sector": 7},
                embedder.embed("execute database query tool"),
            ),
            bob,
        ),
        (
            "Bob",
            "Alice",
            bob_a2a.accept_task(
                "task-42",
                2,
                embedder.embed("accept proposal and confirm"),
            ),
            alice,
        ),
    ]

    print("\nNACP LIVE SPLIT-SCREEN AUDIT DASHBOARD (Wire vs. Glass-Box Auditor)\n")
    for idx, (src, dst, (pkt, audit_pkt), receiver) in enumerate(exchanges, start=1):
        receiver.receive(pkt)
        _ah, unsealed = unseal_audit_record(auditor_priv=auditor_priv, data=audit_pkt)
        print(render_exchange_panel(idx, src, dst, pkt, unsealed))
        if delay_sec > 0:
            time.sleep(delay_sec)


if __name__ == "__main__":
    run_live_dashboard()
