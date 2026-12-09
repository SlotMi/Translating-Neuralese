import os
import numpy as np
from .agent import Agent
from .trace import Codebook
from .audit import decode_audit_record
from .crypto import derive_audit_key
from .constants import OP_INTENT


def main():
    labels = ["navigate", "query", "propose", "accept", "reject"]
    vectors = np.eye(5, 128, dtype=np.float32)
    codebook = Codebook(labels, vectors, codebook_id=1, dim=128)

    srk = os.urandom(32)
    srk_audit = os.urandom(32)

    alice = Agent("Alice", b"A" * 16, srk, srk_audit, codebook)
    bob = Agent("Bob", b"B" * 16, srk, srk_audit, codebook)
    session_id = os.urandom(8)

    rng = np.random.default_rng(7)
    v = rng.standard_normal(128).astype(np.float32)
    v[0] += 3.0  # align strongly with 'navigate'
    v /= np.linalg.norm(v)

    trace = {
        "intent": "navigate to target waypoint 42",
        "top_concepts": [{"label": "navigate", "weight": 0.91}],
        "confidence": 0.87,
        "ref_seq_no": 1,
    }

    main_pkt, audit_pkt = alice.build(
        peer_session_id=session_id,
        opcode=OP_INTENT,
        vector=v,
        confidence=0.87,
        trace=trace,
    )

    print(
        f"Main wire size : {len(main_pkt)} B "
        f"(56 header + {len(main_pkt) - 56 - 16} ct + 16 mac)"
    )
    print(f"Audit wire size: {len(audit_pkt)} B")

    header, fields, vec = bob.receive(main_pkt, alice.sender_id, session_id)
    cos = float(np.dot(v, vec) / (np.linalg.norm(v) * np.linalg.norm(vec)))
    print(
        f"Bob  : opcode={header.opcode:#x} seq={header.seq_no} "
        f"conf={fields['confidence'] / 65535:.2f} cos={cos:.5f}"
    )

    _ah, tr = decode_audit_record(
        audit_key=derive_audit_key(srk_audit), data=audit_pkt
    )
    print(
        f"Auditor: intent={tr['trace']['intent']!r} ref_seq={tr['ref_seq_no']} "
        f"binding_ok={tr['main_mac'] == main_pkt[-16:]}"
    )

    proj = bob.trace_from(fields, vec)
    print(f"Auditor (codebook-only path): top={proj['top_concepts'][0]}")


if __name__ == "__main__":
    main()
