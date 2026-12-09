import os
import numpy as np
from nacp.agent import Agent
from nacp.trace import Codebook
from nacp.audit import decode_audit_record
from nacp.crypto import derive_audit_key
from nacp.constants import OP_INTENT


def test_dual_channel_audit_binding():
    cb = Codebook(["navigate"], np.eye(1, 128, dtype=np.float32), 1, 128)
    srk, srk_a = os.urandom(32), os.urandom(32)
    a = Agent("A", b"A" * 16, srk, srk_a, cb)
    sess = os.urandom(8)
    v = np.random.default_rng(1).standard_normal(128).astype(np.float32)
    v /= np.linalg.norm(v)
    trace = {
        "intent": "nav",
        "top_concepts": [{"label": "navigate", "weight": 0.9}],
        "confidence": 0.9,
        "ref_seq_no": 1,
    }
    main, audit = a.build(
        peer_session_id=sess,
        opcode=OP_INTENT,
        vector=v,
        confidence=0.9,
        trace=trace,
    )
    _h, tr = decode_audit_record(audit_key=derive_audit_key(srk_a), data=audit)
    assert tr["main_mac"] == main[-16:]
    assert tr["trace"]["intent"] == "nav"
    assert tr["ref_seq_no"] == 1
