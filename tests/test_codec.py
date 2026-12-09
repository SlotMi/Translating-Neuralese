import os
import numpy as np
import pytest
from nacp.codec import encode_packet, decode_packet
from nacp.replay import ReplayWindow
from nacp.constants import OP_INTENT


def test_roundtrip_and_replay():
    tx_key = os.urandom(32)
    sid, sess, salt = b"A" * 16, b"S" * 8, b"\x01\x02\x03\x04"
    v = np.random.default_rng(0).standard_normal(128).astype(np.float32)
    v /= np.linalg.norm(v)
    pkt = encode_packet(
        opcode=OP_INTENT,
        flags=0,
        sender_id=sid,
        session_id=sess,
        seq_no=1,
        sender_salt=salt,
        tx_key=tx_key,
        codebook_id=1,
        alignment_map_id=1,
        confidence=50000,
        vector=v,
    )
    rw = ReplayWindow()
    h, _f, vec = decode_packet(pkt, tx_key, rw)
    assert h.opcode == OP_INTENT and h.seq_no == 1
    assert np.allclose(v, vec, atol=0.02)
    with pytest.raises(ValueError, match="replay"):
        decode_packet(pkt, tx_key, rw)


def test_rejects_plaintext_flag():
    tx_key = os.urandom(32)
    v = np.zeros(128, dtype=np.float32)
    pkt = encode_packet(
        opcode=OP_INTENT,
        flags=0,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        seq_no=1,
        sender_salt=b"\x00" * 4,
        tx_key=tx_key,
        codebook_id=1,
        alignment_map_id=1,
        confidence=1000,
        vector=v,
    )
    # flags is big-endian uint16 at bytes 2..4; FLAG_ENCRYPTED (0x0002) is in byte 3
    pkt_bad = bytearray(pkt)
    pkt_bad[3] &= ~0x02
    with pytest.raises(ValueError, match="plaintext"):
        decode_packet(bytes(pkt_bad), tx_key)
