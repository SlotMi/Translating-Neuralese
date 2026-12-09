import json
import os
import struct
import numpy as np
import pytest

from nacp.constants import (
    HEADER_SIZE,
    MAX_PAYLOAD_LEN,
    OP_INTENT,
    OP_TOOL_CALL,
    FLAG_TRACE_REQUIRED,
    FLAG_HAS_AUDIT_ENVELOPE,
)
from nacp.codec import encode_packet, decode_packet
from nacp.conformance import run_conformance
from nacp.header import Header
from nacp.kms import LocalKeyProvider
from nacp.otel import SpanExporter
from nacp.policy import enforce_packet_policy
from nacp.replay import ReplayWindow
from nacp.transport import encode_ws_binary_frame, decode_ws_binary_frame


def test_adversarial_header_every_byte_bitflip_rejected():
    tx_key = os.urandom(32)
    v = np.ones(64, dtype=np.float32) / 8.0
    pkt = encode_packet(
        opcode=OP_INTENT,
        flags=0,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        seq_no=1,
        sender_salt=b"\x01\x02\x03\x04",
        tx_key=tx_key,
        codebook_id=1,
        alignment_map_id=1,
        confidence=50000,
        vector=v,
    )
    # Flipping ANY byte in the 56-byte header (or 16-byte MAC) MUST be rejected
    for idx in range(HEADER_SIZE):
        tampered = bytearray(pkt)
        tampered[idx] ^= 0x01
        with pytest.raises(Exception):
            decode_packet(bytes(tampered), tx_key, ReplayWindow())


def test_adversarial_oversized_payload_dos_rejected():
    tx_key = os.urandom(32)
    h = Header(
        version=1,
        opcode=OP_INTENT,
        flags=0x0002,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        seq_no=1,
        nonce=b"\x00" * 12,
        payload_len=MAX_PAYLOAD_LEN + 1,
    )
    fake_pkt = h.pack() + b"\x00" * 32
    with pytest.raises(ValueError, match="64 KiB"):
        decode_packet(fake_pkt, tx_key, ReplayWindow())


def test_adversarial_out_of_order_replay_rejected():
    tx_key = os.urandom(32)
    v = np.ones(64, dtype=np.float32) / 8.0
    kwargs = dict(
        opcode=OP_INTENT,
        flags=0,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        sender_salt=b"\x01\x02\x03\x04",
        tx_key=tx_key,
        codebook_id=1,
        alignment_map_id=1,
        confidence=50000,
        vector=v,
    )
    p1 = encode_packet(seq_no=1, **kwargs)
    p2 = encode_packet(seq_no=2, **kwargs)
    rw = ReplayWindow()
    decode_packet(p2, tx_key, rw)
    with pytest.raises(ValueError, match="replay"):
        decode_packet(p1, tx_key, rw)


def test_websocket_binary_frame_roundtrip_and_masked():
    payload = b"\x01\x02\x03\x04" * 20
    frame = encode_ws_binary_frame(payload)
    assert decode_ws_binary_frame(frame) == payload

    # Test masked client frame
    mask = b"\xAA\xBB\xCC\xDD"
    masked_body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    masked_frame = struct.pack(">BB", 0x82, 0x80 | len(payload)) + mask + masked_body
    assert decode_ws_binary_frame(masked_frame) == payload


def test_otel_policy_kms_and_conformance():
    # OTel
    exporter = SpanExporter()
    with exporter.start_span("nacp.encode", opcode="INTENT"):
        pass
    otlp = json.loads(exporter.export_json())
    assert otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"] == "nacp.encode"

    # Policy
    with pytest.raises(PermissionError):
        enforce_packet_policy(0x0002, OP_TOOL_CALL, 0.99)
    enforce_packet_policy(0x0002 | FLAG_TRACE_REQUIRED | FLAG_HAS_AUDIT_ENVELOPE, OP_TOOL_CALL, 0.99)

    # KMS
    kms = LocalKeyProvider()
    kms.put_secret("srk-1", b"\x22" * 32)
    assert kms.get_secret("srk-1") == b"\x22" * 32

    # Conformance
    ok, _lines = run_conformance()
    assert ok is True
