import os
import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nacp.constants import OP_PROPOSE, QUANT_INT4
from nacp.codec import encode_packet, decode_packet
from nacp.quantize import quantize_int4, dequantize_int4
from nacp.handshake import IdentityKeypair, HandshakeSession
from nacp.audit import seal_audit_record, unseal_audit_record
from nacp.manifest import create_signed_manifest, verify_and_load_manifest
from nacp.trace import Codebook
from nacp.alignment import AlignmentMap


def test_authenticated_handshake_and_directional_keys():
    ik_a = IdentityKeypair.generate()
    ik_b = IdentityKeypair.generate()
    sess_id = os.urandom(8)

    hs_a = HandshakeSession(ik_a, sess_id)
    hs_b = HandshakeSession(ik_b, sess_id)

    hello_a = hs_a.create_hello()
    hello_b = hs_b.create_hello()

    res_a = hs_a.complete(hello_b)
    res_b = hs_b.complete(hello_a)

    assert res_a["srk"] == res_b["srk"]
    assert res_a["tx_key"] == res_b["rx_key"]
    assert res_b["tx_key"] == res_a["rx_key"]
    assert res_a["tx_key"] != res_a["rx_key"]


def test_int4_quantize_and_packet_roundtrip():
    rng = np.random.default_rng(7)
    for dim in (128, 129):  # test both even and odd dims
        v = rng.standard_normal(dim).astype(np.float32)
        v /= np.linalg.norm(v)
        packed, s = quantize_int4(v)
        assert len(packed) == (dim + 1) // 2
        v_hat = dequantize_int4(packed, s, dim)
        err = float(np.linalg.norm(v - v_hat))
        bound = np.sqrt(dim) / 14.0 * s
        assert err <= bound + 1e-6

    v = rng.standard_normal(256).astype(np.float32)
    v /= np.linalg.norm(v)
    tx_key = os.urandom(32)
    pkt = encode_packet(
        opcode=OP_PROPOSE,
        flags=0,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        seq_no=1,
        sender_salt=b"\x01\x02\x03\x04",
        tx_key=tx_key,
        codebook_id=1,
        alignment_map_id=1,
        confidence=60000,
        vector=v,
        quant_scheme=QUANT_INT4,
    )
    _h, f, v_out = decode_packet(pkt, tx_key)
    assert f["quant_scheme"] == QUANT_INT4
    cos = float(np.dot(v, v_out) / (np.linalg.norm(v) * np.linalg.norm(v_out)))
    assert cos > 0.97


def test_asymmetric_sealed_audit_record():
    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    wrong_priv = x25519.X25519PrivateKey.generate()

    main_mac = os.urandom(16)
    sess = os.urandom(8)
    trace = {"intent": "delegate", "confidence": 0.95, "ref_seq_no": 3}

    sealed = seal_audit_record(
        auditor_pub_bytes=auditor_pub,
        sender_id=b"A" * 16,
        session_id=sess,
        seq_no=1,
        sender_salt=b"\x00\x01\x02\x03",
        ref_session_id=sess,
        ref_seq_no=3,
        main_packet_mac=main_mac,
        trace=trace,
    )
    _h, out = unseal_audit_record(auditor_priv=auditor_priv, data=sealed)
    assert out["main_mac"] == main_mac
    assert out["ref_seq_no"] == 3
    assert out["trace"] == trace

    with pytest.raises(Exception):
        unseal_audit_record(auditor_priv=wrong_priv, data=sealed)


def test_signed_codebook_manifest():
    pub_ik = IdentityKeypair.generate()
    cb = Codebook(["alpha", "beta"], np.eye(2, 16, dtype=np.float32), codebook_id=7, dim=16)
    manifest = create_signed_manifest(cb, pub_ik)
    loaded = verify_and_load_manifest(manifest)
    assert loaded.codebook_id == 7
    assert loaded.labels == ["alpha", "beta"]
    assert np.allclose(loaded.vectors, cb.vectors)

    tampered = bytearray(manifest)
    tampered[-1] ^= 0xFF
    with pytest.raises(Exception):
        verify_and_load_manifest(bytes(tampered))


def test_cross_model_alignment_procrustes():
    rng = np.random.default_rng(11)
    crs = rng.standard_normal((64, 32)).astype(np.float32)
    crs /= np.linalg.norm(crs, axis=1, keepdims=True)
    proj = rng.standard_normal((32, 48)).astype(np.float32) / np.sqrt(32)
    native = crs @ proj
    amap = AlignmentMap.fit_procrustes(1, native, crs)
    recovered = amap.project(native[0])
    assert float(np.dot(recovered, crs[0])) > 0.99
