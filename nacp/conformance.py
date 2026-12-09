"""Conformance CLI: runs deterministic pass/fail checks against tests/vectors.json."""

import json
import sys
from pathlib import Path
import numpy as np

from .constants import PROTOCOL_VERSION, OP_INTENT
from .header import Header
from .quantize import quantize_int8, dequantize_int8
from .codec import encode_packet, decode_packet
from .replay import ReplayWindow


def run_conformance(vectors_path: Path | None = None) -> tuple[bool, list[str]]:
    path = vectors_path or (Path(__file__).resolve().parent.parent / "tests" / "vectors.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    results: list[str] = []
    all_ok = True

    # 1. Header 56-byte big-endian conformance
    hv = data["header_vector"]
    inp = hv["input"]
    h = Header(
        version=inp["version"],
        opcode=inp["opcode"],
        flags=inp["flags"],
        sender_id=bytes.fromhex(inp["sender_id_hex"]),
        session_id=bytes.fromhex(inp["session_id_hex"]),
        seq_no=inp["seq_no"],
        nonce=bytes.fromhex(inp["nonce_hex"]),
        payload_len=inp["payload_len"],
        reserved=bytes.fromhex(inp["reserved_hex"]),
    )
    packed = h.pack()
    ok_hdr = len(packed) == 56 and packed.hex() == hv["expected_hex"] and Header.unpack(packed) == h
    all_ok &= ok_hdr
    results.append(f"[{'PASS' if ok_hdr else 'FAIL'}] header_56b_vector")

    # 2. int8 quantization error bound
    qv = data["quant_int8_vector"]
    rng = np.random.default_rng(qv["input_seed"])
    v = rng.standard_normal(qv["input_dim"]).astype(np.float32)
    v /= np.linalg.norm(v)
    q, s = quantize_int8(v)
    v_hat = dequantize_int8(q, s)
    err = float(np.linalg.norm(v - v_hat))
    bound = float(np.sqrt(len(v)) / 254.0 * s)
    cos = float(np.dot(v, v_hat) / (np.linalg.norm(v) * np.linalg.norm(v_hat)))
    ok_q = (err <= bound + 1e-6) and (cos > 0.998)
    all_ok &= ok_q
    results.append(f"[{'PASS' if ok_q else 'FAIL'}] quant_int8_bound (err={err:.5f} <= {bound:.5f}, cos={cos:.6f})")

    # 3. AEAD + Replay rejection
    tx_key = b"\x11" * 32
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
        confidence=60000,
        vector=v,
    )
    rw = ReplayWindow()
    hdr, _f, _vec = decode_packet(pkt, tx_key, rw)
    replay_rejected = False
    try:
        decode_packet(pkt, tx_key, rw)
    except ValueError:
        replay_rejected = True
    ok_sec = hdr.version == PROTOCOL_VERSION and replay_rejected
    all_ok &= ok_sec
    results.append(f"[{'PASS' if ok_sec else 'FAIL'}] aead_and_replay_rejection")

    return all_ok, results


def main() -> int:
    ok, lines = run_conformance()
    for line in lines:
        print(line)
    print(f"CONFORMANCE: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
