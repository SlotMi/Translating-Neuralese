"""Phase 3 Benchmark: NACP (float16 / int8 / int4) vs JSON Text & Cross-Model Alignment."""

import json
import os
import time
import numpy as np

from nacp.constants import OP_PROPOSE, QUANT_INT8, QUANT_INT4, QUANT_FLOAT16
from nacp.codec import encode_packet, decode_packet
from nacp.crypto import derive_directional_key
from nacp.alignment import AlignmentMap
from nacp.trace import Codebook


def benchmark_wire_and_latency(dim: int = 256, n_iters: int = 1000):
    rng = np.random.default_rng(123)
    vec = rng.standard_normal(dim).astype(np.float32)
    vec /= np.linalg.norm(vec)

    srk = os.urandom(32)
    sender_id = b"A" * 16
    receiver_id = b"B" * 16
    session_id = os.urandom(8)
    salt = os.urandom(4)
    tx_key = derive_directional_key(srk, sender_id, receiver_id, session_id)

    # Equivalent natural-language / JSON agent message carrying a 256-d state/intent
    json_payload = {
        "protocol": "text-agent-json-v1",
        "sender": sender_id.hex(),
        "session": session_id.hex(),
        "seq": 1,
        "opcode": "PROPOSE",
        "confidence": 0.9142,
        "intent": "Propose route optimization for sector 7 with low-latency fallback",
        "embedding": [round(float(x), 5) for x in vec],
    }

    t0 = time.perf_counter()
    for _ in range(n_iters):
        jb = json.dumps(json_payload, separators=(",", ":")).encode("utf-8")
        _ = json.loads(jb.decode("utf-8"))
    json_us = (time.perf_counter() - t0) / n_iters * 1e6
    json_bytes = len(jb)
    est_json_tokens = json_bytes // 4  # standard ~4 chars/token heuristic

    print(f"=== NACP vs JSON Benchmark (dim={dim}, iters={n_iters}) ===")
    print(
        f"JSON (compact) : {json_bytes:5d} B | ~{est_json_tokens:4d} LLM tokens | "
        f"{json_us:7.1f} us/roundtrip"
    )

    for name, qscheme in [
        ("NACP float16", QUANT_FLOAT16),
        ("NACP int8   ", QUANT_INT8),
        ("NACP int4   ", QUANT_INT4),
    ]:
        t0 = time.perf_counter()
        pkt = b""
        vec_hat = vec
        for i in range(1, n_iters + 1):
            pkt = encode_packet(
                opcode=OP_PROPOSE,
                flags=0,
                sender_id=sender_id,
                session_id=session_id,
                seq_no=i,
                sender_salt=salt,
                tx_key=tx_key,
                codebook_id=1,
                alignment_map_id=1,
                confidence=59912,
                vector=vec,
                quant_scheme=qscheme,
            )
            _h, _f, vec_hat = decode_packet(pkt, tx_key)
        nacp_us = (time.perf_counter() - t0) / n_iters * 1e6
        cos = float(np.dot(vec, vec_hat) / (np.linalg.norm(vec) * np.linalg.norm(vec_hat)))
        l2_err = float(np.linalg.norm(vec - vec_hat))
        ratio = json_bytes / len(pkt)
        speedup = json_us / nacp_us
        print(
            f"{name}   : {len(pkt):5d} B ({ratio:4.1f}x smaller) | 0 text tokens | "
            f"{nacp_us:7.1f} us/roundtrip ({speedup:4.1f}x) | cos={cos:.6f} | L2_err={l2_err:.5f}"
        )


def benchmark_cross_model_alignment():
    rng = np.random.default_rng(99)
    d_crs = 256
    d_model_a = 384
    d_model_b = 768
    n_anchors = 512

    # Shared CRS anchor concepts
    crs_anchors = rng.standard_normal((n_anchors, d_crs)).astype(np.float32)
    crs_anchors /= np.linalg.norm(crs_anchors, axis=1, keepdims=True)

    # Heterogeneous model latent spaces (random invertible linear embeddings + noise)
    proj_a = rng.standard_normal((d_crs, d_model_a)).astype(np.float32) / np.sqrt(d_crs)
    proj_b = rng.standard_normal((d_crs, d_model_b)).astype(np.float32) / np.sqrt(d_crs)
    native_a = crs_anchors @ proj_a + 0.01 * rng.standard_normal((n_anchors, d_model_a)).astype(np.float32)
    native_b = crs_anchors @ proj_b + 0.01 * rng.standard_normal((n_anchors, d_model_b)).astype(np.float32)

    map_a = AlignmentMap.fit_procrustes(1, native_a, crs_anchors)
    map_b = AlignmentMap.fit_procrustes(2, native_b, crs_anchors)

    # Test unseen concept recovery
    labels = ["plan_route", "verify_sig", "abort_task", "delegate_tool", "sync_state"]
    cb = Codebook(labels, crs_anchors[:5], codebook_id=1, dim=d_crs)

    # Model A encodes concept 0 ('plan_route') in its native 384-d space
    h_a = native_a[0]
    v_crs = map_a.project(h_a)
    top = cb.top_k(v_crs, k=1)[0]
    cos_ab = float(np.dot(v_crs, map_b.project(native_b[0])))
    print("\n=== Cross-Model Alignment (384-d Model A <-> 768-d Model B -> 256-d CRS) ===")
    print(f"Top recovered concept : {top['label']} (score={top['weight']:.4f})")
    print(f"Cross-model alignment : cos(W_A h_A, W_B h_B) = {cos_ab:.4f}")


if __name__ == "__main__":
    benchmark_wire_and_latency()
    benchmark_cross_model_alignment()
