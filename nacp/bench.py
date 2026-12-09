"""Enterprise Multi-Agent Workflow Benchmark CLI (`python -m nacp.bench`)."""

import argparse
import json
import os
import time
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .adapters import NACPBridge
from .audit import unseal_audit_record
from .constants import OP_INTENT, OP_PROPOSE, OP_TOOL_CALL, OP_ACCEPT, QUANT_INT8, QUANT_INT4, QUANT_FLOAT16
from .embedder import OfflineHashEmbedder
from .handshake import IdentityKeypair
from .trace import Codebook

QUANT_MAP = {
    "int8": QUANT_INT8,
    "int4": QUANT_INT4,
    "float16": QUANT_FLOAT16,
}


def run_workflow_bench(
    workflow: str = "multi-agent-rag",
    turns: int = 10,
    dim: int = 256,
    quant: str = "int8",
    iters: int = 50,
    token_price_per_1m: float = 2.50,
) -> dict:
    qscheme = QUANT_MAP[quant]
    emb = OfflineHashEmbedder(dim=dim)
    labels = ["retrieve", "synthesize", "verify", "tool_call", "accept"]
    basis = np.stack([emb.embed(lbl) for lbl in labels])
    cb = Codebook(labels, basis, codebook_id=1, dim=dim)

    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    turn_specs = [
        (OP_INTENT, "Retrieve relevant policy documents and embeddings for query"),
        (OP_TOOL_CALL, "Execute vector index search across 3 shards"),
        (OP_PROPOSE, "Synthesize candidate answer with confidence score"),
        (OP_PROPOSE, "Cross-check factual grounding and citation bounds"),
        (OP_ACCEPT, "Approve final response and emit audit trace"),
    ]
    workflow_turns = [turn_specs[i % len(turn_specs)] for i in range(turns)]
    vectors = [emb.embed(txt) for _op, txt in workflow_turns]

    # 1. Measure JSON baseline
    json_msgs = [
        {
            "workflow": workflow,
            "turn": i + 1,
            "opcode": int(op),
            "intent": txt,
            "confidence": 0.94,
            "embedding": [round(float(x), 5) for x in vectors[i]],
        }
        for i, (op, txt) in enumerate(workflow_turns)
    ]

    t0 = time.perf_counter()
    json_bytes_total = 0
    for _ in range(iters):
        json_bytes_total = 0
        for m in json_msgs:
            raw = json.dumps(m, separators=(",", ":")).encode("utf-8")
            json_bytes_total += len(raw)
            _ = json.loads(raw.decode("utf-8"))
    json_ms = (time.perf_counter() - t0) / iters * 1000.0
    json_tokens_total = json_bytes_total // 4

    # 2. Measure NACP + Glass-Box Audit (session handshake established once)
    sess = os.urandom(8)
    alice = NACPBridge(IdentityKeypair.generate(), sess, cb, auditor_pub)
    bob = NACPBridge(IdentityKeypair.generate(), sess, cb, auditor_pub)
    alice.connect(bob.create_hello())
    bob.connect(alice.create_hello())

    t0 = time.perf_counter()
    nacp_bytes_total = 0
    audit_bytes_total = 0
    cos_scores = []
    traced_ok = 0

    for _ in range(iters):
        nacp_bytes_total = 0
        audit_bytes_total = 0
        cos_scores = []
        traced_ok = 0

        for idx, ((op, txt), vec) in enumerate(zip(workflow_turns, vectors)):
            sender, receiver = (alice, bob) if idx % 2 == 0 else (bob, alice)
            pkt, audit_pkt = sender.send_vector(
                vec, opcode=op, quant_scheme=qscheme, intent_summary=txt
            )
            recv = receiver.receive(pkt)
            _ah, unsealed = unseal_audit_record(auditor_priv=auditor_priv, data=audit_pkt)

            nacp_bytes_total += len(pkt)
            audit_bytes_total += len(audit_pkt)
            v_hat = recv["vector"]
            cos_scores.append(
                float(np.dot(vec, v_hat) / (np.linalg.norm(vec) * np.linalg.norm(v_hat)))
            )
            if unsealed["main_mac"] == pkt[-16:]:
                traced_ok += 1

    nacp_ms = (time.perf_counter() - t0) / iters * 1000.0
    est_cost_1k_runs_json = (json_tokens_total * 1000 / 1_000_000) * token_price_per_1m

    return {
        "workflow": workflow,
        "turns": turns,
        "dim": dim,
        "quant": quant,
        "json_bytes": json_bytes_total,
        "json_tokens": json_tokens_total,
        "json_ms": json_ms,
        "nacp_bytes": nacp_bytes_total,
        "audit_bytes": audit_bytes_total,
        "nacp_ms": nacp_ms,
        "wire_ratio": json_bytes_total / nacp_bytes_total,
        "speedup": json_ms / nacp_ms,
        "mean_cos": float(np.mean(cos_scores)),
        "audit_pct": 100.0 * traced_ok / turns,
        "est_json_cost_per_1k_runs_usd": est_cost_1k_runs_json,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="NACP Multi-Agent Workflow Benchmark")
    parser.add_argument("--workflow", default="multi-agent-rag")
    parser.add_argument("--turns", type=int, default=10)
    parser.add_argument("--dim", type=int, default=256)
    parser.add_argument("--quant", choices=["int8", "int4", "float16"], default="int8")
    parser.add_argument("--iters", type=int, default=50)
    args = parser.parse_args(argv)

    res = run_workflow_bench(
        workflow=args.workflow,
        turns=args.turns,
        dim=args.dim,
        quant=args.quant,
        iters=args.iters,
    )
    print(
        f"nacp bench --workflow {res['workflow']} --turns {res['turns']} "
        f"--dim {res['dim']} --quant {res['quant']}"
    )
    print(
        f"-> Text Tokens: -100% ({res['json_tokens']:,} -> 0) | "
        f"Wire: {res['wire_ratio']:.1f}x smaller ({res['json_bytes']:,} B -> {res['nacp_bytes']:,} B) | "
        f"Latency: {res['speedup']:.1f}x faster ({res['json_ms']:.2f} ms -> {res['nacp_ms']:.2f} ms) | "
        f"Cosine: {res['mean_cos']:.5f} | Audit: {res['audit_pct']:.0f}% traced"
    )
    print(
        f"   Est. JSON token cost @ $2.50/1M tokens: "
        f"${res['est_json_cost_per_1k_runs_usd']:.2f} per 1,000 runs -> $0.00 wire text cost in NACP"
    )


if __name__ == "__main__":
    main()
