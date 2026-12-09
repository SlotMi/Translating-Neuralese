"""Real-text to NACP demo using pluggable embedders (offline, OpenAI, or Ollama)."""

import argparse
import os
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nacp.adapters import NACPBridge
from nacp.audit import unseal_audit_record
from nacp.constants import OP_INTENT, OP_PROPOSE, QUANT_INT8
from nacp.embedder import get_embedder
from nacp.handshake import IdentityKeypair
from nacp.trace import Codebook


CONCEPT_PROMPTS = {
    "route_optimization": "optimize network routing path and reduce latency",
    "security_audit": "verify cryptographic signature and audit trail",
    "tool_execution": "invoke external database query or tool call",
    "state_sync": "synchronize incremental memory state delta",
}


def main():
    parser = argparse.ArgumentParser(description="NACP Real-Text Embedding Demo")
    parser.add_argument(
        "--provider",
        choices=["offline", "openai", "ollama"],
        default="offline",
        help="Embedding provider (default: offline, zero downloads/keys)",
    )
    parser.add_argument("--dim", type=int, default=256)
    args = parser.parse_args()

    embedder = get_embedder(args.provider, dim=args.dim)
    labels = list(CONCEPT_PROMPTS.keys())
    basis = np.stack([embedder.embed(CONCEPT_PROMPTS[k]) for k in labels])
    codebook = Codebook(labels, basis, codebook_id=10, dim=args.dim)

    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    session_id = os.urandom(8)
    alice = NACPBridge(IdentityKeypair.generate(), session_id, codebook, auditor_pub)
    bob = NACPBridge(IdentityKeypair.generate(), session_id, codebook, auditor_pub)
    alice.connect(bob.create_hello())
    bob.connect(alice.create_hello())

    prompts = [
        (OP_INTENT, "Please optimize the routing path to minimize packet latency"),
        (OP_PROPOSE, "Verify the cryptographic signature before syncing state"),
    ]

    print(f"=== NACP Embedding Demo (provider={args.provider}, dim={args.dim}) ===")
    for op, text in prompts:
        vec = embedder.embed(text)
        pkt, audit_pkt = alice.send_vector(
            vec, opcode=op, quant_scheme=QUANT_INT8, intent_summary=text
        )
        recv = bob.receive(pkt)
        _ah, unsealed = unseal_audit_record(auditor_priv=auditor_priv, data=audit_pkt)
        top = recv["trace"]["top_concepts"][0]
        print(f"\nInput text   : {text!r}")
        print(f"Wire packet  : {len(pkt)} B (0 text tokens)")
        print(f"Bob decoded  : top_concept={top['label']} (weight={top['weight']:.3f})")
        print(f"Auditor trace: intent={unsealed['trace']['intent']!r} | mac_ok={unsealed['main_mac'] == pkt[-16:]}")


if __name__ == "__main__":
    main()
