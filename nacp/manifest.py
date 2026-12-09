import base64
import cbor2
import numpy as np
from .handshake import IdentityKeypair
from .trace import Codebook


def create_signed_manifest(codebook: Codebook, publisher_ik: IdentityKeypair) -> bytes:
    """Create a deterministic, Ed25519-signed CBOR Codebook Manifest."""
    body = {
        "codebook_id": codebook.codebook_id,
        "dim": codebook.dim,
        "labels": codebook.labels,
        "vectors_b64": base64.b64encode(
            codebook.vectors.astype(np.float32).tobytes()
        ).decode("ascii"),
        "publisher_ik_pub": publisher_ik.public_bytes,
    }
    body_bytes = cbor2.dumps(body, canonical=True)
    sig = publisher_ik.sign(body_bytes)
    envelope = {"body": body_bytes, "signature": sig}
    return cbor2.dumps(envelope, canonical=True)


def verify_and_load_manifest(manifest_bytes: bytes) -> Codebook:
    """Verify Ed25519 signature and reconstruct Codebook."""
    envelope = cbor2.loads(manifest_bytes)
    body_bytes = envelope["body"]
    sig = envelope["signature"]
    body = cbor2.loads(body_bytes)
    IdentityKeypair.verify(body["publisher_ik_pub"], sig, body_bytes)

    raw = base64.b64decode(body["vectors_b64"])
    vectors = np.frombuffer(raw, dtype=np.float32).reshape(
        len(body["labels"]), body["dim"]
    )
    return Codebook(
        labels=body["labels"],
        vectors=vectors,
        codebook_id=body["codebook_id"],
        dim=body["dim"],
    )
