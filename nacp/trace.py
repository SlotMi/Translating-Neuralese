import numpy as np


class Codebook:
    def __init__(self, labels, vectors, codebook_id: int, dim: int):
        self.labels = list(labels)
        self.vectors = np.asarray(vectors, dtype=np.float32)
        self.codebook_id = codebook_id
        self.dim = dim
        assert self.vectors.shape == (len(labels), dim)
        n = np.linalg.norm(self.vectors, axis=1, keepdims=True)
        n[n == 0] = 1.0
        self.vectors = self.vectors / n

    def top_k(self, v, k: int = 5):
        v = np.asarray(v, dtype=np.float32)
        nv = np.linalg.norm(v)
        if nv > 0:
            v = v / nv
        sims = self.vectors @ v
        idx = np.argsort(-sims)[:k]
        return [{"label": self.labels[i], "weight": float(sims[i])} for i in idx]


def project_to_trace(fields: dict, vector, codebook: Codebook) -> dict:
    """Glass-box projection using the shared codebook (spec §6.1)."""
    return {
        "codebook_id": fields["codebook_id"],
        "alignment_map_id": fields["alignment_map_id"],
        "confidence": fields["confidence"] / 65535.0,
        "top_concepts": codebook.top_k(vector, k=5),
    }
