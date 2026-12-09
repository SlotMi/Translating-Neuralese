import numpy as np


class AlignmentMap:
    """Projects heterogeneous model hidden states (R^{d_native}) into CRS (S^{d_crs-1})."""

    def __init__(self, map_id: int, matrix: np.ndarray):
        self.map_id = map_id
        self.matrix = np.asarray(matrix, dtype=np.float32)  # shape: (d_crs, d_native)

    @classmethod
    def fit_procrustes(
        cls, map_id: int, native_anchors: np.ndarray, crs_anchors: np.ndarray
    ) -> "AlignmentMap":
        """Fit linear/orthogonal alignment W: native_anchors (N, d_native) -> crs_anchors (N, d_crs)."""
        # Solve min_W || native_anchors @ W^T - crs_anchors ||_F via SVD/least-squares
        w_t, *_ = np.linalg.lstsq(native_anchors, crs_anchors, rcond=None)
        return cls(map_id=map_id, matrix=w_t.T.astype(np.float32))

    def project(self, h: np.ndarray) -> np.ndarray:
        h = np.asarray(h, dtype=np.float32).ravel()
        v = self.matrix @ h
        norm = float(np.linalg.norm(v))
        if norm > 0.0:
            v = v / norm
        return v
