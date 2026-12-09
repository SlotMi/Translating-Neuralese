"""Pluggable embedding providers for NACP (Offline, OpenAI API, or local Ollama)."""

import hashlib
import json
import os
import urllib.request
from abc import ABC, abstractmethod
import numpy as np


class BaseEmbedder(ABC):
    def __init__(self, dim: int = 256):
        self.dim = dim

    @abstractmethod
    def embed(self, text: str) -> np.ndarray:
        """Return an L2-normalized float32 vector of shape (dim,)."""


class OfflineHashEmbedder(BaseEmbedder):
    """Zero-download, deterministic semantic n-gram projection into S^(dim-1)."""

    def embed(self, text: str) -> np.ndarray:
        vec = np.zeros(self.dim, dtype=np.float32)
        cleaned = text.lower().strip()
        tokens = cleaned.split()
        # Combine word unigrams + character 3-grams for robust lexical similarity
        features = list(tokens)
        for tok in tokens:
            padded = f"<{tok}>"
            for i in range(max(1, len(padded) - 2)):
                features.append(padded[i : i + 3])
        for feat in features:
            digest = hashlib.sha256(feat.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec /= norm
        return vec


class OpenAIEmbedder(BaseEmbedder):
    """Calls OpenAI Embeddings API using OPENAI_API_KEY (no external SDK required)."""

    def __init__(
        self,
        dim: int = 256,
        model: str = "text-embedding-3-small",
        api_key: str | None = None,
        base_url: str = "https://api.openai.com/v1/embeddings",
    ):
        super().__init__(dim=dim)
        self.model = model
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        if not self.api_key:
            raise ValueError("OPENAI_API_KEY is required for OpenAIEmbedder")
        self.base_url = base_url

    def embed(self, text: str) -> np.ndarray:
        body = json.dumps(
            {"input": text, "model": self.model, "dimensions": self.dim}
        ).encode("utf-8")
        req = urllib.request.Request(
            self.base_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        vec = np.asarray(data["data"][0]["embedding"], dtype=np.float32)
        norm = float(np.linalg.norm(vec))
        return (vec / norm) if norm > 0.0 else vec


class OllamaEmbedder(BaseEmbedder):
    """Calls a local Ollama server (default: http://localhost:11434) with zero downloads."""

    def __init__(
        self,
        dim: int = 256,
        model: str = "nomic-embed-text",
        url: str = "http://localhost:11434/api/embeddings",
    ):
        super().__init__(dim=dim)
        self.model = model
        self.url = url

    def embed(self, text: str) -> np.ndarray:
        body = json.dumps({"model": self.model, "prompt": text}).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw = np.asarray(data["embedding"], dtype=np.float32)
        # Slice/pad to target CRS dimension and normalize
        vec = np.zeros(self.dim, dtype=np.float32)
        n = min(self.dim, raw.size)
        vec[:n] = raw[:n]
        norm = float(np.linalg.norm(vec))
        return (vec / norm) if norm > 0.0 else vec


def get_embedder(provider: str = "offline", dim: int = 256, **kwargs) -> BaseEmbedder:
    p = provider.lower().strip()
    if p == "offline":
        return OfflineHashEmbedder(dim=dim)
    if p == "openai":
        return OpenAIEmbedder(dim=dim, **kwargs)
    if p == "ollama":
        return OllamaEmbedder(dim=dim, **kwargs)
    raise ValueError(f"Unknown embedder provider: {provider!r} (use offline|openai|ollama)")
