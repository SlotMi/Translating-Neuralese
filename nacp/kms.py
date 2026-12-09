"""Key Management System (KMS) interface for NACP (Local & HashiCorp Vault)."""

import base64
import json
import os
import urllib.request
from abc import ABC, abstractmethod


class KeyProvider(ABC):
    @abstractmethod
    def get_secret(self, key_id: str) -> bytes: ...

    @abstractmethod
    def put_secret(self, key_id: str, secret: bytes) -> None: ...


class LocalKeyProvider(KeyProvider):
    """In-memory / development key provider (non-production)."""

    def __init__(self):
        self._store: dict[str, bytes] = {}

    def get_secret(self, key_id: str) -> bytes:
        if key_id not in self._store:
            raise KeyError(f"Key not found: {key_id}")
        return self._store[key_id]

    def put_secret(self, key_id: str, secret: bytes) -> None:
        self._store[key_id] = secret


class VaultKeyProvider(KeyProvider):
    """HashiCorp Vault KVv2 HTTP client using VAULT_ADDR and VAULT_TOKEN."""

    def __init__(
        self,
        addr: str | None = None,
        token: str | None = None,
        mount: str = "secret",
    ):
        self.addr = (addr or os.environ.get("VAULT_ADDR", "")).rstrip("/")
        self.token = token or os.environ.get("VAULT_TOKEN", "")
        self.mount = mount
        if not self.addr or not self.token:
            raise ValueError("VAULT_ADDR and VAULT_TOKEN are required for VaultKeyProvider")

    def get_secret(self, key_id: str) -> bytes:
        url = f"{self.addr}/v1/{self.mount}/data/nacp/{key_id}"
        req = urllib.request.Request(url, headers={"X-Vault-Token": self.token}, method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return base64.b64decode(data["data"]["data"]["key_b64"])

    def put_secret(self, key_id: str, secret: bytes) -> None:
        url = f"{self.addr}/v1/{self.mount}/data/nacp/{key_id}"
        payload = json.dumps({"data": {"key_b64": base64.b64encode(secret).decode("ascii")}}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"X-Vault-Token": self.token, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as _resp:
            pass
