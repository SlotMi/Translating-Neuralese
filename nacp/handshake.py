import hashlib
import os
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .crypto import derive_key, derive_directional_key


@dataclass
class IdentityKeypair:
    private_key: ed25519.Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "IdentityKeypair":
        return cls(ed25519.Ed25519PrivateKey.generate())

    @property
    def public_bytes(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    @property
    def sender_id(self) -> bytes:
        return hashlib.sha256(self.public_bytes).digest()[:16]

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    @staticmethod
    def verify(public_bytes: bytes, signature: bytes, message: bytes) -> None:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
        pub.verify(signature, message)


@dataclass(frozen=True)
class HandshakeHello:
    session_id: bytes
    ik_pub: bytes
    ek_pub: bytes
    salt: bytes
    signature: bytes


class HandshakeSession:
    """Authenticated X25519 + Ed25519 handshake for NACP v0.2."""

    def __init__(self, identity: IdentityKeypair, session_id: bytes):
        assert len(session_id) == 8
        self.identity = identity
        self.session_id = session_id
        self._ek_priv = x25519.X25519PrivateKey.generate()
        self.salt = os.urandom(4)

    @property
    def ek_pub_bytes(self) -> bytes:
        return self._ek_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def create_hello(self) -> HandshakeHello:
        transcript = self.session_id + self.identity.sender_id + self.ek_pub_bytes + self.salt
        sig = self.identity.sign(transcript)
        return HandshakeHello(
            session_id=self.session_id,
            ik_pub=self.identity.public_bytes,
            ek_pub=self.ek_pub_bytes,
            salt=self.salt,
            signature=sig,
        )

    def complete(self, peer_hello: HandshakeHello) -> dict:
        if peer_hello.session_id != self.session_id:
            raise ValueError("session_id mismatch")
        peer_id = hashlib.sha256(peer_hello.ik_pub).digest()[:16]
        transcript = (
            peer_hello.session_id + peer_id + peer_hello.ek_pub + peer_hello.salt
        )
        IdentityKeypair.verify(peer_hello.ik_pub, peer_hello.signature, transcript)

        peer_ek = x25519.X25519PublicKey.from_public_bytes(peer_hello.ek_pub)
        shared = self._ek_priv.exchange(peer_ek)
        srk = derive_key(shared, b"nacp-v2-srk|" + self.session_id)

        tx_key = derive_directional_key(
            srk, self.identity.sender_id, peer_id, self.session_id
        )
        rx_key = derive_directional_key(
            srk, peer_id, self.identity.sender_id, self.session_id
        )
        return {
            "srk": srk,
            "peer_id": peer_id,
            "tx_key": tx_key,
            "rx_key": rx_key,
            "tx_salt": self.salt,
            "rx_salt": peer_hello.salt,
        }
