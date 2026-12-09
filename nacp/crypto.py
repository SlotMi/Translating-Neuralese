from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from .constants import HKDF_SALT, INFO_TX, INFO_DIR, INFO_AUDIT, INFO_AUDIT_SEAL


def derive_key(secret: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=HKDF_SALT,
        info=info,
    ).derive(secret)


def derive_tx_key(srk: bytes, sender_id: bytes, session_id: bytes) -> bytes:
    return derive_key(srk, INFO_TX + b"|" + sender_id + b"|" + session_id)


def derive_directional_key(
    srk: bytes, sender_id: bytes, receiver_id: bytes, session_id: bytes
) -> bytes:
    return derive_key(
        srk, INFO_DIR + b"|" + sender_id + b"|" + receiver_id + b"|" + session_id
    )


def derive_audit_key(srk_audit: bytes) -> bytes:
    return derive_key(srk_audit, INFO_AUDIT)


def aead_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)
