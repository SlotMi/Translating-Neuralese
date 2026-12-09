import struct
import cbor2
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .constants import (
    PROTOCOL_VERSION,
    HEADER_SIZE,
    MAC_SIZE,
    MAX_PAYLOAD_LEN,
    OP_AUDIT_RECORD,
    FLAG_ENCRYPTED,
    FLAG_HAS_AUDIT_ENVELOPE,
    INFO_AUDIT_SEAL,
)
from .header import Header
from .crypto import aead_encrypt, aead_decrypt, derive_key

_BIND_FMT = ">8sQ16s"  # ref_session_id, ref_seq_no, main_mac
_BIND_SIZE = 32


def encode_audit_record(
    *,
    audit_key: bytes,
    sender_id: bytes,
    session_id: bytes,
    seq_no: int,
    sender_salt: bytes,
    ref_session_id: bytes,
    ref_seq_no: int,
    main_packet_mac: bytes,
    trace: dict,
) -> bytes:
    if len(sender_salt) != 4:
        raise ValueError("sender_salt must be 4 bytes")
    binding = struct.pack(_BIND_FMT, ref_session_id, ref_seq_no, main_packet_mac)
    trace_bytes = cbor2.dumps(trace, canonical=True)
    plaintext = binding + trace_bytes
    if len(plaintext) > MAX_PAYLOAD_LEN:
        raise ValueError("audit payload exceeds 64 KiB")

    nonce = sender_salt + struct.pack(">Q", seq_no)
    header = Header(
        version=PROTOCOL_VERSION,
        opcode=OP_AUDIT_RECORD,
        flags=FLAG_ENCRYPTED | FLAG_HAS_AUDIT_ENVELOPE,
        sender_id=sender_id,
        session_id=session_id,
        seq_no=seq_no,
        nonce=nonce,
        payload_len=len(plaintext),
    )
    header_bytes = header.pack()
    return header_bytes + aead_encrypt(audit_key, nonce, plaintext, aad=header_bytes)


def decode_audit_record(*, audit_key: bytes, data: bytes):
    if len(data) < HEADER_SIZE + MAC_SIZE:
        raise ValueError("audit packet too short")
    header_bytes = data[:HEADER_SIZE]
    header = Header.unpack(header_bytes)
    if header.opcode != OP_AUDIT_RECORD:
        raise ValueError("not an AUDIT_RECORD")
    if len(data) != HEADER_SIZE + header.payload_len + MAC_SIZE:
        raise ValueError("audit packet length mismatch")
    plaintext = aead_decrypt(
        audit_key, header.nonce, data[HEADER_SIZE:], aad=header_bytes
    )
    binding = plaintext[:_BIND_SIZE]
    trace = cbor2.loads(plaintext[_BIND_SIZE:])
    ref_session_id, ref_seq_no, main_mac = struct.unpack(_BIND_FMT, binding)
    return header, {
        "ref_session_id": ref_session_id,
        "ref_seq_no": ref_seq_no,
        "main_mac": main_mac,
        "trace": trace,
    }


def seal_audit_record(
    *,
    auditor_pub_bytes: bytes,
    sender_id: bytes,
    session_id: bytes,
    seq_no: int,
    sender_salt: bytes,
    ref_session_id: bytes,
    ref_seq_no: int,
    main_packet_mac: bytes,
    trace: dict,
) -> bytes:
    """Asymmetric X25519 sealed-box AUDIT_RECORD (v0.2): only auditor_priv can decrypt."""
    if len(sender_salt) != 4:
        raise ValueError("sender_salt must be 4 bytes")
    ek_priv = x25519.X25519PrivateKey.generate()
    ek_pub_bytes = ek_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    auditor_pub = x25519.X25519PublicKey.from_public_bytes(auditor_pub_bytes)
    shared = ek_priv.exchange(auditor_pub)
    seal_key = derive_key(shared, INFO_AUDIT_SEAL + b"|" + ek_pub_bytes)

    binding = struct.pack(_BIND_FMT, ref_session_id, ref_seq_no, main_packet_mac)
    plaintext = binding + cbor2.dumps(trace, canonical=True)
    nonce = sender_salt + struct.pack(">Q", seq_no)
    payload_len = 32 + len(plaintext)
    if payload_len > MAX_PAYLOAD_LEN:
        raise ValueError("audit payload exceeds 64 KiB")

    header = Header(
        version=PROTOCOL_VERSION,
        opcode=OP_AUDIT_RECORD,
        flags=FLAG_ENCRYPTED | FLAG_HAS_AUDIT_ENVELOPE,
        sender_id=sender_id,
        session_id=session_id,
        seq_no=seq_no,
        nonce=nonce,
        payload_len=payload_len,
    )
    header_bytes = header.pack()
    ct_with_tag = aead_encrypt(seal_key, nonce, plaintext, aad=header_bytes)
    return header_bytes + ek_pub_bytes + ct_with_tag


def unseal_audit_record(*, auditor_priv: x25519.X25519PrivateKey, data: bytes):
    """Decrypt asymmetric X25519 sealed-box AUDIT_RECORD using auditor's private key."""
    if len(data) < HEADER_SIZE + 32 + MAC_SIZE:
        raise ValueError("sealed audit packet too short")
    header_bytes = data[:HEADER_SIZE]
    header = Header.unpack(header_bytes)
    if header.opcode != OP_AUDIT_RECORD:
        raise ValueError("not an AUDIT_RECORD")
    if len(data) != HEADER_SIZE + header.payload_len + MAC_SIZE:
        raise ValueError("sealed audit packet length mismatch")

    ek_pub_bytes = data[HEADER_SIZE : HEADER_SIZE + 32]
    ct_with_tag = data[HEADER_SIZE + 32 :]
    ek_pub = x25519.X25519PublicKey.from_public_bytes(ek_pub_bytes)
    shared = auditor_priv.exchange(ek_pub)
    seal_key = derive_key(shared, INFO_AUDIT_SEAL + b"|" + ek_pub_bytes)

    plaintext = aead_decrypt(seal_key, header.nonce, ct_with_tag, aad=header_bytes)
    binding = plaintext[:_BIND_SIZE]
    trace = cbor2.loads(plaintext[_BIND_SIZE:])
    ref_session_id, ref_seq_no, main_mac = struct.unpack(_BIND_FMT, binding)
    return header, {
        "ref_session_id": ref_session_id,
        "ref_seq_no": ref_seq_no,
        "main_mac": main_mac,
        "trace": trace,
    }
