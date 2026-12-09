import struct
import numpy as np
from .constants import (
    PROTOCOL_VERSION,
    HEADER_SIZE,
    MAC_SIZE,
    MAX_PAYLOAD_LEN,
    FLAG_ENCRYPTED,
    QUANT_INT8,
    QUANT_INT4,
    QUANT_FLOAT16,
)
from .header import Header
from .quantize import (
    quantize_int8,
    dequantize_int8,
    quantize_int4,
    dequantize_int4,
    quantize_float16,
    dequantize_float16,
)
from .crypto import aead_encrypt, aead_decrypt

_PREFIX_FMT = ">IIHBHfH"  # 19 bytes
_PREFIX_SIZE = 19


def _pack_payload(cbid, amid, conf, qscheme, dim, scale, vec_bytes, aux):
    prefix = struct.pack(
        _PREFIX_FMT, cbid, amid, conf, qscheme, dim, float(scale), len(aux)
    )
    return prefix + vec_bytes + aux


def _unpack_payload(data: bytes) -> dict:
    if len(data) < _PREFIX_SIZE:
        raise ValueError("payload shorter than prefix")
    cbid, amid, conf, qscheme, dim, scale, aux_len = struct.unpack(
        _PREFIX_FMT, data[:_PREFIX_SIZE]
    )
    if qscheme == QUANT_INT8:
        vec_size = dim
    elif qscheme == QUANT_INT4:
        vec_size = (dim + 1) // 2
    elif qscheme == QUANT_FLOAT16:
        vec_size = 2 * dim
    else:
        raise ValueError(f"unsupported quant_scheme {qscheme}")
    vec_start = _PREFIX_SIZE
    aux_start = vec_start + vec_size
    if len(data) != aux_start + aux_len:
        raise ValueError("payload inner length mismatch")
    return {
        "codebook_id": cbid,
        "alignment_map_id": amid,
        "confidence": conf,
        "quant_scheme": qscheme,
        "dim": dim,
        "scale": scale,
        "vector_bytes": data[vec_start:aux_start],
        "aux_data": data[aux_start : aux_start + aux_len],
    }


def encode_packet(
    *,
    opcode: int,
    flags: int,
    sender_id: bytes,
    session_id: bytes,
    seq_no: int,
    sender_salt: bytes,
    tx_key: bytes,
    codebook_id: int,
    alignment_map_id: int,
    confidence: int,
    vector,
    quant_scheme: int = QUANT_INT8,
    aux_data: bytes = b"",
) -> bytes:
    if len(sender_salt) != 4:
        raise ValueError("sender_salt must be 4 bytes")
    if seq_no < 1:
        raise ValueError("seq_no must start at 1")
    nonce = sender_salt + struct.pack(">Q", seq_no)

    if quant_scheme == QUANT_INT8:
        q, s = quantize_int8(vector)
        dim = len(q)
    elif quant_scheme == QUANT_INT4:
        v_arr = np.asarray(vector, dtype=np.float32).ravel()
        q, s = quantize_int4(v_arr)
        dim = int(v_arr.size)
    elif quant_scheme == QUANT_FLOAT16:
        q, s = quantize_float16(vector)
        dim = len(q)
    else:
        raise ValueError(f"unsupported quant_scheme {quant_scheme}")
    vec_bytes = q.tobytes()

    plaintext = _pack_payload(
        codebook_id,
        alignment_map_id,
        int(confidence),
        quant_scheme,
        dim,
        s,
        vec_bytes,
        aux_data,
    )
    if len(plaintext) > MAX_PAYLOAD_LEN:
        raise ValueError("payload exceeds 64 KiB")

    header = Header(
        version=PROTOCOL_VERSION,
        opcode=opcode,
        flags=flags | FLAG_ENCRYPTED,
        sender_id=sender_id,
        session_id=session_id,
        seq_no=seq_no,
        nonce=nonce,
        payload_len=len(plaintext),
    )
    header_bytes = header.pack()
    ct_with_tag = aead_encrypt(tx_key, nonce, plaintext, aad=header_bytes)
    return header_bytes + ct_with_tag


def decode_packet(data: bytes, tx_key: bytes, replay_window=None):
    if len(data) < HEADER_SIZE + MAC_SIZE:
        raise ValueError("packet too short")
    header_bytes = data[:HEADER_SIZE]
    header = Header.unpack(header_bytes)
    if header.version != PROTOCOL_VERSION:
        raise ValueError(f"bad version {header.version}")
    if not (header.flags & FLAG_ENCRYPTED):
        raise ValueError("plaintext packets forbidden in v0.1.1")
    if header.payload_len > MAX_PAYLOAD_LEN:
        raise ValueError("payload_len exceeds 64 KiB")
    if len(data) != HEADER_SIZE + header.payload_len + MAC_SIZE:
        raise ValueError("length mismatch")

    plaintext = aead_decrypt(
        tx_key, header.nonce, data[HEADER_SIZE:], aad=header_bytes
    )
    if replay_window is not None:
        if not replay_window.check(header.sender_id, header.session_id, header.seq_no):
            raise ValueError(f"replay detected: seq_no={header.seq_no}")

    fields = _unpack_payload(plaintext)
    if fields["quant_scheme"] == QUANT_INT8:
        q = np.frombuffer(fields["vector_bytes"], dtype=np.int8)
        vec = dequantize_int8(q, fields["scale"])
    elif fields["quant_scheme"] == QUANT_INT4:
        vec = dequantize_int4(fields["vector_bytes"], fields["scale"], fields["dim"])
    else:
        q = np.frombuffer(fields["vector_bytes"], dtype=np.float16)
        vec = dequantize_float16(q, fields["scale"])
    return header, fields, vec
