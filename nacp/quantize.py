import numpy as np


def quantize_int8(v):
    v = np.asarray(v, dtype=np.float32).ravel()
    if v.size == 0:
        raise ValueError("empty vector")
    s = float(np.max(np.abs(v)))
    if s == 0.0:
        return np.zeros_like(v, dtype=np.int8), 0.0
    delta = s / 127.0
    q = np.clip(np.round(v / delta), -127, 127).astype(np.int8)
    return q, s


def dequantize_int8(q, s: float) -> np.ndarray:
    q = np.asarray(q, dtype=np.int8)
    if s == 0.0:
        return np.zeros(q.shape, dtype=np.float32)
    return q.astype(np.float32) * (s / 127.0)


def quantize_float16(v):
    v = np.asarray(v, dtype=np.float32).ravel()
    if v.size == 0:
        raise ValueError("empty vector")
    s = float(np.max(np.abs(v)))
    return v.astype(np.float16), s


def dequantize_float16(q, _s: float) -> np.ndarray:
    return np.asarray(q, dtype=np.float16).astype(np.float32)


def quantize_int4(v):
    """Symmetric uniform int4 in [-7, 7], packed 2 nibbles per byte."""
    v = np.asarray(v, dtype=np.float32).ravel()
    if v.size == 0:
        raise ValueError("empty vector")
    s = float(np.max(np.abs(v)))
    if s == 0.0:
        q = np.zeros(v.size, dtype=np.int8)
    else:
        delta = s / 7.0
        q = np.clip(np.round(v / delta), -7, 7).astype(np.int8)
    u = (q + 7).astype(np.uint8)  # [0, 14]
    if u.size % 2 == 1:
        u = np.append(u, np.uint8(7))  # pad trailing nibble with 0 (+7)
    packed = ((u[0::2] << 4) | u[1::2]).astype(np.uint8)
    return packed, s


def dequantize_int4(packed_bytes, s: float, dim: int) -> np.ndarray:
    packed = np.frombuffer(packed_bytes, dtype=np.uint8)
    if s == 0.0:
        return np.zeros(dim, dtype=np.float32)
    hi = (packed >> 4) & 0x0F
    lo = packed & 0x0F
    u = np.empty(packed.size * 2, dtype=np.uint8)
    u[0::2] = hi
    u[1::2] = lo
    q = u[:dim].astype(np.int8) - 7
    return q.astype(np.float32) * (s / 7.0)
