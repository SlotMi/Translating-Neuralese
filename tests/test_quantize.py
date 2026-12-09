import numpy as np
from nacp.quantize import quantize_int8, dequantize_int8


def test_int8_error_bound_d256():
    rng = np.random.default_rng(42)
    v = rng.standard_normal(256).astype(np.float32)
    v /= np.linalg.norm(v)
    q, s = quantize_int8(v)
    v_hat = dequantize_int8(q, s)
    err = np.linalg.norm(v - v_hat)
    bound = np.sqrt(len(v)) / 254.0 * s
    assert err <= bound + 1e-6
    cos = float(v @ v_hat / (np.linalg.norm(v) * np.linalg.norm(v_hat)))
    assert cos > 0.998


def test_int8_roundtrip_exact_for_full_scale():
    v = np.array([-127, -64, -1, 0, 1, 64, 127], dtype=np.float32)
    q, s = quantize_int8(v)
    assert s == 127.0
    assert np.array_equal(q, v.astype(np.int8))
    v_hat = dequantize_int8(q, s)
    assert np.allclose(v_hat, v, atol=1e-6)
