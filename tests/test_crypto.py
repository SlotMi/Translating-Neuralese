import os
import pytest
from nacp.crypto import aead_encrypt, aead_decrypt


def test_aead_tamper_rejects():
    k, n, pt, aad = os.urandom(32), os.urandom(12), b"hi", b"hdr"
    ct = aead_encrypt(k, n, pt, aad)
    assert aead_decrypt(k, n, ct, aad) == pt
    bad = bytearray(ct)
    bad[0] ^= 1
    with pytest.raises(Exception):
        aead_decrypt(k, n, bytes(bad), aad)
    with pytest.raises(Exception):
        aead_decrypt(k, n, ct, aad + b"x")
