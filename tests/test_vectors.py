import json
from pathlib import Path
from nacp.header import Header

VECTORS_PATH = Path(__file__).parent / "vectors.json"


def test_header_conformance_vector():
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    hv = data["header_vector"]
    inp = hv["input"]
    h = Header(
        version=inp["version"],
        opcode=inp["opcode"],
        flags=inp["flags"],
        sender_id=bytes.fromhex(inp["sender_id_hex"]),
        session_id=bytes.fromhex(inp["session_id_hex"]),
        seq_no=inp["seq_no"],
        nonce=bytes.fromhex(inp["nonce_hex"]),
        payload_len=inp["payload_len"],
        reserved=bytes.fromhex(inp["reserved_hex"]),
    )
    packed = h.pack()
    assert len(packed) == 56
    assert packed.hex() == hv["expected_hex"]
    assert Header.unpack(packed) == h
