import struct
from dataclasses import dataclass
from .constants import HEADER_SIZE

_FMT = ">BBH16s8sQ12sI4s"  # 56 bytes big-endian


@dataclass(frozen=True)
class Header:
    version: int
    opcode: int
    flags: int
    sender_id: bytes  # 16B
    session_id: bytes  # 8B
    seq_no: int
    nonce: bytes  # 12B
    payload_len: int
    reserved: bytes = b"\x00\x00\x00\x00"

    def pack(self) -> bytes:
        assert len(self.sender_id) == 16
        assert len(self.session_id) == 8
        assert len(self.nonce) == 12
        assert len(self.reserved) == 4
        b = struct.pack(
            _FMT,
            self.version,
            self.opcode,
            self.flags,
            self.sender_id,
            self.session_id,
            self.seq_no,
            self.nonce,
            self.payload_len,
            self.reserved,
        )
        assert len(b) == HEADER_SIZE
        return b

    @classmethod
    def unpack(cls, data: bytes) -> "Header":
        if len(data) != HEADER_SIZE:
            raise ValueError(f"header must be {HEADER_SIZE} bytes, got {len(data)}")
        return cls(*struct.unpack(_FMT, data))
