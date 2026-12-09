import asyncio
import struct
from .constants import HEADER_SIZE, MAC_SIZE, MAX_PAYLOAD_LEN

MAX_FRAME_SIZE = HEADER_SIZE + MAX_PAYLOAD_LEN + MAC_SIZE


async def send_frame(writer: asyncio.StreamWriter, packet: bytes) -> None:
    if len(packet) > MAX_FRAME_SIZE:
        raise ValueError(f"frame exceeds max size: {len(packet)}")
    writer.write(struct.pack(">I", len(packet)) + packet)
    await writer.drain()


async def recv_frame(reader: asyncio.StreamReader) -> bytes:
    len_bytes = await reader.readexactly(4)
    (frame_len,) = struct.unpack(">I", len_bytes)
    if frame_len < HEADER_SIZE + MAC_SIZE or frame_len > MAX_FRAME_SIZE:
        raise ValueError(f"invalid frame length: {frame_len}")
    return await reader.readexactly(frame_len)
