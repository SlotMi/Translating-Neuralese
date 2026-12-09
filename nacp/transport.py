import asyncio
import struct
from abc import ABC, abstractmethod
from .constants import HEADER_SIZE, MAC_SIZE, MAX_PAYLOAD_LEN

MAX_FRAME_SIZE = HEADER_SIZE + MAX_PAYLOAD_LEN + MAC_SIZE


class BaseTransport(ABC):
    """Abstract transport interface for NACP (TCP, WebSocket, gRPC, ZeroMQ)."""

    @abstractmethod
    async def send_packet(self, packet: bytes) -> None: ...

    @abstractmethod
    async def recv_packet(self) -> bytes: ...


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


class TCPTransport(BaseTransport):
    """Length-prefixed asyncio TCP transport."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer

    async def send_packet(self, packet: bytes) -> None:
        await send_frame(self.writer, packet)

    async def recv_packet(self) -> bytes:
        return await recv_frame(self.reader)


def encode_ws_binary_frame(payload: bytes) -> bytes:
    """Minimal RFC 6455 binary WebSocket frame encoder (opcode=0x2, unmasked server)."""
    length = len(payload)
    if length <= 125:
        header = struct.pack(">BB", 0x82, length)
    elif length <= 65535:
        header = struct.pack(">BBH", 0x82, 126, length)
    else:
        header = struct.pack(">BBQ", 0x82, 127, length)
    return header + payload


def decode_ws_binary_frame(frame: bytes) -> bytes:
    """Minimal RFC 6455 binary WebSocket frame decoder (supports masked & unmasked)."""
    if len(frame) < 2:
        raise ValueError("WS frame too short")
    b0, b1 = frame[0], frame[1]
    if (b0 & 0x0F) != 0x02:
        raise ValueError("Expected binary WS frame (opcode 0x2)")
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    offset = 2
    if length == 126:
        (length,) = struct.unpack(">H", frame[offset : offset + 2])
        offset += 2
    elif length == 127:
        (length,) = struct.unpack(">Q", frame[offset : offset + 8])
        offset += 8
    if length > MAX_FRAME_SIZE:
        raise ValueError("WS frame exceeds MAX_FRAME_SIZE")
    if masked:
        mask = frame[offset : offset + 4]
        offset += 4
        raw = bytearray(frame[offset : offset + length])
        for i in range(length):
            raw[i] ^= mask[i % 4]
        return bytes(raw)
    return frame[offset : offset + length]


class GRPCTransportInterface(BaseTransport):
    """Interface stub for NACP over gRPC bidirectional streaming (v0.3)."""

    async def send_packet(self, packet: bytes) -> None:
        raise NotImplementedError("Bind to grpc.aio StreamStreamCall")

    async def recv_packet(self) -> bytes:
        raise NotImplementedError("Bind to grpc.aio StreamStreamCall")


class ZMQTransportInterface(BaseTransport):
    """Interface stub for NACP over ZeroMQ DEALER/ROUTER frames (v0.3)."""

    async def send_packet(self, packet: bytes) -> None:
        raise NotImplementedError("Bind to zmq.asyncio.Socket")

    async def recv_packet(self) -> bytes:
        raise NotImplementedError("Bind to zmq.asyncio.Socket")
