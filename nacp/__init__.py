"""Neuralese Agent Communication Protocol (NACP) v0.1.1 Reference SDK."""

from .constants import (
    PROTOCOL_VERSION,
    HEADER_SIZE,
    MAC_SIZE,
    MAX_PAYLOAD_LEN,
    OP_INTENT,
    OP_QUERY,
    OP_PROPOSE,
    OP_ACCEPT,
    OP_REJECT,
    OP_STATE_DELTA,
    OP_TOOL_CALL,
    OP_TRACE_REQ,
    OP_AUDIT_RECORD,
    FLAG_TRACE_REQUIRED,
    FLAG_ENCRYPTED,
    FLAG_HAS_AUDIT_ENVELOPE,
    FLAG_COMPRESSED,
    QUANT_INT8,
    QUANT_FLOAT16,
)
from .header import Header
from .codec import encode_packet, decode_packet
from .agent import Agent
from .trace import Codebook, project_to_trace
from .replay import ReplayWindow

__all__ = [
    "PROTOCOL_VERSION",
    "HEADER_SIZE",
    "MAC_SIZE",
    "MAX_PAYLOAD_LEN",
    "OP_INTENT",
    "OP_QUERY",
    "OP_PROPOSE",
    "OP_ACCEPT",
    "OP_REJECT",
    "OP_STATE_DELTA",
    "OP_TOOL_CALL",
    "OP_TRACE_REQ",
    "OP_AUDIT_RECORD",
    "FLAG_TRACE_REQUIRED",
    "FLAG_ENCRYPTED",
    "FLAG_HAS_AUDIT_ENVELOPE",
    "FLAG_COMPRESSED",
    "QUANT_INT8",
    "QUANT_FLOAT16",
    "Header",
    "encode_packet",
    "decode_packet",
    "Agent",
    "Codebook",
    "project_to_trace",
    "ReplayWindow",
]
