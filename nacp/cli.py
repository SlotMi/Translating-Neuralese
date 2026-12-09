"""CLI Packet Inspector & Glass-Box Decoder for NACP."""

import argparse
import sys
from .constants import (
    HEADER_SIZE,
    MAC_SIZE,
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
)
from .header import Header
from .codec import decode_packet
from .replay import ReplayWindow

OPCODE_NAMES = {
    OP_INTENT: "INTENT",
    OP_QUERY: "QUERY",
    OP_PROPOSE: "PROPOSE",
    OP_ACCEPT: "ACCEPT",
    OP_REJECT: "REJECT",
    OP_STATE_DELTA: "STATE_DELTA",
    OP_TOOL_CALL: "TOOL_CALL",
    OP_TRACE_REQ: "TRACE_REQ",
    OP_AUDIT_RECORD: "AUDIT_RECORD",
}


def format_flags(flags: int) -> str:
    names = []
    if flags & FLAG_TRACE_REQUIRED:
        names.append("TRACE_REQUIRED")
    if flags & FLAG_ENCRYPTED:
        names.append("ENCRYPTED")
    if flags & FLAG_HAS_AUDIT_ENVELOPE:
        names.append("HAS_AUDIT_ENVELOPE")
    if flags & FLAG_COMPRESSED:
        names.append("COMPRESSED")
    return "|".join(names) if names else "NONE"


def inspect_packet(raw: bytes, tx_key: bytes | None = None) -> str:
    if len(raw) < HEADER_SIZE + MAC_SIZE:
        raise ValueError(f"packet too short ({len(raw)} B)")
    h = Header.unpack(raw[:HEADER_SIZE])
    op_name = OPCODE_NAMES.get(h.opcode, f"UNKNOWN({h.opcode:#x})")
    lines = [
        f"NACP Packet ({len(raw)} bytes)",
        f"  version    : {h.version}",
        f"  opcode     : {op_name} ({h.opcode:#04x})",
        f"  flags      : {format_flags(h.flags)} ({h.flags:#06x})",
        f"  sender_id  : {h.sender_id.hex()}",
        f"  session_id : {h.session_id.hex()}",
        f"  seq_no     : {h.seq_no}",
        f"  nonce      : {h.nonce.hex()}",
        f"  payload_len: {h.payload_len}",
        f"  mac        : {raw[-MAC_SIZE:].hex()}",
    ]
    if tx_key is not None and h.opcode != OP_AUDIT_RECORD:
        _hdr, fields, vec = decode_packet(raw, tx_key, ReplayWindow())
        lines.extend(
            [
                "  [Decrypted Payload]",
                f"    codebook_id     : {fields['codebook_id']}",
                f"    alignment_map_id: {fields['alignment_map_id']}",
                f"    confidence      : {fields['confidence'] / 65535.0:.4f}",
                f"    quant_scheme    : {fields['quant_scheme']:#04x}",
                f"    dim             : {fields['dim']}",
                f"    scale           : {fields['scale']:.6f}",
                f"    vec_norm        : {float((vec ** 2).sum() ** 0.5):.6f}",
            ]
        )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect and decode NACP packets")
    parser.add_argument("hex_packet", help="Hex-encoded NACP packet bytes")
    parser.add_argument("--tx-key", help="Optional 32-byte hex traffic key", default=None)
    args = parser.parse_args(argv)

    raw = bytes.fromhex(args.hex_packet.strip())
    tx_key = bytes.fromhex(args.tx_key.strip()) if args.tx_key else None
    print(inspect_packet(raw, tx_key=tx_key))


if __name__ == "__main__":
    sys.exit(main())
