"""Policy enforcement hooks for mandatory NACP glass-box auditing (OPA-compatible)."""

from dataclasses import dataclass
from .constants import OP_TOOL_CALL, OP_PROPOSE, FLAG_TRACE_REQUIRED, FLAG_HAS_AUDIT_ENVELOPE


@dataclass(frozen=True)
class AuditPolicy:
    require_trace_opcodes: tuple[int, ...] = (OP_TOOL_CALL, OP_PROPOSE)
    min_confidence_for_untraced: float = 0.90


def requires_audit_trace(opcode: int, confidence: float, policy: AuditPolicy = AuditPolicy()) -> bool:
    """Returns True if enterprise policy mandates a parallel AUDIT_RECORD."""
    if opcode in policy.require_trace_opcodes:
        return True
    return confidence < policy.min_confidence_for_untraced


def enforce_packet_policy(flags: int, opcode: int, confidence: float, policy: AuditPolicy = AuditPolicy()) -> None:
    """Raises PermissionError if a packet violates mandatory audit policy."""
    if requires_audit_trace(opcode, confidence, policy):
        if not (flags & FLAG_TRACE_REQUIRED) or not (flags & FLAG_HAS_AUDIT_ENVELOPE):
            raise PermissionError(
                f"Policy violation: opcode={opcode:#x} conf={confidence:.2f} requires TRACE_REQUIRED + HAS_AUDIT_ENVELOPE"
            )
