package nacp.audit

default allow := false

# Allow NACP packet if TRACE_REQUIRED (0x0001) and HAS_AUDIT_ENVELOPE (0x0004) are set
# whenever opcode is TOOL_CALL (7) or PROPOSE (3), or confidence < 0.90.
requires_trace if {
    input.opcode in {3, 7}
}

requires_trace if {
    input.confidence < 0.90
}

allow if {
    not requires_trace
    input.encrypted == true
}

allow if {
    requires_trace
    input.encrypted == true
    input.trace_required == true
    input.has_audit_envelope == true
    input.audit_mac_bound == true
}
