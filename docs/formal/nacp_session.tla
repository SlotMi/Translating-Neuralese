---------------------------- MODULE nacp_session ----------------------------
EXTENDS Naturals, Sequences

CONSTANT MaxSeq

VARIABLES
    txSeq,       \* Sender's monotonic sequence counter
    rxLastSeq,   \* Receiver's last accepted sequence counter
    wire,        \* Set of in-flight packets [seq |-> n, mac |-> m, traceReq |-> b]
    auditLog     \* Set of sealed audit records [refSeq |-> n, mac |-> m]

Init ==
    /\ txSeq = 0
    /\ rxLastSeq = 0
    /\ wire = {}
    /\ auditLog = {}

Send(traceReq) ==
    /\ txSeq < MaxSeq
    /\ LET nextSeq == txSeq + 1
           mac == nextSeq \* Abstract unique AEAD MAC per (K_tx, nonce)
       IN  /\ txSeq' = nextSeq
           /\ wire' = wire \cup {[seq |-> nextSeq, mac |-> mac, traceReq |-> traceReq]}
           /\ auditLog' = IF traceReq
                          THEN auditLog \cup {[refSeq |-> nextSeq, mac |-> mac]}
                          ELSE auditLog
           /\ UNCHANGED rxLastSeq

Recv(pkt) ==
    /\ pkt \in wire
    /\ pkt.seq > rxLastSeq   \* Strict monotonic replay protection
    /\ rxLastSeq' = pkt.seq
    /\ UNCHANGED <<txSeq, wire, auditLog>>

Next ==
    \/ \E b \in BOOLEAN : Send(b)
    \/ \E p \in wire : Recv(p)

\* Safety Invariants
ReplaySafety == rxLastSeq <= txSeq

AuditCompleteness ==
    \A p \in wire : p.traceReq => \E a \in auditLog : (a.refSeq = p.seq /\ a.mac = p.mac)

Spec == Init /\ [][Next]_<<txSeq, rxLastSeq, wire, auditLog>>
=============================================================================
