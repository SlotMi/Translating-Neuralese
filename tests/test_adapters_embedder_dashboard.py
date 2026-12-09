import os
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nacp.adapters import NACPBridge, MCPToolBridge, A2AMessageBridge
from nacp.audit import unseal_audit_record
from nacp.constants import OP_TOOL_CALL, OP_PROPOSE, OP_ACCEPT
from nacp.dashboard import render_exchange_panel
from nacp.embedder import OfflineHashEmbedder, get_embedder
from nacp.handshake import IdentityKeypair
from nacp.trace import Codebook


def test_offline_embedder_similarity():
    emb = get_embedder("offline", dim=256)
    assert isinstance(emb, OfflineHashEmbedder)
    v1 = emb.embed("optimize network routing latency")
    v2 = emb.embed("optimize routing path and latency")
    v3 = emb.embed("banana pancake recipe")
    assert np.isclose(np.linalg.norm(v1), 1.0, atol=1e-5)
    assert float(np.dot(v1, v2)) > float(np.dot(v1, v3))


def test_mcp_and_a2a_bridges_with_audit():
    emb = OfflineHashEmbedder(dim=128)
    cb = Codebook(
        ["tool", "propose", "accept"],
        np.stack([emb.embed("tool query"), emb.embed("propose task"), emb.embed("accept task")]),
        codebook_id=1,
        dim=128,
    )
    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    sess = os.urandom(8)
    alice = NACPBridge(IdentityKeypair.generate(), sess, cb, auditor_pub)
    bob = NACPBridge(IdentityKeypair.generate(), sess, cb, auditor_pub)
    alice.connect(bob.create_hello())
    bob.connect(alice.create_hello())

    mcp_a = MCPToolBridge(alice)
    mcp_b = MCPToolBridge(bob)
    pkt, audit_pkt = mcp_a.encode_tool_call("db_search", {"q": "status"}, emb.embed("tool query"))
    msg = mcp_b.decode_tool_call(pkt)
    assert msg["opcode"] == OP_TOOL_CALL
    assert msg["aux"]["mcp_tool"] == "db_search"

    a2a_a = A2AMessageBridge(alice)
    a2a_b = A2AMessageBridge(bob)
    p_pkt, p_audit = a2a_a.propose_task("t-1", emb.embed("propose task"))
    p_msg = bob.receive(p_pkt)
    assert p_msg["opcode"] == OP_PROPOSE

    acc_pkt, _ = a2a_b.accept_task("t-1", p_msg["seq_no"], emb.embed("accept task"))
    acc_msg = alice.receive(acc_pkt)
    assert acc_msg["opcode"] == OP_ACCEPT

    _ah, unsealed = unseal_audit_record(auditor_priv=auditor_priv, data=p_audit)
    panel = render_exchange_panel(1, "Alice", "Bob", p_pkt, unsealed)
    assert "ON THE WIRE" in panel
    assert "GLASS-BOX AUDITOR" in panel
    assert "MAC_OK=True" in panel
