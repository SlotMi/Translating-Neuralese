import asyncio
import os
import struct
import cbor2
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nacp.constants import OP_INTENT, OP_PROPOSE, OP_ACCEPT, QUANT_INT8, QUANT_INT4, MAC_SIZE
from nacp.codec import encode_packet, decode_packet
from nacp.handshake import IdentityKeypair, HandshakeSession, HandshakeHello
from nacp.replay import ReplayWindow
from nacp.transport import send_frame, recv_frame
from nacp.audit import seal_audit_record, unseal_audit_record
from nacp.cli import inspect_packet


def _pack_hello(h: HandshakeHello) -> bytes:
    return cbor2.dumps(
        {
            "session_id": h.session_id,
            "ik_pub": h.ik_pub,
            "ek_pub": h.ek_pub,
            "salt": h.salt,
            "signature": h.signature,
        },
        canonical=True,
    )


def _unpack_hello(data: bytes) -> HandshakeHello:
    d = cbor2.loads(data)
    return HandshakeHello(**d)


async def _run_tcp_e2e():
    ik_a = IdentityKeypair.generate()
    ik_b = IdentityKeypair.generate()
    session_id = os.urandom(8)

    auditor_priv = x25519.X25519PrivateKey.generate()
    auditor_pub = auditor_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    audit_log: list[bytes] = []
    main_macs: list[bytes] = []
    bob_received = []

    async def handle_bob(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        hs_b = HandshakeSession(ik_b, session_id)
        hello_a = _unpack_hello(await recv_frame(reader))
        hello_b = hs_b.create_hello()
        writer.write(struct.pack(">I", len(_pack_hello(hello_b))) + _pack_hello(hello_b))
        await writer.drain()
        keys_b = hs_b.complete(hello_a)
        rw_b = ReplayWindow()

        for _ in range(2):
            pkt = await recv_frame(reader)
            hdr, fields, vec = decode_packet(pkt, keys_b["rx_key"], rw_b)
            bob_received.append((hdr.opcode, hdr.seq_no, vec))

        # Bob replies with OP_ACCEPT
        reply = encode_packet(
            opcode=OP_ACCEPT,
            flags=0,
            sender_id=ik_b.sender_id,
            session_id=session_id,
            seq_no=1,
            sender_salt=keys_b["tx_salt"],
            tx_key=keys_b["tx_key"],
            codebook_id=1,
            alignment_map_id=1,
            confidence=65000,
            vector=bob_received[-1][2],
            quant_scheme=QUANT_INT8,
        )
        await send_frame(writer, reply)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_bob, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        hs_a = HandshakeSession(ik_a, session_id)
        hello_a_bytes = _pack_hello(hs_a.create_hello())
        writer.write(struct.pack(">I", len(hello_a_bytes)) + hello_a_bytes)
        await writer.drain()

        (hello_b_len,) = struct.unpack(">I", await reader.readexactly(4))
        hello_b = _unpack_hello(await reader.readexactly(hello_b_len))
        keys_a = hs_a.complete(hello_b)
        rw_a = ReplayWindow()

        rng = np.random.default_rng(5)
        v1 = rng.standard_normal(128).astype(np.float32)
        v1 /= np.linalg.norm(v1)

        for seq, (op, qscheme) in enumerate([(OP_INTENT, QUANT_INT8), (OP_PROPOSE, QUANT_INT4)], start=1):
            pkt = encode_packet(
                opcode=op,
                flags=0,
                sender_id=ik_a.sender_id,
                session_id=session_id,
                seq_no=seq,
                sender_salt=keys_a["tx_salt"],
                tx_key=keys_a["tx_key"],
                codebook_id=1,
                alignment_map_id=1,
                confidence=60000,
                vector=v1,
                quant_scheme=qscheme,
            )
            await send_frame(writer, pkt)
            main_macs.append(pkt[-MAC_SIZE:])
            audit_log.append(
                seal_audit_record(
                    auditor_pub_bytes=auditor_pub,
                    sender_id=ik_a.sender_id,
                    session_id=session_id,
                    seq_no=seq,
                    sender_salt=keys_a["tx_salt"],
                    ref_session_id=session_id,
                    ref_seq_no=seq,
                    main_packet_mac=pkt[-MAC_SIZE:],
                    trace={"opcode": op, "ref_seq_no": seq},
                )
            )

        accept_pkt = await recv_frame(reader)
        accept_hdr, _f, _v = decode_packet(accept_pkt, keys_a["rx_key"], rw_a)
        assert accept_hdr.opcode == OP_ACCEPT
        writer.close()
        await writer.wait_closed()

    assert len(bob_received) == 2
    assert bob_received[0][0] == OP_INTENT
    assert bob_received[1][0] == OP_PROPOSE

    # Auditor unseals both records without any session traffic key
    for idx, sealed in enumerate(audit_log):
        _ah, out = unseal_audit_record(auditor_priv=auditor_priv, data=sealed)
        assert out["main_mac"] == main_macs[idx]
        assert out["ref_seq_no"] == idx + 1


def test_tcp_live_handshake_and_audit():
    asyncio.run(_run_tcp_e2e())


def test_cli_inspect_packet():
    tx_key = os.urandom(32)
    v = np.ones(64, dtype=np.float32) / 8.0
    pkt = encode_packet(
        opcode=OP_INTENT,
        flags=0,
        sender_id=b"A" * 16,
        session_id=b"S" * 8,
        seq_no=7,
        sender_salt=b"\x01\x02\x03\x04",
        tx_key=tx_key,
        codebook_id=3,
        alignment_map_id=2,
        confidence=32768,
        vector=v,
        quant_scheme=QUANT_INT8,
    )
    header_only = inspect_packet(pkt)
    assert "INTENT (0x01)" in header_only
    assert "seq_no     : 7" in header_only

    full = inspect_packet(pkt, tx_key=tx_key)
    assert "[Decrypted Payload]" in full
    assert "codebook_id     : 3" in full
