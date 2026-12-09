# Security Policy & Threat Model — NACP (`v0.1.1` / `v0.2`)

## 1. Security Objectives

The Neuralese Agent Communication Protocol (NACP) is designed around three non-negotiable guarantees:

1. **Confidentiality & Integrity on the Wire:** All agent-to-agent payloads are encrypted and authenticated via **ChaCha20-Poly1305** (RFC 8439). Plaintext wire mode is explicitly forbidden (`FLAG_ENCRYPTED` must be `1`).
2. **Header Integrity via AAD Binding:** The entire **56-byte big-endian header** (`version`, `opcode`, `flags`, `sender_id`, `session_id`, `seq_no`, `nonce`, `payload_len`, `reserved`) is passed as Additional Authenticated Data (`AAD`) to the AEAD cipher. Any single-bit modification to header metadata causes immediate MAC rejection.
3. **Separation of Traffic Keys and Audit Keys:** An authorized compliance auditor holding `K_audit_priv` can unseal parallel `AUDIT_RECORD (0x09)` packets and verify MAC bindings **without ever possessing `SRK`, `K_tx`, or `K_rx`**.

---

## 2. Trust Boundaries & Threat Model

| Threat / Adversary | Mitigation in NACP | Status |
| :--- | :--- | :--- |
| **Passive Eavesdropper** | Cannot read `payload` or `AUDIT_RECORD`; observes only 56B unencrypted routing header + 16B MAC. | Enforced (`v0.1.1+`) |
| **Active MITM / Tampering** | Header AAD + 16B Poly1305 MAC rejects any modification to opcode, sequence, flags, or ciphertext. | Enforced (`v0.1.1+`) |
| **Replay Attack** | `ReplayWindow` enforces strictly monotonic `seq_no` per `(sender_id, session_id)` after MAC verification. | Enforced (`v0.1.1+`) |
| **Impersonation at Handshake** | `HandshakeSession` requires mutual `Ed25519` signatures over `(session_id, sender_id, ek_pub, salt)` where `sender_id = SHA256(IK_pub)[:16]`. | Enforced (`v0.2`) |
| **Compromised Auditor** | Auditor holds only `K_audit_priv`; cannot decrypt live `K_tx`/`K_rx` traffic or forge agent messages. | Enforced (`v0.2`) |
| **Poisoned Codebook** | `manifest.py` requires `Ed25519` signature verification over deterministic CBOR before loading a `Codebook`. | Enforced (`v0.2`) |
| **Memory Exhaustion / DoS** | `MAX_PAYLOAD_LEN = 65535` (64 KiB) enforced before decryption and in `transport.py` frame framing. | Enforced (`v0.1.1+`) |

---

## 3. Known Limitations & Roadmap (`v0.3`)

- **Long-Lived Session Rekeying:** `v0.2` uses a single `SRK` per session (`seq_no` up to $2^{64}-1$). Automatic periodic `OP_REKEY` ratcheting for post-compromise forward secrecy is scheduled for `v0.3`.
- **Post-Quantum Key Exchange:** `v0.2` uses `X25519` ECDH; hybrid `X25519 + ML-KEM-768` is planned for `v0.3`.
- **Out-of-Order UDP Transport:** Current `ReplayWindow` assumes ordered transport (TCP/QUIC) and rejects out-of-order packets. Sliding-window replay bitmask is planned for UDP profiles.

---

## 4. Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on the repository rather than opening a public issue. Include a minimal reproduction script or packet trace if applicable.
