# Neuralese Agent Communication Protocol (NACP) — Spec v0.2

**Status:** Draft Standard v0.2 (Extends v0.1.1)  
**Workspace:** Translating Neuralese

## Summary of v0.2 Additions

1. **Authenticated Session Handshake (`nacp/handshake.py`):**
   - Each agent holds a long-term Ed25519 Identity Keypair (`IK_A`) with `sender_id = SHA256(IK_A_pub)[:16]`.
   - Ephemeral X25519 keys (`ek_A`, `ek_B`) are exchanged and signed with `IK_A` / `IK_B` over `(session_id, sender_id, peer_id, ek_pub)`.
   - Both sides derive `SRK = HKDF-Extract(ek_shared, session_id)` and unique per-direction `sender_salt`.
2. **Directional Traffic Key Separation:**
   - `K_dir = HKDF-Expand(SRK, "nacp-v2-dir|" || sender_id || receiver_id || session_id, 32)`.
3. **Asymmetric Sealed-Box `AUDIT_RECORD`:**
   - The auditor publishes an X25519 public key `K_audit_pub`.
   - For each `AUDIT_RECORD`, the sender generates an ephemeral X25519 keypair `ek_audit`, computes `shared = X25519(ek_audit, K_audit_pub)`, derives `k_seal = HKDF(shared, "nacp-v2-audit-seal")`, and prepends `ek_audit_pub (32B)` to the sealed ciphertext. Only `K_audit_priv` can decrypt.
4. **Packed `int4` Quantization (`QUANT_INT4 = 0x02`):**
   - Symmetric uniform quantization to `[-7, 7]` with $\Delta = s / 7$, packed 2 nibbles per byte (`ceil(d / 2)` bytes), giving **8×** vector compression vs `float32`.
   - Worst-case $L_2$ error bound: $\|\hat{v} - v\|_2 \le \frac{\sqrt{d}}{14} s$.
5. **Signed Codebook Manifest (`nacp/manifest.py`):**
   - Canonical CBOR manifest `{codebook_id, dim, labels, vectors_b64}` signed with the publisher's Ed25519 key.
