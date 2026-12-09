# Neuralese Agent Communication Protocol (NACP) — Spec v0.1.1

**Status:** Draft Standard v0.1.1 (Amended)  
**Workspace:** Translating Neuralese  
**Scope:** Open, vendor-neutral wire format, mathematical common reference space, cryptographic security model, and decoupled glass-box auditability for Agent-to-Agent latent communication.

> **v0.1.1 Amendments:** (1) Decoupled audit plane via parallel `AUDIT_RECORD` (`0x09`) packet; (2) `sender_id` expanded to 16 bytes (56-byte header); (3) Mandatory AEAD (plaintext wire mode removed); (4) Handshake explicitly deferred to v0.2 (pre-shared `SRK` assumed); (5) `int4` deferred to v0.2; (6) Added `MAX_PAYLOAD_LEN = 65535` DoS guard.

---

## 1. Design Philosophy & Core Principles

1. **Open Protocol, Secret Keys:** The wire format, opcodes, alignment math, and framing are completely open and auditable. Confidentiality and access control live exclusively in cryptographic keys (session keys and authorized audit keys), never in "security through obscurity."
2. **Dual-Plane Efficiency:** Agents exchange quantized latent vectors (continuous semantic meaning) paired with deterministic symbolic opcodes (control flow and state transitions), bypassing slow, lossy natural-language tokenization.
3. **Glass-Box Oversight by Design:** Every message can be decoded into a human-readable trace by authorized operators/auditors holding an **Audit Key** or via policy-enforced trace hooks (`TRACE_REQ`), directly addressing governance and supervision requirements.

---

## 2. Packet Wire Format (56-Byte Fixed Header + Payload + 16-Byte MAC)

All multi-byte integers are encoded in **big-endian (network byte order)**.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    version    |    opcode     |             flags             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
+                       sender_id (16B)                         +
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       session_id (8B)                         +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                        seq_no (8B)                            +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                         nonce (12B)                           +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        payload_len (4B)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         reserved (4B)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   payload (payload_len bytes)                 |
|                  (Mandatory AEAD Ciphertext)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       mac / tag (16B)                         +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.1 Header Fields (56 Bytes)

| Field | Size | Type | Description |
| :--- | :--- | :--- | :--- |
| `version` | 1B | `uint8` | Protocol version. Must be `0x01` for Spec v0.1.x. |
| `opcode` | 1B | `uint8` | Agent operation code (see Section 3). |
| `flags` | 2B | `uint16` | Bitmask: `0x0001` `TRACE_REQUIRED` (parallel `AUDIT_RECORD` MUST be emitted), `0x0002` `ENCRYPTED` (MUST be `1` in v0.1.1), `0x0004` `HAS_AUDIT_ENVELOPE` (indicates a parallel `AUDIT_RECORD` exists for this packet), `0x0008` `COMPRESSED`. Bits 4–15 reserved (`0`). |
| `sender_id` | 16B | `bytes[16]` | Truncated SHA-256 (`SHA256(agent_ed25519_pubkey)[:16]`), providing 128-bit identity collision resistance. |
| `session_id` | 8B | `bytes[8]` | Unique 64-bit session identifier. |
| `seq_no` | 8B | `uint64` | Strictly monotonic per-sender counter starting at `1`. Used for replay protection. |
| `nonce` | 12B | `bytes[12]` | AEAD nonce constructed deterministically as `sender_salt (4B) || seq_no (8B)`. |
| `payload_len` | 4B | `uint32` | Byte length of `payload` (excluding the 16-byte `mac`). MUST satisfy `payload_len <= 65535` (64 KiB DoS guard). |
| `reserved` | 4B | `uint32` | Must be `0x00000000` in v0.1.1. |

### 2.2 Payload Structure (Before Encryption)

```text
+---------------+-------------------+--------------+--------------+---------+
| codebook_id   | alignment_map_id  | confidence   | quant_scheme | dim     |
| uint32 (4B)   | uint32 (4B)       | uint16 (2B)  | uint8 (1B)   | uint16  |
+---------------+-------------------+--------------+--------------+---------+
| scale (f32)   | vector_bytes (variable)          | aux_len (2B) | aux...  |
+---------------+----------------------------------+--------------+---------+
```

- `codebook_id` (`uint32`): Identifies the shared semantic concept basis used for human-readable trace projection.
- `alignment_map_id` (`uint32`): Identifies the projection map from the sender's native latent space into the Common Reference Space.
- `confidence` (`uint16`): Fixed-point confidence in `[0, 65535]`, representing $c = \text{confidence} / 65535.0 \in [0.0, 1.0]$.
- `quant_scheme` (`uint8`):
  - `0x01`: Symmetric uniform `int8` quantization (`dim` bytes).
  - `0x03`: Unquantized IEEE 754 `float16` (`2 * dim` bytes).
  *(Note: `0x02` `int4` is reserved for v0.2.)*
- `dim` (`uint16`): Dimension $d$ of the Common Reference Space (recommended: `128`, `256`, or `512`).
- `scale` (`float32`): Quantization scale factor $s = \max_i |v_i|$.
- `vector_bytes`: Quantized vector components.
- `aux_len` (`uint16`) + `aux_data` (`aux_len` bytes): Optional structured metadata (opaque bytes in v0.1.1; deterministic CBOR RFC 8949 §4.2 recommended for v0.2).

---

## 3. Agent Opcode Set (v0.1 Minimal Core)

| Opcode | Hex | Semantics | Expected `aux_data` |
| :--- | :--- | :--- | :--- |
| `INTENT` | `0x01` | Declares an agent's goal, task objective, or routing intent. | Optional task/priority tag. |
| `QUERY` | `0x02` | Requests information, state, or latent context from peer. | Optional query filter / constraint. |
| `PROPOSE` | `0x03` | Proposes an action, plan, or hypothesis with confidence score. | Optional proposal ID / deadline. |
| `ACCEPT` | `0x04` | Accepts a prior `PROPOSE` or `TOOL_CALL` (references `seq_no`). | `ref_seq_no (uint64)`. |
| `REJECT` | `0x05` | Rejects a prior proposal with latent reason vector. | `ref_seq_no (uint64)` + reason code. |
| `STATE_DELTA` | `0x06` | Transmits an incremental state/memory update rather than full context. | Delta key-value patch. |
| `TOOL_CALL` | `0x07` | Delegates or invokes a structured tool/capability. | Tool ID + structured arguments. |
| `TRACE_REQ` | `0x08` | Requests an audit trace for a prior packet (`ref_seq_no`). | `ref_seq_no (uint64)`. |
| `AUDIT_RECORD` | `0x09` | Parallel audit-plane packet encrypted under `K_audit` (never `K_tx`). | See Section 6.2. |

---

## 4. Common Reference Space (CRS) & Quantization Math

### 4.1 Shared Latent Space
Let $\mathcal{S} = \mathbb{R}^d$ be the **Common Reference Space** (equipped with Euclidean/cosine geometry, normalized to unit hypersphere $\mathbb{S}^{d-1}$ before quantization).

An agent $A$ with native hidden representation $h_A \in \mathbb{R}^{d_A}$ maps into $\mathcal{S}$ using an alignment operator $W_A \in \mathbb{R}^{d \times d_A}$:

$$v = \frac{W_A h_A}{\|W_A h_A\|_2} \in \mathbb{S}^{d-1}$$

For heterogeneous models, $W_A$ is trained via Procrustes / orthogonal alignment or linear ridge regression on a shared anchor set of concepts, minimizing cross-model cosine distortion.

### 4.2 Symmetric Uniform Quantization (`int8`, `quant_scheme = 0x01`)
Given $v \in \mathbb{R}^d$ and $s = \max_{1 \le i \le d} |v_i|$ (with $s > 0$):

$$\Delta = \frac{s}{127}, \qquad q_i = \text{clip}\left(\text{round}\left(\frac{v_i}{\Delta}\right), -127, 127\right) \in \mathbb{Z}$$

Dequantization reconstructs $\hat{v}_i = q_i \cdot \Delta$.

### 4.3 Quantization Error Bounds
For each coordinate $i$, the rounding error satisfies $|\hat{v}_i - v_i| \le \frac{\Delta}{2} = \frac{s}{254}$. Therefore, the $L_2$ reconstruction error is strictly bounded by:

$$\|\hat{v} - v\|_2 \le \frac{\sqrt{d}}{254} \cdot s \le \frac{\sqrt{d}}{254}$$

(since $\|v\|_2 = 1 \implies s \le 1$). For $d = 256$, $\|\hat{v} - v\|_2 \le \frac{16}{254} \approx 0.063$ worst-case (and typically $< 0.02$ RMS), preserving $>99.8\%$ cosine similarity while shrinking a `float32` vector by **4×** (from $1024\text{ B}$ to $256\text{ B} + 4\text{ B}$ scale).

---

## 5. Security, Key Hierarchy & Replay Protection

### 5.1 AEAD Cipher Suite
- **Primary:** `ChaCha20-Poly1305` (RFC 8439) — fast in software without AES-NI, constant-time.
- **Secondary:** `AES-256-GCM` — hardware-accelerated option.
- **AAD Binding:** The **entire 56-byte Header** MUST be passed as Additional Authenticated Data (`AAD`) to the AEAD function. Any modification to `version`, `opcode`, `flags`, `sender_id`, `session_id`, `seq_no`, `nonce`, or `payload_len` causes immediate MAC verification failure.
- **Mandatory Encryption:** Plaintext wire mode is disallowed in v0.1.1 (`flags & 0x0002` MUST be `1` for all traffic packets; `AUDIT_RECORD` packets are encrypted under `K_audit`).

### 5.2 Key Hierarchy (HKDF-SHA256)
*(Handshake Scope Note: Session key negotiation via X25519 ECDH + Ed25519 mutual signatures is deferred to v0.2. Spec v0.1.1 assumes a pre-shared `SRK` and `sender_salt` provisioned out-of-band per session.)*

1. **Agent Identity Keypair (`IK_A`):** Long-term Ed25519 signing keypair used to derive `sender_id = SHA256(IK_A_pub)[:16]`.
2. **Session Root Key (`SRK`):** 256-bit pre-shared session root key.
3. **Directional Traffic Keys:**
   - `K_tx = HKDF-Expand(SRK, "nacp-v1-tx" || sender_id || session_id, 32)`
4. **Authorized Audit Key (`K_audit`):**
   - Separate 256-bit symmetric key (or X25519 sealed-box public key in v0.2) held by the authorized operator/auditor.
   - Used exclusively to encrypt/decrypt parallel `AUDIT_RECORD` (`0x09`) packets, allowing full glass-box inspection **without** exposing `SRK` or `K_tx` to auditors, and **without** allowing passive eavesdroppers to read wire traffic.

### 5.3 Replay Protection & Nonce Rules
- `seq_no` MUST start at `1` and strictly increment by `1` per packet sent by `sender_id` in `session_id`.
- Receivers MUST reject any packet where `seq_no <= last_seen_seq_no` (or outside a bounded sliding replay window if out-of-order UDP transport is used).
- `nonce` = `sender_salt (4B) || seq_no (8B)`, guaranteeing nonce uniqueness under `(K_tx, session_id)`.

---

## 6. Decoupled Glass-Box Trace & Auditability

To ensure Neuralese never becomes an unmonitorable "black box" while preserving strict separation between traffic keys (`K_tx`) and audit keys (`K_audit`):

### 6.1 Semantic Codebook Projection
Every `codebook_id` defines an orthonormal or sparse dictionary of concept basis vectors $\{c_1, \dots, c_M\} \subset \mathbb{S}^{d-1}$ with human-readable labels. A decoder reconstructs $\hat{v}$ and extracts top-$k$ concept weights $\langle \hat{v}, c_j \rangle$.

### 6.2 Dual-Channel `AUDIT_RECORD` (`0x09`)
1. When policy requires human oversight (`flags & 0x0001` `TRACE_REQUIRED`), the sender MUST set `HAS_AUDIT_ENVELOPE` (`0x0004`) on the main traffic packet and emit a parallel `AUDIT_RECORD` (`0x09`) packet encrypted under **`K_audit`** (with the 56-byte `AUDIT_RECORD` header as AAD).
2. The `AUDIT_RECORD` payload carries:
   - `ref_session_id` (`8B`), `ref_seq_no` (`8B`), `ref_opcode` (`1B`), `main_mac_hash` (`32B` = `SHA256(main_packet_mac)`),
   - the quantized latent vector (or top-$k$ codebook concept activations), and
   - an optional human-readable summary string.
3. The auditor correlates the traffic packet and `AUDIT_RECORD` via `(session_id, seq_no, main_mac_hash)` and decodes the trace using `K_audit` + `codebook_id` **without ever possessing `SRK` or `K_tx`**.

---

## 7. Conformance & Test Vectors Plan (Next: Path 1)

Any compliant v0.1.1 implementation MUST pass deterministic test vectors covering:
1. Header serialization/deserialization (exact 56-byte big-endian layout).
2. `int8` quantization/dequantization and verified $L_2$ error bound $\|\hat{v} - v\|_2 \le \frac{\sqrt{d}}{254} s$.
3. `ChaCha20-Poly1305` AEAD encryption/decryption with 56-byte header AAD and tamper rejection.
4. Replay rejection on duplicate or regressive `seq_no`.
5. Dual-channel `AUDIT_RECORD` (`0x09`) correlation and glass-box decoding using `K_audit` without `K_tx`.
