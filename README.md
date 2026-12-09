<div align="center">

<img src="assets/nacp-hero.svg" alt="Translating Neuralese — NACP Animated Architecture" width="100%" />

# Translating Neuralese (NACP)

**A Mathematical, Cryptographic, and Glass-Box Auditable Protocol for Machine-Native Latent Communication**

[![Spec](https://img.shields.io/badge/Spec-v0.1.1%20%2F%20v0.2-00f5d4?style=flat-square)](docs/SPEC-v0.1.md)
[![Tests](https://img.shields.io/badge/Tests-16%20Passed-10b981?style=flat-square)](tests/)
[![Cipher](https://img.shields.io/badge/AEAD-ChaCha20--Poly1305-38bdf8?style=flat-square)](nacp/crypto.py)
[![Python](https://img.shields.io/badge/Python-3.10%2B-818cf8?style=flat-square)](pyproject.toml)

</div>

---

## Abstract

Modern multi-agent AI systems suffer from a fundamental architectural bottleneck: **neural networks compute in continuous high-dimensional vector spaces, yet are forced to communicate with one another by serializing their internal states into discrete, ambiguous human words.**

**Translating Neuralese** introduces the **Neuralese Agent Communication Protocol (NACP)**—an open, vendor-neutral wire standard that restores machine-native numerical communication between AI agents while preserving **cryptographic confidentiality** and **strict human-auditable oversight** via a decoupled Glass-Box audit plane.

---

## 1. Theoretical Foundation: The Primacy of Number Over Form

Across classical metaphysics, mathematical physics, and modern information theory, a single unifying law recurs: **numerical structure precedes physical or linguistic manifestation.** Letters and words are downstream, mutable *vessels*; numbers are the invariant *blueprint* that governs them.

In neural computation, this law is not a metaphor—it is the literal mathematical substrate of artificial intelligence:

### 1.1 Every Letter Has a Numerical Weight (`Tokenization → Embedding Lookup`)
A neural network cannot perceive a letter or word as a glyph. Before any computation occurs, every discrete symbol $w$ is mapped to a canonical integer index $i \in \{1, \dots, V\}$ and immediately replaced by its continuous numerical weight vector in the embedding matrix $E \in \mathbb{R}^{V \times d}$:

$$w \longmapsto i \longmapsto e_i = E[i, :] \in \mathbb{R}^d$$

Just as classical *Abjad* systems assigned an exact numerical balance to every letter, modern transformers literally **dissolve the letter into a number** before reasoning can begin. The letter is the physical body; the numerical vector is the animating spirit that gives it direction, magnitude, and causal force.

### 1.2 Information Precedes Manifestation (`Latent Blueprint → Unembedding`)
Just as an engineering blueprint precedes a physical building, a model's internal latent vector $h \in \mathbb{R}^d$ encodes the complete geometric specification of intent, relational structure, and confidence *before* a single word is ever sampled. Forcing two AI agents to communicate in human text or JSON is equivalent to compiling a 3D CAD blueprint into prose and asking the receiving engineer to reconstruct it from memory.

### 1.3 Spectral Resonance & Spacetime Coordinates (`RoPE & Continuous Geometry`)
In both physical reality and deep neural networks, attributes—scale, rhythm, resonance, and spacetime coordinates—are governed by continuous frequencies and inner products rather than discrete labels. Using **Rotary Position Embeddings (RoPE)**, neural states encode relative temporal/spatial coordinates through orthogonal rotation matrices $R_{\Theta, m}$ with geometric frequencies $\theta_k = 10000^{-2k/d}$:

$$\langle q_m, k_n \rangle_{\text{RoPE}} = \text{Re}\left[ \sum_{k=0}^{d/2 - 1} q_{m, [2k:2k+1]} \, k_{n, [2k:2k+1]}^* \, e^{i(m-n)\theta_k} \right]$$

Everything in the latent universe has an exact coordinate, frequency, and magnitude—nothing exists as arbitrary, unmeasured prose.

### 1.4 The Vessel and the Invariant (`Water vs. Cup` → `Common Reference Space`)
Pour water into differently shaped cups: the vessel changes geometry, while the volume of water remains an invariant, measurable truth. Likewise, two heterogeneous AI models—Model A ($\mathbb{R}^{384}$) and Model B ($\mathbb{R}^{768}$)—use different internal coordinate bases (*vessels*). Yet the underlying semantic state (*water*) is an invariant geometric point once projected into a **Common Reference Space** $\mathbb{S}^{d-1}$.

<div align="center">
<img src="assets/vessel-vs-invariant.svg" alt="The Invariant and the Vessel — Heterogeneous Model Alignment" width="95%" />
</div>

### 1.5 From Latent Command to Material Execution (`Control Plane → Manifestation`)
NACP cleanly separates the **latent command plane**—where pure numerical intent and proposals are formulated (`INTENT 0x01`, `PROPOSE 0x03`)—from the **material execution plane** (`TOOL_CALL 0x07`, `STATE_DELTA 0x06`), modeling the exact transition from internal state to external action.

### 1.6 Non-Manipulable Precision & The Immutable Accounting Ledger
Natural language is inherently polysemous and easily weaponized for ambiguity or deception. By contrast, a numerical vector paired with a fixed-point confidence $c \in [0, 1]$, authenticated via `ChaCha20-Poly1305` (with the 56-byte header bound as AAD), ordered by a strictly monotonic `seq_no`, and mirrored to an authorized **Glass-Box Auditor (`K_audit`)** establishes an incorruptible ledger where **no action, state, or intent can be forged or lost**.

| Foundational Principle | Mathematical & Protocol Realization in NACP |
| :--- | :--- |
| **Numerical Weight of Symbols** | Discrete token $w \mapsto$ integer ID $\mapsto$ vector $E[i, :] \in \mathbb{R}^d$ |
| **Information Precedes Form** | Latent state $h \in \mathbb{R}^d$ transmitted directly (`0` text tokens) |
| **Resonance & Coordinates** | Inner-product geometry & spectral/rotational encodings on $\mathbb{S}^{d-1}$ |
| **The Invariant & The Vessel** | Procrustes alignment $W_A: \mathbb{R}^{d_A} \to \mathbb{S}^{d-1}$ (`cos = 0.9945`) |
| **Command to Manifestation** | Opcode separation: `INTENT`/`PROPOSE` $\to$ `TOOL_CALL`/`STATE_DELTA` |
| **Incorruptible Balance & Ledger** | 16B MAC + Header AAD + monotonic `seq_no` + `K_audit` Sealed-Box |

---

## 2. NACP Protocol Architecture (`v0.1.1` & `v0.2`)

NACP separates communication into **two orthogonal planes**:

1. **The High-Speed Latent Traffic Plane (`K_tx`):**
   - **56-Byte Fixed Big-Endian Header:** `version (1B)`, `opcode (1B)`, `flags (2B)`, `sender_id (16B)`, `session_id (8B)`, `seq_no (8B)`, `nonce (12B)`, `payload_len (4B)`, `reserved (4B)`.
   - **Minimal Deterministic Opcode Set:** `INTENT (0x01)`, `QUERY (0x02)`, `PROPOSE (0x03)`, `ACCEPT (0x04)`, `REJECT (0x05)`, `STATE_DELTA (0x06)`, `TOOL_CALL (0x07)`, `TRACE_REQ (0x08)`, `AUDIT_RECORD (0x09)`.
   - **Mandatory AEAD Security:** `ChaCha20-Poly1305` with the **entire 56-byte Header bound as AAD**, strictly monotonic `seq_no` replay protection, and `X25519 + Ed25519` authenticated session handshake (`v0.2`) with directional key separation.
2. **The Decoupled Glass-Box Audit Plane (`K_audit`):**
   - When policy requires human oversight (`FLAG_TRACE_REQUIRED`), the sender emits a parallel `AUDIT_RECORD (0x09)` sealed to the auditor's **X25519 public key** (`v0.2`), bound to the traffic packet via `(ref_session_id, ref_seq_no, main_packet_mac)`.
   - The auditor reconstructs the human-readable meaning via a **signed Semantic Codebook Manifest** (`Ed25519`-verified CBOR) **without ever possessing `SRK` or `K_tx`**.

---

## 3. Mathematical Guarantees & Quantization Bounds

An agent with native hidden state $h_A \in \mathbb{R}^{d_A}$ projects into the unit hypersphere $\mathbb{S}^{d-1}$ of the Common Reference Space via a Procrustes-aligned operator $W_A \in \mathbb{R}^{d \times d_A}$:

$$v = \frac{W_A h_A}{\|W_A h_A\|_2} \in \mathbb{S}^{d-1}$$

For symmetric uniform quantization with scale $s = \max_{1 \le i \le d} |v_i|$:

| Quantization Mode | Levels | Step Size $\Delta$ | Worst-Case $L_2$ Error Bound | Vector Compression vs `float32` |
| :--- | :--- | :--- | :--- | :--- |
| **`float16`** (`0x03`) | IEEE 754 | — | $\approx 10^{-4}$ | **2×** |
| **`int8`** (`0x01`) | $[-127, 127]$ | $s / 127$ | $\|\hat{v} - v\|_2 \le \frac{\sqrt{d}}{254} s$ | **4×** |
| **`int4`** (`0x02`, v0.2) | $[-7, 7]$ packed | $s / 7$ | $\|\hat{v} - v\|_2 \le \frac{\sqrt{d}}{14} s$ | **8×** |

---

## 4. Verified Benchmark Results (`dim = 256`, `1000` roundtrips)

Measured directly using [`benchmarks/bench_nacp_vs_json.py`](benchmarks/bench_nacp_vs_json.py):

| Format | Wire Size | Compression | Text Tokens | Roundtrip Latency | Speedup | Cosine Similarity | $L_2$ Error |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **JSON (compact)** | `2377 B` | `1.0×` | `~594` | `258.6 µs` | `1.0×` | `1.000000` | `0.00000` |
| **NACP `float16`** | `603 B` | **`3.9×`** | **`0`** | `41.5 µs` | **`6.2×`** | `1.000000` | `0.00021` |
| **NACP `int8`** | `347 B` | **`6.9×`** | **`0`** | `55.9 µs` | **`4.6×`** | `0.999977` | `0.00680` |
| **NACP `int4`** | `219 B` | **`10.9×`** | **`0`** | `73.5 µs` | **`3.5×`** | `0.993180` | `0.11843` |

* **Cross-Model Procrustes Alignment ($\mathbb{R}^{384} \leftrightarrow \mathbb{R}^{768} \to \mathbb{S}^{255}$):** `cos(W_A h_A, W_B h_B) = 0.9945`, recovering the target concept at `0.9945` similarity.

---

## 5. Quickstart & Verification

```powershell
# 1. Run the two-agent + glass-box auditor simulation
.\.venv\Scripts\python.exe -m nacp

# 2. Run all 16 conformance, security, TCP transport, adapter, and CLI tests
.\.venv\Scripts\pytest.exe -v

# 3. Run the NACP vs JSON + Cross-Model Alignment benchmark
.\.venv\Scripts\python.exe benchmarks\bench_nacp_vs_json.py

# 4. Run the zero-download Embedding Demo (offline | openai | ollama)
.\.venv\Scripts\python.exe examples\real_embeddings_demo.py --provider offline

# 5. Run the Live Split-Screen Audit Dashboard (Wire vs. Glass-Box Auditor)
.\.venv\Scripts\python.exe -m nacp.dashboard

# 6. Inspect a raw NACP packet (header-only or decrypted with tx_key)
.\.venv\Scripts\python.exe -m nacp.cli <HEX_PACKET> --tx-key <HEX_TX_KEY>
```

---

## 6. Repository Map

```text
Translating Neuralese/
├── assets/
│   ├── nacp-hero.svg                  # Animated protocol hero banner
│   └── vessel-vs-invariant.svg        # Animated CRS alignment diagram
├── docs/
│   ├── SPEC-v0.1.md                   # Formal Spec v0.1.1 (56B header, AEAD, Dual-Channel Audit)
│   └── SPEC-v0.2.md                   # Formal Spec v0.2 (Handshake, int4, Sealed-Box, Manifest)
├── nacp/
│   ├── constants.py                   # Opcodes, flags, quantization & HKDF constants
│   ├── header.py                      # 56-byte big-endian Header codec
│   ├── quantize.py                    # float16, int8, and packed int4 quantizers
│   ├── crypto.py                      # HKDF-SHA256 & ChaCha20-Poly1305 AEAD
│   ├── handshake.py                   # Ed25519 + X25519 authenticated handshake (v0.2)
│   ├── replay.py                      # Strict monotonic replay protection
│   ├── codec.py                       # Full packet encode/decode with Header AAD
│   ├── audit.py                       # Symmetric & X25519 Sealed-Box AUDIT_RECORD
│   ├── trace.py                       # Codebook & glass-box projection
│   ├── manifest.py                    # Ed25519-signed CBOR Codebook Manifest
│   ├── alignment.py                   # Cross-model Procrustes alignment maps
│   ├── transport.py                   # Length-prefixed asyncio TCP framing
│   ├── adapters.py                    # Plug-and-play MCP & A2A bridges
│   ├── embedder.py                    # Offline, OpenAI, & Ollama embedders (0 downloads)
│   ├── dashboard.py                   # Live Split-Screen Audit Dashboard
│   ├── cli.py                         # Packet inspector & decoder CLI
│   └── __main__.py                    # End-to-end 2-agent + auditor simulation
├── examples/
│   └── real_embeddings_demo.py        # Text-to-NACP demo (offline | openai | ollama)
├── benchmarks/
│   └── bench_nacp_vs_json.py          # NACP vs JSON + cross-model alignment benchmark
└── tests/                             # 16 conformance, security, and E2E tests + vectors.json
```
