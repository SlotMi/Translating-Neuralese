# Why NACP? (60-Second Executive Brief)

## The Problem You Are Paying For Today

Multi-agent AI systems waste **thousands of LLM tokens and hundreds of milliseconds per turn** serializing internal model states into verbose JSON and English prose just so another AI agent can parse it back into numbers.

Meanwhile, enterprise security teams block raw agent-to-agent latent communication ("Neuralese") for one reason: **"If humans can't audit it, we can't ship it."**

---

## The NACP Solution

**NACP (Neuralese Agent Communication Protocol)** lets AI agents exchange quantized latent vectors directly—with **zero text tokens on the wire**—while giving security & compliance teams a **cryptographically bound Glass-Box Audit Trail**.

Run one command to verify the numbers locally in under 10 seconds:

```powershell
make bench
# or: .\.venv\Scripts\python.exe -m nacp.bench --workflow multi-agent-rag --turns 10 --dim 256
```

### Verified Output (`10-Turn Multi-Agent Workflow`, `dim = 256`, `int8`)

- **Text Tokens:** `100%` eliminated on the agent-to-agent wire (`0` text tokens vs. thousands of JSON tokens)
- **Wire Size:** **6.9× smaller** (`int8`) to **10.9× smaller** (`int4`) than compact JSON
- **Serialization + Crypto Latency:** **4.6× faster** (`int8`) to **6.2× faster** (`float16`)
- **Semantic Fidelity:** `0.999977` cosine similarity (`int8`) | `0.9945` cross-model (`384-d` $\leftrightarrow$ `768-d`)
- **Compliance & Audit:** **100% traced** via parallel `X25519` sealed-box `AUDIT_RECORD` (`MAC_OK=True`)

---

## Enterprise Readiness Checklist

- **License:** [Apache 2.0](LICENSE) (permissive, commercial-friendly)
- **Integrations:** Drop-in bridges for **MCP** & **A2A** in [`nacp/adapters.py`](nacp/adapters.py)
- **Security:** Formal threat model in [SECURITY.md](SECURITY.md) (`ChaCha20-Poly1305`, `X25519 + Ed25519`)
- **Specification & Conformance:** [SPEC-v0.1.md](docs/SPEC-v0.1.md), [SPEC-v0.2.md](docs/SPEC-v0.2.md), and `16` passing tests in [`tests/`](tests/)
