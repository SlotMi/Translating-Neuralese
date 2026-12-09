# Tier 3 Design: vLLM & SGLang Hidden-State Hooks

**Status:** Architecture Design (`v0.3+`)

## Goal
Bypass autoregressive text token generation completely when an LLM agent communicates with another LLM agent, extracting the pre-unembedding residual stream $h_L \in \mathbb{R}^{d_{\text{model}}}$ directly from the inference engine and injecting incoming NACP vectors into the peer's KV-prefix or soft-prompt slots.

## Hook Points
1. **Egress Hook (Sender Engine):**
   - Attach a PyTorch forward hook on the final `RMSNorm` / `LayerNorm` before `lm_head`.
   - Project $h_L \mapsto v = \frac{W_A h_L}{\|W_A h_L\|_2} \in \mathbb{S}^{d-1}$, quantize (`int8`/`int4`), and emit an NACP packet.
   - Skip `lm_head` + sampling loop (eliminates $N_{\text{tokens}}$ sequential decode steps).
2. **Ingress Hook (Receiver Engine):**
   - Decode NACP vector $\hat{v}$, invert via $W_B^{-1} \hat{v} \in \mathbb{R}^{d_{\text{model}}}$, and prepend as a 1-token continuous soft-prompt embedding in vLLM `inputs_embeds` / SGLang `Req.input_embeds`.
