# Tier 3 Design: Learned Latent Codec & Experiment Plan

**Status:** Research Plan (`v0.3+`)

## Motivation
Uniform scalar quantization (`int8` = 4×, `int4` = 8×) treats every coordinate in $\mathbb{S}^{d-1}$ independently. A **Learned Residual Vector Quantizer (RVQ)** or **Sparse Autoencoder (SAE) Codec** exploits anisotropic correlations in real LLM hidden states to achieve **16×–32× compression** at $\cos(\hat{v}, v) > 0.99$.

## Experiment Matrix
1. **Baselines:** NACP `float16`, `int8`, `int4` (current `nacp/quantize.py`).
2. **Candidate:** 2-stage RVQ (`codebook_size = 4096`, `12 bits × 8 sub-vectors = 12 bytes/vector`).
3. **Evaluation Metrics:**
   - Reconstruction cosine similarity $\cos(\hat{v}, v)$ and $L_2$ error.
   - Downstream multi-agent task accuracy (pass@1 on GSM8K / HotpotQA agent handoffs).
   - Glass-Box interpretability: direct alignment of SAE features with `Codebook` labels.
