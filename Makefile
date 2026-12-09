PYTHON ?= .\.venv\Scripts\python.exe
PYTEST ?= .\.venv\Scripts\pytest.exe

.PHONY: bench test conformance demo dashboard

bench:
	$(PYTHON) -m nacp.bench --workflow multi-agent-rag --turns 10 --dim 256 --quant int8

test:
	$(PYTEST) -v

conformance:
	$(PYTHON) -m nacp.conformance

demo:
	$(PYTHON) examples\real_embeddings_demo.py --provider offline

dashboard:
	$(PYTHON) -m nacp.dashboard
