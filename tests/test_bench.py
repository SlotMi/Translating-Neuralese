from nacp.bench import run_workflow_bench


def test_workflow_bench_smoke():
    res = run_workflow_bench(turns=4, dim=128, quant="int8", iters=2)
    assert res["wire_ratio"] > 3.0
    assert res["mean_cos"] > 0.99
    assert res["audit_pct"] == 100.0
