"""单机容量基线：分位统计、各套件结构与小规模真实执行（§7.4 本机参考）。"""

from __future__ import annotations

from campus_aegis.observability.bench import percentile, run_suite, summarize


def test_percentile_and_summary_monotonic():
    samples = [float(i) for i in range(1, 101)]
    assert percentile(samples, 50) == 50.0
    assert percentile(samples, 95) == 95.0
    assert percentile(samples, 99) == 99.0
    summary = summarize(samples)
    assert summary["count"] == 100
    assert summary["p50_ms"] <= summary["p95_ms"] <= summary["p99_ms"] <= summary["max_ms"]
    assert summarize([])["count"] == 0


def test_graph_write_and_read_suites(settings, tmp_path):
    isolated = settings.model_copy(deep=True)
    isolated.graph.backend = "sqlite"
    isolated.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    result = run_suite(isolated, suites=["graph_write", "graph_read"], scale=0.1)
    write = result["suites"]["graph_write"]
    assert write["operations"] > 0 and write["ops_per_s"] > 0
    read = result["suites"]["graph_read"]
    assert read["queries"] >= 10 and read["latency"]["count"] == read["queries"]
    assert read["empty_results"] == 0


def test_jobs_and_ingest_suites(settings, tmp_path, container):
    isolated = settings.model_copy(deep=True)
    isolated.jobs.database_path = str(tmp_path / "jobs.sqlite3")
    result = run_suite(isolated, suites=["jobs", "ingest"], scale=0.1, container=container)
    jobs = result["suites"]["jobs"]
    assert jobs["jobs"] >= 10 and jobs["jobs_per_s"] > 0
    ingest = result["suites"]["ingest"]
    assert ingest["records"] >= 10 and ingest["records_per_s"] > 0


def test_api_suite_real_http(settings, container):
    result = run_suite(settings, suites=["api"], scale=0.1, container=container)
    api = result["suites"]["api"]
    assert api["port"] > 0
    health = api["endpoints"]["health"]
    assert health["status_codes"] == {"200": health["latency"]["count"]}
    assert health["latency"]["p95_ms"] < 5000
    graph = api["endpoints"]["graph_subgraph"]
    assert graph["status_codes"] == {"200": graph["latency"]["count"]}
