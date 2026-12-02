"""FIRST EPSS 真实情报源集成测试（外网，默认跳过）。

启用：``AEGIS_TEST_EPSS=1``（``AEGIS_REQUIRE_EPSS_TESTS=1`` 时未启用则失败）。
验证：真实 API 拉取、记录结构、游标记录实际数据日期、同日重拉幂等。
"""

from __future__ import annotations

import os

import pytest

from campus_aegis.ingestion.adapters.s12_cmdb_intel import CmdbIntelAdapter
from campus_aegis.ingestion.base import PollingRunner
from campus_aegis.ingestion.cursors import CursorStore

pytestmark = pytest.mark.network


def _enabled() -> bool:
    if os.getenv("AEGIS_TEST_EPSS") == "1":
        return True
    if os.getenv("AEGIS_REQUIRE_EPSS_TESTS") == "1":
        pytest.fail("EPSS live tests required but AEGIS_TEST_EPSS is not set")
    pytest.skip("AEGIS_TEST_EPSS 未启用（真实外网情报源集成测试）")
    return False


def test_live_epss_fetch_and_cursor(tmp_path):
    _enabled()
    adapter = CmdbIntelAdapter(config={
        "source_system": "epss",
        "base_url": "https://api.first.org",
        "path": "data/v1/epss",
        "min_interval_s": 0,
        "timeout_s": 60,
        "max_retries": 2,
    })
    store = CursorStore(tmp_path / "epss.sqlite3")
    runner = PollingRunner(adapter, store)

    first = runner.run_once(limit=5)
    assert first["records"] == 5 and first["events"] == 5
    assert first["cursor_advanced"] is True
    cursor = first["cursor"]
    assert cursor is not None and cursor.kind == "opaque" and len(cursor.value) == 10  # YYYY-MM-DD

    records, next_cursor = adapter.fetch_batch(cursor, 5)
    assert records and all(r["kind"] == "epss" and r["cve"].startswith("CVE-") for r in records)
    assert 0.0 <= float(records[0]["epss"]) <= 1.0
    # 同日快照幂等：游标值不变
    assert next_cursor is not None and next_cursor.value == cursor.value


def test_live_nvd_incremental_fetch(tmp_path):
    """NVD CVE 2.0 API 增量拉取（真实外网，AEGIS_TEST_NVD=1 启用）。"""

    if os.getenv("AEGIS_TEST_NVD") != "1":
        if os.getenv("AEGIS_REQUIRE_NVD_TESTS") == "1":
            pytest.fail("NVD live tests required but AEGIS_TEST_NVD is not set")
        pytest.skip("AEGIS_TEST_NVD 未启用（真实外网情报源集成测试）")
    adapter = CmdbIntelAdapter(config={
        "source_system": "nvd",
        "base_url": "https://services.nvd.nist.gov",
        "path": "rest/json/cves/2.0",
        "min_interval_s": 0,
        "timeout_s": 60,
        "max_retries": 2,
    })
    store = CursorStore(tmp_path / "nvd.sqlite3")
    runner = PollingRunner(adapter, store)
    first = runner.run_once(limit=3)
    assert first["records"] == 3 and first["events"] == 3
    assert first["cursor_advanced"] is True

    second = runner.run_once(limit=3)
    assert second["records"] == 3
    # 增量窗口内游标单调前进（重叠窗口允许重复，但时间戳只增不减）
    assert second["cursor"].value >= first["cursor"].value
