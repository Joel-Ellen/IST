"""NebulaGraph 后端契约测试（注入假连接池/会话/结果集，不连接真实集群）。

假件形状以已安装 ``nebula3-python 3.8.3`` 源码为准：
``Session.execute(stmt)`` / ``Session.execute_parameter(stmt, params)``、
``Session.release()``、``ConnectionPool.init(addresses, configs, ssl_conf=None)``、
``ConnectionPool.get_session(user, password, retry_connect=True)``、
``ResultSet.is_succeeded()/error_msg()/keys()/row_size()/row_values(i)``。

覆盖本批次修复点：只读查询单语句 + 起始动词白名单 + 扩充黑名单 + LIMIT/SKIP 拒绝、
逐条 upsert、BIDIRECT、微秒 rank、写前 FETCH 合并、有界超时、hops 上限、微秒精度、
标签无法核实跳过、schema 双检与并发锁、keyset iter、close 幂等、host 去重。

性能口径：只断言 ``SubGraph.query_ms`` 为实测值，**不**宣称 5000 TPS 或 3 跳
P95≤300ms（需真实集群压测）。
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, GraphStoreError, ValidationError
from campus_aegis.graph.backends.nebula import MAX_SUBGRAPH_HOPS, NebulaGraphStore
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType

START = datetime(2024, 1, 1, tzinfo=timezone.utc)
START_MICROS = 1704067200000000
#: 同一天稍晚 1 微秒，用于验证 rank 使用微秒而不是秒。
START_PLUS_1US = 1704067200000001


# --------------------------------------------------------------------------------------
# 假驱动（形状对齐 nebula3.gclient.net.Session / ConnectionPool / nebula3.data.ResultSet）
# --------------------------------------------------------------------------------------
class FakeResultSet:
    """``nebula3.data.ResultSet`` 替身。"""

    def __init__(self, rows: list[dict] | None = None, error: str | None = None) -> None:
        self._rows = [dict(row) for row in (rows or [])]
        self._error = error
        columns: list[str] = []
        for row in self._rows:
            for key in row:
                if key not in columns:
                    columns.append(key)
        self._columns = columns

    def is_succeeded(self) -> bool:
        return self._error is None

    def error_msg(self) -> str:
        return "" if self._error is None else self._error

    def keys(self) -> list[str]:
        return list(self._columns)

    def row_size(self) -> int:
        return len(self._rows)

    def row_values(self, row_index: int) -> list:
        return [self._rows[row_index].get(column) for column in self._columns]

    def rows(self) -> list[dict]:
        return list(self._rows)


class FakeSession:
    """``nebula3.gclient.net.Session`` 替身：记录语句并按语句注入结果/失败/延迟。"""

    def __init__(self, handler=None, *, error_on=None, delays: dict[str, float] | None = None) -> None:
        self.handler = handler
        self.error_on = error_on
        self.delays = delays or {}
        self.statements: list[str] = []
        self.parameter_calls: list[tuple[str, dict]] = []
        self.release_calls = 0

    def _delay(self, statement: str) -> None:
        delay = self.delays.get(statement)
        if delay:
            time.sleep(delay)

    def _run(self, statement: str, parameters: dict | None) -> FakeResultSet:
        self.statements.append(statement)
        self._delay(statement)
        if self.error_on is not None and self.error_on(statement):
            return FakeResultSet(error="fake execution error")
        if self.handler is not None:
            result = self.handler(statement, parameters)
            if result is not None:
                return result
        return FakeResultSet()

    def execute(self, statement: str) -> FakeResultSet:
        return self._run(statement, None)

    def execute_parameter(self, statement: str, parameters: dict) -> FakeResultSet:
        self.parameter_calls.append((statement, dict(parameters)))
        return self._run(statement, dict(parameters))

    def release(self) -> None:
        self.release_calls += 1


class FakePool:
    """``nebula3.gclient.net.ConnectionPool`` 替身。"""

    def __init__(
        self,
        session: FakeSession | None = None,
        *,
        session_error: Exception | None = None,
        get_session_delay: float = 0.0,
    ) -> None:
        self.session = session or FakeSession()
        self.session_error = session_error
        self.get_session_delay = get_session_delay
        self.get_session_calls: list[tuple[str, str]] = []
        self.close_calls = 0

    def get_session(self, user_name: str, password: str, retry_connect: bool = True) -> FakeSession:
        self.get_session_calls.append((user_name, password))
        if self.get_session_delay:
            time.sleep(self.get_session_delay)
        if self.session_error is not None:
            raise self.session_error
        return self.session

    def close(self) -> None:
        self.close_calls += 1


# --------------------------------------------------------------------------------------
# 辅助
# --------------------------------------------------------------------------------------
def settings_for(
    hosts: str = "127.0.0.1:9669",
    *,
    password: str = "",
    profile: str = "local",
    space: str = "campus_aegis",
):
    settings = load_settings()
    settings.app.runtime_profile = profile
    settings.graph.backend = "nebula"
    settings.graph.nebula_hosts = hosts
    settings.graph.nebula_space = space
    settings.graph.nebula_user = "root"
    settings.graph.nebula_password = password
    return settings


def make_store(session: FakeSession | None = None, **kwargs):
    session = session or FakeSession()
    pool = FakePool(session)
    store = NebulaGraphStore(settings_for(**kwargs), pool_factory=lambda: pool)
    return store, session, pool


def upsert_statements(session: FakeSession) -> list[str]:
    return [statement for statement in session.statements if statement.startswith("UPSERT ")]


def fetch_statements(session: FakeSession) -> list[str]:
    return [statement for statement in session.statements if statement.startswith("FETCH PROP")]


def raw_node(**overrides) -> GraphNode:
    values = {
        "node_id": "a-1",
        "label": NodeLabel.ASSET,
        "props": {},
        "valid_from": START,
        "valid_to": None,
        "confidence": 1.0,
        "evidence_ids": [],
        "source": "unknown",
    }
    values.update(overrides)
    return GraphNode.model_construct(**values)


def raw_edge(**overrides) -> GraphEdge:
    values = {
        "edge_id": "edge-1",
        "rel_type": RelationType.ASSIGNED_IP,
        "src_label": NodeLabel.ASSET,
        "src_id": "a-1",
        "dst_label": NodeLabel.IP_ADDRESS,
        "dst_id": "ip-1",
        "props": {},
        "valid_from": START,
        "valid_to": None,
        "confidence": 1.0,
        "evidence_ids": [],
        "source": "unknown",
    }
    values.update(overrides)
    return GraphEdge.model_construct(**values)


def node_value(label: str, node_id: str, **props) -> dict:
    """``_node_from_value`` 接受的顶点映射（id + labels + properties）。"""

    return {
        "id": node_id,
        "vid": node_id,
        "labels": [label],
        "properties": node_props(node_id, **props),
    }


def node_props(node_id: str, **props) -> dict:
    return {
        "id": node_id,
        "props": _json_object(props),
        "valid_from": START_MICROS,
        "valid_to": None,
        "confidence": 0.9,
        "evidence_ids": '["ev-1"]',
        "source": "test",
    }


def edge_value(
    src: str,
    dst: str,
    *,
    edge_id: str = "edge-1",
    rel_type: str = "ASSIGNED_IP",
    rank: int = START_MICROS,
    **props,
) -> dict:
    return {
        "src": src,
        "dst": dst,
        "rel_type": rel_type,
        "rank": rank,
        "properties": edge_props(edge_id, **props),
    }


def edge_props(edge_id: str, **props) -> dict:
    return {
        "id": edge_id,
        "edge_id": edge_id,
        "props": _json_object(props),
        "valid_from": START_MICROS,
        "valid_to": None,
        "confidence": 0.8,
        "evidence_ids": '["ev-1"]',
        "source": "test",
    }


def fetch_row(node_id: str, **props) -> dict:
    return {"props": node_props(node_id, **props)}


def fetch_edge_row(edge_id: str, **props) -> dict:
    return {"props": edge_props(edge_id, **props)}


def _json_object(props: dict) -> str:
    return json.dumps(props, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------------------
# Schema 初始化
# --------------------------------------------------------------------------------------
def test_ensure_schema_creates_space_tags_and_edges_once():
    store, session, _ = make_store()
    store.ensure_schema()

    create_space = [s for s in session.statements if s.startswith("CREATE SPACE")]
    tag_ddl = [s for s in session.statements if s.startswith("CREATE TAG")]
    edge_ddl = [s for s in session.statements if s.startswith("CREATE EDGE")]

    assert len(create_space) == 1
    assert "vid_type=FIXED_STRING(256)" in create_space[0]
    assert len(tag_ddl) == len(GraphSchema.nodes) == 19
    assert len(edge_ddl) == len(GraphSchema.edges) == 26
    assert all("IF NOT EXISTS" in statement for statement in tag_ddl + edge_ddl)
    assert f"USE {store.space}" in session.statements
    assert any(s.startswith("DESC SPACE") for s in session.statements)

    store.ensure_schema()  # 第二次调用不得重复执行 DDL
    assert len([s for s in session.statements if s.startswith("CREATE TAG")]) == 19
    assert len([s for s in session.statements if s.startswith("CREATE EDGE")]) == 26
    assert len([s for s in session.statements if s.startswith("CREATE SPACE")]) == 1


def test_ensure_schema_waits_for_space_ready_before_ddl():
    """DESC SPACE 第一次失败（space 尚未生效）后轮询成功，再建 Tag/Edge。"""

    attempts = {"count": 0}

    def handler(statement, parameters):
        if statement.startswith("DESC SPACE"):
            attempts["count"] += 1
            if attempts["count"] < 3:
                return FakeResultSet(error="Space not existed!")
        return None

    session = FakeSession(handler)
    store, session, _ = make_store(session)
    store.space_poll_interval_s = 0.01
    store.ensure_schema()

    assert attempts["count"] >= 3
    assert len([s for s in session.statements if s.startswith("CREATE TAG")]) == 19


def test_schema_initialization_is_serialized_across_threads():
    started = threading.Event()
    release = threading.Event()

    def handler(statement, parameters):
        if statement.startswith("CREATE SPACE"):
            started.set()
            release.wait(2.0)
        return FakeResultSet()

    session = FakeSession(handler)
    store, session, _ = make_store(session)
    errors: list[BaseException] = []

    def run():
        try:
            store.ensure_schema()
        except BaseException as exc:  # pragma: no cover - 防御线程异常吞掉
            errors.append(exc)

    first = threading.Thread(target=run)
    first.start()
    assert started.wait(2.0)
    second = threading.Thread(target=run)
    second.start()
    time.sleep(0.05)
    release.set()
    first.join(5)
    second.join(5)

    assert not errors
    assert len([s for s in session.statements if s.startswith("CREATE SPACE")]) == 1
    assert len([s for s in session.statements if s.startswith("CREATE TAG")]) == 19
    assert len([s for s in session.statements if s.startswith("CREATE EDGE")]) == 26


def test_first_write_triggers_schema_but_second_write_does_not():
    store, session, pool = make_store()
    store.upsert_node(GraphNode(node_id="a-1", label=NodeLabel.ASSET))
    first_round = list(session.statements)

    assert any(s.startswith("CREATE SPACE") for s in first_round)
    assert sum(1 for s in first_round if s.startswith("CREATE TAG")) == 19
    assert sum(1 for s in first_round if s.startswith("CREATE EDGE")) == 26
    assert sum(1 for s in first_round if s.startswith("UPSERT VERTEX")) == 1
    assert pool.get_session_calls[-1] == ("root", "")

    store.upsert_node(GraphNode(node_id="a-2", label=NodeLabel.ASSET))
    second_round = session.statements[len(first_round):]
    assert not any(s.startswith("CREATE ") for s in second_round)
    assert [s for s in second_round if s.startswith("UPSERT VERTEX")]


def test_read_paths_lazy_ensure_schema():
    store, session, _ = make_store()
    store.get_node(NodeLabel.ASSET, "missing")
    assert any(s.startswith("CREATE SPACE") for s in session.statements)

    for read in (
        lambda: store.find_nodes(),
        lambda: store.neighbors("missing", direction="out"),
        lambda: store.node_count(),
        lambda: store.edge_count(),
        lambda: list(store.iter_nodes()),
        lambda: list(store.iter_edges()),
        lambda: store.snapshot(),
    ):
        read()


# --------------------------------------------------------------------------------------
# 节点写入
# --------------------------------------------------------------------------------------
def test_upsert_node_emits_fetch_then_upsert_with_microsecond_timestamp():
    store, session, _ = make_store()
    node = GraphNode(
        node_id="a-1",
        label=NodeLabel.ASSET,
        props={"name": "摄像头", "port": 554},
        valid_from=START,
        confidence=0.8,
        evidence_ids=["ev-1"],
        source="nmap",
    )
    assert store.upsert_node(node) is node

    fetches = fetch_statements(session)
    assert len(fetches) == 1 and fetches[0].startswith('FETCH PROP ON Asset "a-1"')
    statement = upsert_statements(session)[-1]
    assert statement.startswith('UPSERT VERTEX ON Asset "a-1" SET')
    assert 'props = "{\\"name\\":\\"摄像头\\",\\"port\\":554}"' in statement
    assert 'evidence_ids = "[\\"ev-1\\"]"' in statement
    assert f"valid_from = {START_MICROS}" in statement
    assert "valid_to = NULL" in statement
    assert "confidence = 0.8" in statement
    assert 'source = "nmap"' in statement


def test_upsert_node_merges_existing_like_memory_backend():
    earlier = datetime(2023, 12, 31, tzinfo=timezone.utc)
    earlier_micros = 1703980800000000

    def handler(statement, parameters):
        if statement.startswith("FETCH PROP ON Asset"):
            return FakeResultSet(
                [
                    {
                        "props": {
                            "id": "a-1",
                            "props": _json_object({"name": "old", "os": "linux"}),
                            "valid_from": earlier_micros,
                            "valid_to": None,
                            "confidence": 0.5,
                            "evidence_ids": '["ev-old","ev-shared"]',
                            "source": "old-source",
                        }
                    }
                ]
            )
        return None

    store, session, _ = make_store(FakeSession(handler))
    incoming = GraphNode(
        node_id="a-1",
        label=NodeLabel.ASSET,
        props={"name": "new", "port": 443},
        valid_from=START,
        confidence=0.9,
        evidence_ids=["ev-shared", "ev-new"],
        source="new-source",
    )
    merged = store.upsert_node(incoming)

    # valid_from 保留最早；evidence 并集去重；props 覆盖合并；其余字段以新值为准。
    assert merged.valid_from == earlier
    assert merged.evidence_ids == ["ev-old", "ev-shared", "ev-new"]
    assert merged.props == {"name": "new", "os": "linux", "port": 443}
    assert merged.confidence == 0.9 and merged.source == "new-source"
    assert merged.valid_to is None

    statement = upsert_statements(session)[-1]
    assert f"valid_from = {earlier_micros}" in statement
    assert 'evidence_ids = "[\\"ev-old\\", \\"ev-shared\\", \\"ev-new\\"]"' in statement
    assert "confidence = 0.9" in statement
    assert 'source = "new-source"' in statement


def test_upsert_node_rejects_invalid_label_and_empty_id():
    store, session, _ = make_store()

    with pytest.raises(ValidationError):
        store.upsert_node(raw_node(label="Bogus"))
    with pytest.raises(ValidationError):
        store.upsert_node(raw_node(node_id=""))

    assert not upsert_statements(session)


# --------------------------------------------------------------------------------------
# 边写入与微秒 rank
# --------------------------------------------------------------------------------------
def test_temporal_edge_rank_is_valid_from_microseconds():
    store, session, _ = make_store()
    edge = GraphEdge(
        edge_id="edge-1",
        rel_type=RelationType.ASSIGNED_IP,
        src_label=NodeLabel.ASSET,
        src_id="a-1",
        dst_label=NodeLabel.IP_ADDRESS,
        dst_id="ip-1",
        valid_from=START,
    )
    store.upsert_edge(edge)

    # 先按 edge_id 查现有边（参数化），未命中再以 valid_from 微秒分配新 rank。
    lookups = [s for s in session.statements if "e.edge_id == $eid" in s]
    assert len(lookups) == 1 and lookups[0].startswith("MATCH (s)-[e]->(d)")
    assert session.parameter_calls[0][1] == {"eid": "edge-1"}
    assert not fetch_statements(session)  # 边写入不再用 FETCH PROP
    statement = upsert_statements(session)[-1]
    assert statement.startswith(f'UPSERT EDGE ON ASSIGNED_IP "a-1" -> "ip-1" @{START_MICROS} SET')
    assert 'edge_id = "edge-1"' in statement
    assert f"valid_from = {START_MICROS}" in statement


def test_non_temporal_edge_rank_starts_at_one():
    store, session, _ = make_store()
    edge = GraphEdge(
        edge_id="loc-1",
        rel_type=RelationType.LOCATED_AT,
        src_label=NodeLabel.ASSET,
        src_id="a-1",
        dst_label=NodeLabel.SPACE,
        dst_id="sp-1",
        valid_from=START,
    )
    store.upsert_edge(edge)
    statement = upsert_statements(session)[-1]
    assert statement.startswith('UPSERT EDGE ON LOCATED_AT "a-1" -> "sp-1" @1 SET')


def test_temporal_edges_one_microsecond_apart_get_distinct_ranks():
    store, session, _ = make_store()
    first = raw_edge(edge_id="edge-old", valid_from=START)
    second = raw_edge(edge_id="edge-new", valid_from=START.replace(microsecond=1))

    store.upsert_edge(first)
    store.upsert_edge(second)

    statements = upsert_statements(session)
    assert len(statements) == 2
    assert f"@{START_MICROS} SET" in statements[0]
    assert f"@{START_MICROS + 1} SET" in statements[1]


def test_upsert_edge_merges_existing_evidence_and_reuses_existing_rank():
    earlier = datetime(2023, 12, 31, tzinfo=timezone.utc)
    earlier_micros = 1703980800000000

    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet(
                [
                    {
                        "src": "a-1",
                        "dst": "ip-1",
                        "rel_type": "ASSIGNED_IP",
                        "rank": earlier_micros,
                        "props": {
                            "id": "edge-1",
                            "edge_id": "edge-1",
                            "props": _json_object({"window": "1h"}),
                            "valid_from": earlier_micros,
                            "valid_to": None,
                            "confidence": 0.4,
                            "evidence_ids": '["ev-old"]',
                            "source": "old",
                        },
                    }
                ]
            )
        return None

    store, session, _ = make_store(FakeSession(handler))
    incoming = GraphEdge(
        edge_id="edge-1",
        rel_type=RelationType.ASSIGNED_IP,
        src_label=NodeLabel.ASSET,
        src_id="a-1",
        dst_label=NodeLabel.IP_ADDRESS,
        dst_id="ip-1",
        props={"bytes": 1024},
        valid_from=START,
        confidence=0.8,
        evidence_ids=["ev-new"],
        source="new",
    )
    merged = store.upsert_edge(incoming)

    assert merged.valid_from == earlier
    assert merged.evidence_ids == ["ev-old", "ev-new"]
    assert merged.props == {"window": "1h", "bytes": 1024}
    # 命中同端点同类型：复用原 rank，不产生“分配新 rank”的端点查询。
    assert not any("id(s) == $src" in s for s in session.statements)
    statement = upsert_statements(session)[-1]
    assert statement.startswith(f'UPSERT EDGE ON ASSIGNED_IP "a-1" -> "ip-1" @{earlier_micros} SET')


def test_upsert_edge_rejects_bad_endpoints_and_missing_required_props():
    store, session, _ = make_store()

    bad_endpoint = GraphEdge(
        edge_id="bad-1",
        rel_type=RelationType.LOCATED_AT,
        src_label=NodeLabel.ALERT,
        src_id="al-1",
        dst_label=NodeLabel.SPACE,
        dst_id="sp-1",
    )
    with pytest.raises(ValidationError):
        store.upsert_edge(bad_endpoint)

    missing_required = GraphEdge(
        edge_id="bad-2",
        rel_type=RelationType.COMMUNICATES_WITH,
        src_label=NodeLabel.ASSET,
        src_id="a-1",
        dst_label=NodeLabel.ASSET,
        dst_id="a-2",
        props={"window": "1h"},
    )
    with pytest.raises(ValidationError):
        store.upsert_edge(missing_required)
    assert not upsert_statements(session)

    ok = missing_required.model_copy(update={"props": {"window": "1h", "bytes": 1024}})
    store.upsert_edge(ok)
    assert len(upsert_statements(session)) == 1


# --------------------------------------------------------------------------------------
# 关闭时序边
# --------------------------------------------------------------------------------------
def test_close_active_edge_uses_go_then_update_with_rank():
    def handler(statement, parameters):
        if statement.startswith("GO FROM"):
            return FakeResultSet(
                [
                    {"src": "a-1", "dst": "ip-1", "rel_type": "ASSIGNED_IP", "rank": 111, "props": {"valid_to": None}},
                    {
                        "src": "a-1",
                        "dst": "ip-2",
                        "rel_type": "ASSIGNED_IP",
                        "rank": 222,
                        "props": {"valid_to": START_MICROS},
                    },
                ]
            )
        return None

    store, session, _ = make_store(FakeSession(handler))
    assert store.close_active_edge(RelationType.ASSIGNED_IP, "a-1", NodeLabel.IP_ADDRESS, at=START) == 1

    go = [s for s in session.statements if s.startswith("GO FROM")]
    assert len(go) == 1
    assert go[0].startswith('GO FROM "a-1" OVER ASSIGNED_IP')
    assert "properties(edge) AS props" in go[0]

    updates = [s for s in session.statements if s.startswith("UPDATE EDGE")]
    assert len(updates) == 1
    assert updates[0].startswith('UPDATE EDGE ON ASSIGNED_IP "a-1" -> "ip-1" @111 SET')
    assert f"valid_to = {START_MICROS}" in updates[0]

    assert store.close_active_edge(RelationType.ASSIGNED_IP, "a-1", NodeLabel.ACCOUNT, at=START) == 0
    assert len([s for s in session.statements if s.startswith("UPDATE EDGE")]) == 1
    assert store.stats()["close_label_skipped"] >= 1


def test_close_active_edge_skips_unverifiable_labels_and_bad_rank():
    """多目标 Schema + 标签还原失败/缺失：不得回退放行；rank 非法也跳过。"""

    def handler(statement, parameters):
        if statement.startswith("GO FROM"):
            return FakeResultSet(
                [
                    # 标签缺失、rank 合法 → 需要 labels(v) 核实
                    {"src": "u-1", "dst": "ip-1", "rel_type": "OWNED_BY", "rank": 10, "props": {"valid_to": None}},
                    # 标签缺失、rank 非法 → 直接跳过
                    {"src": "u-1", "dst": "org-1", "rel_type": "OWNED_BY", "rank": None, "props": {"valid_to": None}},
                    # 行内标签不匹配 → 跳过
                    {
                        "src": "u-1",
                        "dst": "ip-2",
                        "rel_type": "OWNED_BY",
                        "rank": 12,
                        "props": {"valid_to": None},
                        "dst_labels": ["Person"],
                    },
                    # 标签缺失且 labels(v) 查不到（还原失败）→ 跳过
                    {"src": "u-1", "dst": "ghost-1", "rel_type": "OWNED_BY", "rank": 13, "props": {"valid_to": None}},
                ]
            )
        if "RETURN id(v) AS vid" in statement:
            # 只返回 ip-1 的标签；org-1 还原失败（缺失）→ 必须跳过
            return FakeResultSet([{"vid": "ip-1", "labels": ["IPAddress"]}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    closed = store.close_active_edge(RelationType.OWNED_BY, "u-1", NodeLabel.IP_ADDRESS, at=START)

    assert closed == 1
    updates = [s for s in session.statements if s.startswith("UPDATE EDGE")]
    assert len(updates) == 1 and '@10 SET' in updates[0]
    stats = store.stats()
    assert stats["close_rank_skipped"] == 1
    assert stats["close_label_skipped"] >= 2


# --------------------------------------------------------------------------------------
# 读取
# --------------------------------------------------------------------------------------
def test_get_node_translates_fetch_and_parses_microseconds():
    def handler(statement, parameters):
        if statement.startswith("FETCH PROP"):
            return FakeResultSet([fetch_row("a-1", name="cam")])
        return None

    store, session, _ = make_store(FakeSession(handler))
    node = store.get_node(NodeLabel.ASSET, "a-1")

    assert node is not None
    assert node.node_id == "a-1" and node.label is NodeLabel.ASSET
    assert node.props == {"name": "cam"}
    assert node.valid_from == START
    assert node.valid_to is None
    assert node.confidence == 0.9
    assert node.evidence_ids == ["ev-1"]
    assert node.source == "test"
    assert 'FETCH PROP ON Asset "a-1"' in session.statements[-1]

    with pytest.raises(ValidationError):
        store.get_node("Bogus", "a-1")
    with pytest.raises(ValidationError):
        store.get_node(NodeLabel.ASSET, "")


def test_get_node_returns_none_when_absent():
    store, _, _ = make_store()
    assert store.get_node(NodeLabel.ASSET, "missing") is None


def test_find_nodes_matches_only_user_props_like_memory_backend():
    def handler(statement, parameters):
        if "RETURN v AS node" in statement:
            return FakeResultSet(
                [
                    {"node": node_value("Asset", "a-1", name="cam", id="prop-id")},
                    {"node": node_value("Asset", "a-2", name="printer")},
                ]
            )
        return None

    store, session, _ = make_store(FakeSession(handler))
    nodes = store.find_nodes(NodeLabel.ASSET, name="cam")
    assert [node.node_id for node in nodes] == ["a-1"]
    assert "MATCH (v:Asset) RETURN v AS node" in session.statements

    # 元数据不参与 props 匹配：node_id 不在 props 里，因此 id="a-2" 不命中。
    assert store.find_nodes(NodeLabel.ASSET, id="a-2") == []
    # props 里有 id 键时才参与匹配（与 memory 的 props.get 语义一致）。
    assert [node.node_id for node in store.find_nodes(NodeLabel.ASSET, id="prop-id")] == ["a-1"]

    store.find_nodes()
    assert "MATCH (v) RETURN v AS node" in session.statements

    with pytest.raises(ValidationError):
        store.find_nodes("Bogus")
    with pytest.raises(ValidationError):
        store.find_nodes(NodeLabel.ASSET, **{"bad key": "x"})


def test_find_nodes_datetime_prop_comparison_uses_microseconds():
    def handler(statement, parameters):
        if "RETURN v AS node" in statement:
            return FakeResultSet(
                [
                    {
                        "node": node_value(
                            "Asset", "a-1", seen_at=START.isoformat()
                        )
                    }
                ]
            )
        return None

    store, _, _ = make_store(FakeSession(handler))
    assert [node.node_id for node in store.find_nodes(NodeLabel.ASSET, seen_at=START)] == ["a-1"]


def test_neighbors_translates_direction_and_parses_edges():
    def handler(statement, parameters):
        if statement.startswith("GO FROM"):
            return FakeResultSet([edge_value("a-1", "ip-1", edge_id="edge-1", name="dhcp")])
        return None

    store, session, _ = make_store(FakeSession(handler))
    edges = store.neighbors("a-1", rel_types=[RelationType.ASSIGNED_IP], direction="out", limit=5)

    assert len(edges) == 1
    edge = edges[0]
    assert edge.edge_id == "edge-1"
    assert edge.rel_type is RelationType.ASSIGNED_IP
    assert (edge.src_label, edge.src_id) == (NodeLabel.ASSET, "a-1")
    assert (edge.dst_label, edge.dst_id) == (NodeLabel.IP_ADDRESS, "ip-1")
    assert edge.props == {"name": "dhcp"}
    assert edge.valid_from == START
    assert edge.confidence == 0.8 and edge.evidence_ids == ["ev-1"]

    statement = [s for s in session.statements if s.startswith("GO FROM")][-1]
    assert 'GO FROM "a-1" OVER ASSIGNED_IP' in statement
    assert "BIDIRECT" not in statement and "REVERSELY" not in statement
    assert "| LIMIT 5" in statement

    store.neighbors("a-1", direction="both")
    assert " BIDIRECT " in [s for s in session.statements if s.startswith("GO FROM")][-1]
    store.neighbors("a-1", direction="in")
    assert " REVERSELY " in [s for s in session.statements if s.startswith("GO FROM")][-1]

    with pytest.raises(ValidationError):
        store.neighbors("a-1", direction="sideways")
    with pytest.raises(ValidationError):
        store.neighbors("a-1", limit=-1)
    with pytest.raises(ValidationError):
        store.neighbors("", direction="out")

    before = len(session.statements)
    assert store.neighbors("a-1", limit=0) == []
    assert len(session.statements) == before


def test_subgraph_parses_paths_and_enforces_hops_limit():
    path = {
        "nodes": [node_value("Asset", "a-1", name="cam"), node_value("IPAddress", "ip-1", ip="10.0.0.1")],
        "relationships": [edge_value("a-1", "ip-1", edge_id="edge-1")],
    }

    def handler(statement, parameters):
        if statement.startswith("MATCH p="):
            return FakeResultSet([{"path": path}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    sub = store.subgraph("a-1", hops=2)

    assert sub.root_id == "a-1" and sub.hops == 2
    assert {node.node_id for node in sub.nodes} == {"a-1", "ip-1"}
    assert {node.label for node in sub.nodes} == {NodeLabel.ASSET, NodeLabel.IP_ADDRESS}
    assert [edge.edge_id for edge in sub.edges] == ["edge-1"]
    assert sub.query_ms is not None and sub.query_ms >= 0
    assert sub.extracted_at is not None

    statement = [s for s in session.statements if s.startswith("MATCH p=")][-1]
    assert statement.startswith('MATCH p=(root)-[e*1..2]-() WHERE id(root) == "a-1"')

    with pytest.raises(ValidationError):
        store.subgraph("", hops=2)
    with pytest.raises(ValidationError):
        store.subgraph("a-1", hops=-1)
    with pytest.raises(ValidationError, match="不得超过"):
        store.subgraph("a-1", hops=MAX_SUBGRAPH_HOPS + 1)


def test_subgraph_unknown_root_returns_empty_result():
    store, _, _ = make_store()
    sub = store.subgraph("ghost", hops=2)
    assert sub.nodes == [] and sub.edges == []
    assert sub.query_ms is not None


# --------------------------------------------------------------------------------------
# 只读查询防护（单语句 / 起始动词 / 黑名单 / LIMIT-SKIP）
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cypher",
    [
        "MATCH (v) RETURN v; MATCH (v) RETURN v",
        "MATCH (v) SET v.x = 1 RETURN v",
        "CREATE (v:Asset) RETURN v",
        "MATCH (v) MERGE (x) RETURN v",
        "MATCH (v) DELETE v RETURN v",
        "MATCH (v) RETURN v LIMIT 5",
        "MATCH (v) RETURN v SKIP 5",
        "CALL db.labels()",
        "MATCH (v) REMOVE v.x RETURN v",
        "MATCH (v) UPSERT VERTEX ON Asset \"a\" SET id = \"a\" RETURN v",
        "MATCH (v) CALL db.labels() RETURN v",
    ],
)
def test_query_guard_rejects_unsafe_queries(cypher):
    store, session, _ = make_store()
    with pytest.raises(ValidationError):
        store.query(GraphQuery(cypher=cypher))
    assert not upsert_statements(session)


def test_query_guard_rejects_non_read_only_and_bad_limits():
    store, session, _ = make_store()
    with pytest.raises(ValidationError):
        store.query(GraphQuery(cypher="MATCH (v) RETURN v", read_only=False))
    with pytest.raises(ValidationError):
        store.query(GraphQuery(cypher="MATCH (v) RETURN v", timeout_ms=0))
    with pytest.raises(ValidationError):
        store.query(GraphQuery(cypher="MATCH (v) RETURN v", max_rows=0))
    with pytest.raises(ValidationError, match="单条语句"):
        store.query(GraphQuery(cypher="MATCH (v) RETURN v;;"))


@pytest.mark.parametrize("verb", ["MATCH", "GO", "FETCH", "SHOW", "YIELD", "LOOKUP", "FIND", "EXPLAIN", "PROFILE"])
def test_query_guard_allows_read_only_start_verbs(verb):
    store, session, _ = make_store()
    cypher = "MATCH (v) RETURN v" if verb == "MATCH" else f"{verb} something"
    store.query(GraphQuery(cypher=cypher, max_rows=7))
    executed = session.statements[-1]
    assert executed.rstrip().endswith("LIMIT 7")


def test_query_guard_ignores_literals_and_comments_but_always_appends_limit():
    def handler(statement, parameters):
        if "RETURN v" in statement:
            return FakeResultSet([{"name": "cam", "n": 2}])
        return None

    store, session, _ = make_store(FakeSession(handler))

    rows = store.query(GraphQuery(cypher="MATCH (v) RETURN v", max_rows=25))
    assert rows == [{"name": "cam", "n": 2}]
    executed = session.statements[-1]
    assert executed.rstrip().endswith("LIMIT 25")
    assert executed.count("LIMIT") == 1

    # 字符串字面量 / 注释里的写关键字与分号不触发拒绝。
    store.query(
        GraphQuery(
            cypher='MATCH (v) WHERE v.name == "CREATE; DROP set" RETURN v // DELETE; SET',
            max_rows=5,
        )
    )
    literal_statement = [s for s in session.statements if 'v.name == "CREATE; DROP set"' in s][-1]
    assert literal_statement.rstrip().endswith("LIMIT 5")
    assert literal_statement.count("LIMIT") == 1


def test_query_routes_parameters_through_execute_parameter():
    store, session, _ = make_store()
    store.query(
        GraphQuery(
            cypher="MATCH (v) WHERE v.name == $name RETURN v",
            parameters={"name": "cam"},
            max_rows=10,
        )
    )

    assert session.parameter_calls
    statement, parameters = session.parameter_calls[-1]
    assert parameters == {"name": "cam"}
    assert statement.rstrip().endswith("LIMIT 10")


def test_query_timeout_wraps_bounded_future_and_discards_pool():
    session = FakeSession(delays={"MATCH (v) RETURN v\nLIMIT 10": 0.5})
    pool = FakePool(session)
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: pool)

    with pytest.raises(GraphStoreError, match="图查询超时"):
        store.query(GraphQuery(cypher="MATCH (v) RETURN v", max_rows=10, timeout_ms=20))

    assert store.stats()["timeouts"] == 1
    assert getattr(session, "_aegis_dirty", False) is True
    assert pool.close_calls >= 1  # 在途会话所在池被丢弃重建


def test_get_session_timeout_is_bounded():
    session = FakeSession()
    pool = FakePool(session, get_session_delay=0.5)
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: pool)
    store.session_acquire_timeout_ms = 20

    with pytest.raises(GraphStoreError, match="获取会话超时"):
        store.node_count()
    assert store.stats()["session_acquire_timeouts"] == 1


# --------------------------------------------------------------------------------------
# 计数 / 快照 / keyset 分页
# --------------------------------------------------------------------------------------
def test_counts_translate_label_and_relation_filters():
    def handler(statement, parameters):
        if "count(v) AS cnt" in statement:
            return FakeResultSet([{"cnt": 2}])
        if "count(e) AS cnt" in statement:
            return FakeResultSet([{"cnt": 3}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    assert store.node_count() == 2
    assert "MATCH (v) RETURN count(v) AS cnt" in session.statements
    assert store.node_count(NodeLabel.ASSET) == 2
    assert "MATCH (v:Asset) RETURN count(v) AS cnt" in session.statements

    assert store.edge_count() == 3
    assert "MATCH ()-[e]->() RETURN count(e) AS cnt" in session.statements
    assert store.edge_count(RelationType.ASSIGNED_IP) == 3
    assert "MATCH ()-[e:ASSIGNED_IP]->() RETURN count(e) AS cnt" in session.statements

    with pytest.raises(ValidationError):
        store.node_count("Bogus")
    with pytest.raises(ValidationError):
        store.edge_count("Bogus")


def test_snapshot_is_statistical_and_returns_no_details():
    def handler(statement, parameters):
        if "count(v) AS cnt" in statement:
            if "Asset" in statement:
                return FakeResultSet([{"cnt": 2}])
            if "IPAddress" in statement:
                return FakeResultSet([{"cnt": 1}])
            return FakeResultSet([{"cnt": 0}])
        if "count(e) AS cnt" in statement:
            if "ASSIGNED_IP" in statement:
                return FakeResultSet([{"cnt": 3}])
            return FakeResultSet([{"cnt": 0}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    snapshot = store.snapshot()

    assert set(snapshot) == {
        "backend",
        "node_count",
        "edge_count",
        "by_label",
        "edge_by_type",
        "full",
    }
    assert snapshot["backend"] == "nebula"
    assert snapshot["node_count"] == 3
    assert snapshot["edge_count"] == 3
    assert snapshot["by_label"] == {"Asset": 2, "IPAddress": 1}
    assert snapshot["edge_by_type"] == {"ASSIGNED_IP": 3}
    assert snapshot["full"] is False

    # 统计式：无 SKIP 分页，也不返回 nodes/edges 明细。
    assert not any("SKIP" in s for s in session.statements)
    assert not any(s.startswith("MATCH (v) RETURN v AS node") for s in session.statements)


def test_iter_nodes_uses_keyset_pagination_without_skip():
    pages = {
        "": [node_value("Asset", "a-1"), node_value("Asset", "a-2")],
        "a-2": [node_value("Asset", "a-3")],
    }

    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            return FakeResultSet([{"node": value} for value in pages.get(parameters["last"], [])])
        return None

    store, session, _ = make_store(FakeSession(handler))
    batches = list(store.iter_nodes(NodeLabel.ASSET, batch_size=2))
    ids = [node.node_id for batch in batches for node in batch]

    assert ids == ["a-1", "a-2", "a-3"]
    assert [len(batch) for batch in batches] == [2, 1]
    assert all(isinstance(batch, list) and 0 < len(batch) <= 2 for batch in batches)
    statements = [s for s in session.statements if "ORDER BY id(v)" in s]
    assert statements and all("WHERE id(v) > $last" in s for s in statements)
    assert all("LIMIT $batch" in s for s in statements)
    assert not any("SKIP" in s for s in session.statements)
    assert [params for _, params in session.parameter_calls] == [
        {"last": "", "batch": 2},
        {"last": "a-2", "batch": 2},
    ]


def test_iter_nodes_drops_non_monotonic_duplicates():
    """驱动若不守 ORDER BY，读取侧仍保证 keyset 单调并最终终止。"""

    pages = {
        "": [node_value("Asset", "a-2"), node_value("Asset", "a-1")],
        "a-2": [node_value("Asset", "b-1")],
    }

    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            return FakeResultSet([{"node": value} for value in pages.get(parameters["last"], [])])
        return None

    store, _, _ = make_store(FakeSession(handler))
    ids = [node.node_id for batch in store.iter_nodes(batch_size=2) for node in batch]
    assert ids == ["a-2", "b-1"]
    assert store.stats()["out_of_order_dropped"] >= 1


def test_iter_edges_uses_keyset_pagination_without_skip():
    pages = {
        "": [edge_value("a-1", "ip-1", edge_id="e-1"), edge_value("a-1", "ip-2", edge_id="e-2")],
        "e-2": [edge_value("a-1", "ip-3", edge_id="e-3")],
    }

    def handler(statement, parameters):
        if "ORDER BY e.edge_id" in statement:
            return FakeResultSet([{"edge": value} for value in pages.get(parameters["last"], [])])
        return None

    store, session, _ = make_store(FakeSession(handler))
    batches = list(store.iter_edges(batch_size=2))
    ids = [edge.edge_id for batch in batches for edge in batch]

    assert ids == ["e-1", "e-2", "e-3"]
    assert [len(batch) for batch in batches] == [2, 1]
    assert all(isinstance(batch, list) and 0 < len(batch) <= 2 for batch in batches)
    statements = [s for s in session.statements if "ORDER BY e.edge_id" in s]
    assert statements and all("WHERE e.edge_id > $last" in s for s in statements)
    assert not any("SKIP" in s for s in session.statements)


def test_iter_batch_size_must_be_positive():
    store, _, _ = make_store()
    with pytest.raises(ValidationError):
        list(store.iter_nodes(batch_size=0))
    with pytest.raises(ValidationError):
        list(store.iter_edges(batch_size=-1))


# --------------------------------------------------------------------------------------
# 批量写入
# --------------------------------------------------------------------------------------
def test_upsert_many_executes_one_statement_at_a_time():
    store, session, _ = make_store()
    store.batch_size = 2  # 旧配置不再触发分号拼接

    nodes = [GraphNode(node_id=f"a-{index}", label=NodeLabel.ASSET) for index in range(2)]
    edges = [
        GraphEdge(
            edge_id=f"edge-{index}",
            rel_type=RelationType.ASSIGNED_IP,
            src_label=NodeLabel.ASSET,
            src_id="a-0",
            dst_label=NodeLabel.IP_ADDRESS,
            dst_id=f"ip-{index}",
        )
        for index in range(2)
    ]

    assert store.upsert_many(nodes, edges) == 4

    upserts = upsert_statements(session)
    assert len(upserts) == 4
    assert all(";" not in statement for statement in upserts)
    assert len(fetch_statements(session)) == 2  # 节点写前 FETCH；边写前按 edge_id MATCH
    assert len([s for s in session.statements if "e.edge_id == $eid" in s]) == 2
    assert "UPSERT VERTEX ON Asset \"a-0\"" in upserts[0]
    assert "UPSERT VERTEX ON Asset \"a-1\"" in upserts[1]
    assert "UPSERT EDGE ON ASSIGNED_IP \"a-0\" -> \"ip-0\"" in upserts[2]
    assert "UPSERT EDGE ON ASSIGNED_IP \"a-0\" -> \"ip-1\"" in upserts[3]


def test_upsert_many_error_reports_committed_count():
    session = FakeSession(error_on=lambda statement: statement.startswith("UPSERT EDGE"))
    store, session, _ = make_store(session)

    nodes = [GraphNode(node_id=f"a-{index}", label=NodeLabel.ASSET) for index in range(2)]
    edge = GraphEdge(
        edge_id="edge-1",
        rel_type=RelationType.ASSIGNED_IP,
        src_label=NodeLabel.ASSET,
        src_id="a-0",
        dst_label=NodeLabel.IP_ADDRESS,
        dst_id="ip-1",
    )

    with pytest.raises(GraphStoreError, match="已提交 2 条") as excinfo:
        store.upsert_many(nodes, [edge])
    assert excinfo.value.detail["written"] == 2


def test_upsert_many_validates_all_entries_before_writing():
    store, session, _ = make_store()
    bad = raw_edge(edge_id="bad", rel_type=RelationType.LOCATED_AT, src_label=NodeLabel.ALERT, dst_label=NodeLabel.SPACE)
    good = GraphNode(node_id="a-1", label=NodeLabel.ASSET)

    with pytest.raises(ValidationError):
        store.upsert_many([good], [bad])
    assert not upsert_statements(session)

    assert store.upsert_many([], []) == 0
    assert not upsert_statements(session)


# --------------------------------------------------------------------------------------
# 错误映射与配置校验
# --------------------------------------------------------------------------------------
def test_pool_factory_failure_maps_to_graph_store_error():
    def broken_factory():
        raise RuntimeError("graphd refused connection")

    store = NebulaGraphStore(settings_for(), pool_factory=broken_factory)
    with pytest.raises(GraphStoreError, match="注入连接池创建失败") as excinfo:
        store.node_count()
    assert isinstance(excinfo.value.__cause__, RuntimeError)


def test_pool_factory_receives_hosts_user_and_password():
    calls: list[tuple] = []
    pool = FakePool()

    def factory(hosts, user, password):
        calls.append((hosts, user, password))
        return pool

    store = NebulaGraphStore(settings_for(hosts="g1:9669,g2:9669"), pool_factory=factory)
    store.ensure_schema()
    assert calls == [([("g1", 9669), ("g2", 9669)], "root", "")]


def test_get_session_failure_maps_to_graph_store_error():
    store = NebulaGraphStore(
        settings_for(),
        pool_factory=lambda: FakePool(session_error=RuntimeError("all connections broken")),
    )
    with pytest.raises(GraphStoreError, match="获取会话失败") as excinfo:
        store.ensure_schema()
    assert isinstance(excinfo.value.__cause__, RuntimeError)


def test_statement_failure_maps_to_graph_store_error_with_statement_detail():
    session = FakeSession(error_on=lambda statement: statement.startswith("UPSERT VERTEX"))
    store, session, _ = make_store(session)

    with pytest.raises(GraphStoreError, match="语句执行失败") as excinfo:
        store.upsert_node(GraphNode(node_id="a-1", label=NodeLabel.ASSET))
    assert "fake execution error" in str(excinfo.value)
    assert excinfo.value.detail["statement"].startswith("UPSERT VERTEX")


def test_schema_failure_maps_to_graph_store_error():
    session = FakeSession(error_on=lambda statement: statement.startswith("CREATE SPACE"))
    store, _, _ = make_store(session)
    with pytest.raises(GraphStoreError, match="语句执行失败"):
        store.ensure_schema()


def test_production_hosts_are_deduplicated_by_host_and_port():
    with pytest.raises(ConfigurationError, match="at least 3"):
        NebulaGraphStore(
            settings_for(hosts="g1:9669,g1:9669,g2:9669", password="s3cret", profile="production"),
            pool_factory=FakePool,
        )
    with pytest.raises(ConfigurationError, match="at least 3"):
        NebulaGraphStore(
            settings_for(hosts="G1:9669,g1:9669,g2:9669", password="s3cret", profile="production"),
            pool_factory=FakePool,
        )

    store = NebulaGraphStore(
        settings_for(hosts="g1:9669,g2:9669,g3:9669", password="s3cret", profile="production"),
        pool_factory=FakePool,
    )
    assert [host for host, _ in store.hosts] == ["g1", "g2", "g3"]


def test_invalid_hosts_and_space_raise_configuration_error():
    with pytest.raises(ConfigurationError, match="缺少端口"):
        NebulaGraphStore(settings_for(hosts="127.0.0.1"))
    with pytest.raises(ConfigurationError, match="端口非法"):
        NebulaGraphStore(settings_for(hosts="127.0.0.1:not-a-port"))
    with pytest.raises(ConfigurationError, match="至少一个"):
        NebulaGraphStore(settings_for(hosts=","))
    with pytest.raises(ConfigurationError, match="nebula_space"):
        NebulaGraphStore(settings_for(space="bad space"))


# --------------------------------------------------------------------------------------
# 惰性导入与生命周期
# --------------------------------------------------------------------------------------
def test_construction_is_lazy_and_missing_driver_raises_configuration_error(monkeypatch):
    for name in ("nebula3", "nebula3.Config", "nebula3.gclient", "nebula3.gclient.net"):
        monkeypatch.setitem(__import__("sys").modules, name, None)

    store = NebulaGraphStore(settings_for())
    with pytest.raises(ConfigurationError, match="Nebula backend requires the graph extra"):
        store.node_count()


def test_release_failure_is_counted_and_does_not_fail_the_query():
    session = FakeSession()
    session.release = lambda: (_ for _ in ()).throw(RuntimeError("release failed"))
    store, session, _ = make_store(session)

    assert store.node_count() == 0
    assert store.stats()["session_release_failures"] >= 1


def test_close_is_idempotent_retains_pool_on_failure_and_reconnects():
    session = FakeSession()
    pool = FakePool(session)
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: pool)
    store.node_count()
    assert pool.get_session_calls

    store.close()
    assert pool.close_calls == 1
    store.close()  # 幂等
    assert pool.close_calls == 1

    store.node_count()
    assert len(pool.get_session_calls) >= 2
    assert session.release_calls >= 1


def test_close_failure_keeps_pool_reference_and_can_retry():
    pool = FakePool()

    def broken_close():
        raise RuntimeError("close failed")

    pool.close = broken_close
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: pool)
    store.node_count()
    with pytest.raises(GraphStoreError, match="连接池关闭失败"):
        store.close()
    assert store._pool is pool  # 失败保留引用

    pool.close = lambda: None
    store.close()  # 重试成功
    assert store._pool is None


# --------------------------------------------------------------------------------------
# 清洗绕过向量（撇号/双引号转义、反引号标识符、注释夹带、字符串内黑名单词）
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cypher",
    [
        # 撇号双写转义：分号与 CREATE 都在字符串内，不得被当成第二条语句。
        "MATCH (n) WHERE n.x = 'a''; CREATE (x) RETURN x' RETURN n",
        # 双引号双写转义同理。
        'MATCH (n) WHERE n.x = "a""; CREATE (n)" RETURN n',
        # 反引号标识符里的 create 是属性名，不误报。
        "MATCH (n) RETURN n.`create`",
        # 字符串里出现 CALL / 黑名单词不误报。
        "MATCH (n) WHERE n.x = 'CALL db.labels(); DELETE n' RETURN n",
        # 字符串里的 // 不是行注释。
        "MATCH (n) WHERE n.x = 'http://example/x' RETURN n",
        # 注释里的引号不能吞掉后续语句。
        "MATCH (n) /* ' */ RETURN n",
    ],
)
def test_query_guard_does_not_flag_literals_or_backtick_identifiers(cypher):
    store, session, _ = make_store()
    store.query(GraphQuery(cypher=cypher, max_rows=5))
    executed = session.statements[-1]
    assert executed.rstrip().endswith("LIMIT 5")


@pytest.mark.parametrize(
    "cypher",
    [
        # 反引号标识符结束后仍有第二条写语句。
        "MATCH (n) RETURN n.`x`; CREATE (n)",
        # 行注释夹带第二条语句。
        "MATCH (n)//x\n; CREATE (n)",
        # 行注释后换行再接写语句。
        "MATCH (n) // DELETE (n)\nRETURN n; CREATE (n)",
        # 块注释后接写语句。
        "MATCH (n) /* hidden */ ; CREATE (n)",
    ],
)
def test_query_guard_rejects_comment_or_backtick_smuggling(cypher):
    store, session, _ = make_store()
    with pytest.raises(ValidationError):
        store.query(GraphQuery(cypher=cypher))
    assert not upsert_statements(session)


@pytest.mark.parametrize(
    "cypher",
    [
        "MATCH (n) WHERE n.x = 'abc",          # 未闭合单引号
        'MATCH (n) WHERE n.x = "abc',          # 未闭合双引号
        "MATCH (n) RETURN n.`x",               # 未闭合反引号
        "MATCH (n) /* unterminated",           # 未闭合块注释
    ],
)
def test_query_guard_rejects_unterminated_quote_or_comment(cypher):
    store, session, _ = make_store()
    with pytest.raises(ValidationError, match="未闭合"):
        store.query(GraphQuery(cypher=cypher))
    assert not upsert_statements(session)


# --------------------------------------------------------------------------------------
# iter_* 批契约与 keyset 健壮性
# --------------------------------------------------------------------------------------
def test_iter_nodes_yields_non_empty_lists_within_batch_size():
    pages = {
        "": [node_value("Asset", "a-1"), node_value("Asset", "a-2"), node_value("Asset", "a-3")],
        "a-3": [node_value("Asset", "a-4")],
    }

    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            return FakeResultSet([{"node": value} for value in pages.get(parameters["last"], [])])
        return None

    store, _, _ = make_store(FakeSession(handler))
    batches = list(store.iter_nodes(batch_size=2))
    assert all(isinstance(batch, list) for batch in batches)
    assert all(0 < len(batch) <= 2 for batch in batches)
    assert [len(batch) for batch in batches] == [2, 1, 1]
    assert [node.node_id for batch in batches for node in batch] == ["a-1", "a-2", "a-3", "a-4"]


def test_iter_nodes_counts_out_of_order_dropped_without_rolling_back_last():
    pages = {
        "": [node_value("Asset", "a-3"), node_value("Asset", "a-1")],
        "a-3": [node_value("Asset", "a-2"), node_value("Asset", "a-4")],
    }

    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            return FakeResultSet([{"node": value} for value in pages.get(parameters["last"], [])])
        return None

    store, session, _ = make_store(FakeSession(handler))
    ids = [node.node_id for batch in store.iter_nodes(batch_size=2) for node in batch]
    assert ids == ["a-3", "a-4"]  # a-1 越过边界丢弃；a-2 也 <= last
    assert store.stats()["out_of_order_dropped"] == 2
    # 第二页的参数是 a-3（last 未回退到 a-1）；第三页以 a-4 继续。
    assert [params["last"] for _, params in session.parameter_calls] == ["", "a-3", "a-4"]


def test_iter_nodes_non_empty_all_duplicate_page_raises_instead_of_looping():
    pages = {
        "": [node_value("Asset", "a-1"), node_value("Asset", "a-2")],
        "a-2": [node_value("Asset", "a-1"), node_value("Asset", "a-2")],
    }

    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            return FakeResultSet([{"node": value} for value in pages.get(parameters["last"], [])])
        return None

    store, _, _ = make_store(FakeSession(handler))
    with pytest.raises(GraphStoreError, match="未推进"):
        list(store.iter_nodes(batch_size=2))


def test_iter_edges_deduplicates_physical_rows_by_edge_id():
    pages = {
        "": [
            edge_value("a-1", "ip-1", edge_id="e-1"),
            edge_value("a-1", "ip-1", edge_id="e-1"),  # 同 edge_id 的第二条物理行
            edge_value("a-1", "ip-2", edge_id="e-2"),
        ],
        "e-2": [],
    }

    def handler(statement, parameters):
        if "ORDER BY e.edge_id" in statement:
            return FakeResultSet([{"edge": value} for value in pages.get(parameters["last"], [])])
        return None

    store, _, _ = make_store(FakeSession(handler))
    ids = [edge.edge_id for batch in store.iter_edges(batch_size=3) for edge in batch]
    assert ids == ["e-1", "e-2"]
    assert store.stats()["duplicate_edges"] == 1


# --------------------------------------------------------------------------------------
# rank：edge_id 查旧边 / 异端点冲突 / 非时序 max+1 / 递增重试
# --------------------------------------------------------------------------------------
def _lookup_row(src, dst, *, rel_type="ASSIGNED_IP", rank, edge_id):
    return {
        "src": src,
        "dst": dst,
        "rel_type": rel_type,
        "rank": rank,
        "props": edge_props(edge_id),
    }


def test_upsert_edge_reuses_rank_when_edge_id_matches_same_endpoints():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet([_lookup_row("a-1", "ip-1", rank=777, edge_id="edge-1")])
        return None

    store, session, _ = make_store(FakeSession(handler))
    store.upsert_edge(
        GraphEdge(
            edge_id="edge-1",
            rel_type=RelationType.ASSIGNED_IP,
            src_label=NodeLabel.ASSET,
            src_id="a-1",
            dst_label=NodeLabel.IP_ADDRESS,
            dst_id="ip-1",
            valid_from=START,
        )
    )
    statement = upsert_statements(session)[-1]
    assert statement.startswith('UPSERT EDGE ON ASSIGNED_IP "a-1" -> "ip-1" @777 SET')
    assert not any("id(s) == $src" in s for s in session.statements)


def test_upsert_edge_rejects_edge_id_conflict_on_different_endpoints():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet([_lookup_row("a-9", "ip-9", rank=1, edge_id="edge-1")])
        return None

    store, session, _ = make_store(FakeSession(handler))
    with pytest.raises(GraphStoreError, match="edge_id 冲突"):
        store.upsert_edge(
            GraphEdge(
                edge_id="edge-1",
                rel_type=RelationType.ASSIGNED_IP,
                src_label=NodeLabel.ASSET,
                src_id="a-1",
                dst_label=NodeLabel.IP_ADDRESS,
                dst_id="ip-1",
                valid_from=START,
            )
        )
    assert not upsert_statements(session)


def test_upsert_edge_rejects_edge_id_conflict_on_different_relation_type():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet(
                [_lookup_row("a-1", "ip-1", rel_type="BOUND_TO", rank=1, edge_id="edge-1")]
            )
        return None

    store, _, _ = make_store(FakeSession(handler))
    with pytest.raises(GraphStoreError, match="edge_id 冲突"):
        store.upsert_edge(
            GraphEdge(
                edge_id="edge-1",
                rel_type=RelationType.ASSIGNED_IP,
                src_label=NodeLabel.ASSET,
                src_id="a-1",
                dst_label=NodeLabel.IP_ADDRESS,
                dst_id="ip-1",
                valid_from=START,
            )
        )


def test_non_temporal_new_rank_is_max_existing_plus_one():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet()
        if "max(rank(e))" in statement:
            return FakeResultSet([{"max_rank": 3}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    store.upsert_edge(
        GraphEdge(
            edge_id="loc-new",
            rel_type=RelationType.LOCATED_AT,
            src_label=NodeLabel.ASSET,
            src_id="a-1",
            dst_label=NodeLabel.SPACE,
            dst_id="sp-1",
            valid_from=START,
        )
    )
    assert any("RETURN max(rank(e)) AS max_rank" in s for s in session.statements)
    assert upsert_statements(session)[-1].startswith(
        'UPSERT EDGE ON LOCATED_AT "a-1" -> "sp-1" @4 SET'
    )


def test_temporal_rank_collision_increments_before_upsert():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet()
        if "id(s) == $src" in statement:
            return FakeResultSet([{"rank": START_MICROS}])
        return None

    store, session, _ = make_store(FakeSession(handler))
    store.upsert_edge(
        GraphEdge(
            edge_id="edge-new",
            rel_type=RelationType.ASSIGNED_IP,
            src_label=NodeLabel.ASSET,
            src_id="a-1",
            dst_label=NodeLabel.IP_ADDRESS,
            dst_id="ip-1",
            valid_from=START,
        )
    )
    assert f"@{START_MICROS + 1} SET" in upsert_statements(session)[-1]


def test_rank_allocation_gives_up_after_16_collisions():
    def handler(statement, parameters):
        if "e.edge_id == $eid" in statement:
            return FakeResultSet()
        if "id(s) == $src" in statement:
            return FakeResultSet([{"rank": START_MICROS + offset} for offset in range(16)])
        return None

    store, session, _ = make_store(FakeSession(handler))
    with pytest.raises(GraphStoreError, match="16 次递增"):
        store.upsert_edge(
            GraphEdge(
                edge_id="edge-new",
                rel_type=RelationType.ASSIGNED_IP,
                src_label=NodeLabel.ASSET,
                src_id="a-1",
                dst_label=NodeLabel.IP_ADDRESS,
                dst_id="ip-1",
                valid_from=START,
            )
        )
    assert not upsert_statements(session)


# --------------------------------------------------------------------------------------
# 超时只关闭“发起查询时捕获的池”（不得关闭已被替换的当前 _pool）
# --------------------------------------------------------------------------------------
TIMEOUT_STATEMENT = "MATCH (v) RETURN v\nLIMIT 10"


def test_query_timeout_closes_the_captured_pool_not_the_current_one():
    slow_pool = FakePool(FakeSession(delays={TIMEOUT_STATEMENT: 0.4}))
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: slow_pool)
    session = store._acquire_session()
    replacement = FakePool()
    store._pool = replacement  # 模拟另一线程已替换/重建池

    with pytest.raises(GraphStoreError, match="图查询超时"):
        store._execute(session, TIMEOUT_STATEMENT, timeout_ms=20)

    assert slow_pool.close_calls >= 1          # 关闭的是捕获的旧池
    assert replacement.close_calls == 0        # 不得误伤当前池
    assert store._pool is replacement


def test_query_timeout_close_failure_keeps_orphan_reference_and_counts():
    pool = FakePool(FakeSession(delays={TIMEOUT_STATEMENT: 0.4}))

    def broken_close():
        raise RuntimeError("close failed")

    pool.close = broken_close
    store = NebulaGraphStore(settings_for(), pool_factory=lambda: pool)
    session = store._acquire_session()

    with pytest.raises(GraphStoreError, match="图查询超时"):
        store._execute(session, TIMEOUT_STATEMENT, timeout_ms=20)

    assert store.stats()["pool_close_failures"] == 1
    assert pool in store._orphan_pools
    assert store._pool is None  # 失败后不把该池登记为可用


# --------------------------------------------------------------------------------------
# 平台口径：外来 tag / 外来关系类型跳过并计数
# --------------------------------------------------------------------------------------
def test_find_nodes_skips_foreign_tags_without_validation_error():
    def handler(statement, parameters):
        if "RETURN v AS node" in statement:
            return FakeResultSet(
                [
                    {"node": node_value("Asset", "a-1")},
                    {"node": node_value("ExternalTag", "x-1")},
                ]
            )
        return None

    store, _, _ = make_store(FakeSession(handler))
    assert [node.node_id for node in store.find_nodes()] == ["a-1"]
    assert store.stats()["foreign_skipped"] == 1


def test_iter_nodes_label_none_skips_foreign_tags():
    def handler(statement, parameters):
        if "ORDER BY id(v)" in statement:
            # keyset 要求驱动按 id 升序返回：a-1 在前，外来标签 x-1 在后。
            return FakeResultSet(
                [
                    {"node": node_value("Asset", "a-1")},
                    {"node": node_value("ExternalTag", "x-1")},
                ]
            )
        return None

    store, _, _ = make_store(FakeSession(handler))
    batches = list(store.iter_nodes(batch_size=5))
    assert [[node.node_id for node in batch] for batch in batches] == [["a-1"]]
    assert store.stats()["foreign_skipped"] == 1


def test_iter_edges_skips_foreign_relation_types():
    def handler(statement, parameters):
        if "ORDER BY e.edge_id" in statement:
            # keyset 要求按 edge_id 升序：e-1 在前，外来关系 ex-1 在后。
            return FakeResultSet(
                [
                    {"edge": edge_value("a-1", "ip-1", edge_id="e-1")},
                    {"edge": edge_value("a-1", "x-1", edge_id="ex-1", rel_type="EXTERNAL_REL")},
                ]
            )
        return None

    store, _, _ = make_store(FakeSession(handler))
    batches = list(store.iter_edges(batch_size=5))
    assert [[edge.edge_id for edge in batch] for batch in batches] == [["e-1"]]
    assert store.stats()["foreign_skipped"] == 1


# --------------------------------------------------------------------------------------
# upsert_many：非 GraphStoreError 的 CampusAegisError 也附加已提交条数
# --------------------------------------------------------------------------------------
def test_upsert_many_attaches_committed_count_to_validation_error():
    store, session, _ = make_store()
    good = GraphNode(node_id="a-good", label=NodeLabel.ASSET)
    # props 含不可 JSON 序列化对象：写入阶段抛 ValidationError（校验阶段不检查 props）。
    bad = raw_node(node_id="a-bad", props={"oops": object()})

    with pytest.raises(ValidationError) as excinfo:
        store.upsert_many([good, bad], [])

    assert "已提交 1 条" in str(excinfo.value)
    assert excinfo.value.detail["written"] == 1
    assert excinfo.value.detail["committed"] == 1
    assert len([s for s in session.statements if s.startswith("UPSERT VERTEX")]) == 1
