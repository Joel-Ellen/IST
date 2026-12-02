"""Neo4j 图后端契约测试（设计方案 §5.2.3，D1 小规模可选后端）。

镜像 ``tests/test_kafka_bus.py`` / ``tests/test_nats_bus.py`` 的注入式风格：真实
``neo4j.Driver`` 由可编程假驱动替代（记录 ``execute_query`` 的 query/parameters/kwargs，
可注入 record 列表与异常），因此 Cypher 翻译、批量拆分、超时/只读语义与错误映射都无需
服务器即可验证。真实服务器用例在 ``tests/test_graph_integration.py`` 的 Neo4j 段（env 门控）。

修复轮新增断言：只读护栏（单语句 / 起始子句 / CALL / LIMIT·SKIP）、WHERE 位置、
``_lazy_ensure`` 调用点、关系唯一约束、MERGE 原子形态、统计型快照、keyset 分页、
JSON 损坏报错、``upsert_many`` 已提交条数与 ``transaction_timeout`` 传递。

第三轮新增断言：``_clean_query`` 的注释/字符串/反引号绕过向量（``''`` 转义、反引号
标识符、注释夹带、字符串内 CALL/黑名单词不误报、未闭合拒绝）；``ON MATCH`` 内服务端
原子合并（``props`` 逐键覆盖表达式、evidence 过滤并集表达式、``valid_from`` 不写、
无先读后写）；keyset 整页解码失败报错、单行失败跳过并计数、同 id 去重取首。
"""

from __future__ import annotations

import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from campus_aegis.core.config import Settings, load_settings
from campus_aegis.core.errors import ConfigurationError, GraphStoreError, ValidationError
from campus_aegis.graph.backends import neo4j as neo4j_module
from campus_aegis.graph.backends.neo4j import Neo4jGraphStore
from campus_aegis.graph.schema import NODE_SCHEMA
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType

REPO_ROOT = Path(__file__).resolve().parents[1]

#: ``GraphNode`` / ``GraphEdge`` 的模型级元数据；不得镜像为 Neo4j 顶层属性索引。
_METADATA_PROPS = frozenset(
    {"node_id", "props", "valid_from", "valid_to", "confidence", "evidence_ids", "source"}
)
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# --------------------------------------------------------------------------------------
# 假驱动
# --------------------------------------------------------------------------------------
class FakeRecord(dict):
    """neo4j Record 替身：支持 ``record["col"]`` / ``record[0]`` / ``record.data()``。"""

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)

    def data(self) -> dict:
        return dict(self)


def record(**values) -> FakeRecord:
    return FakeRecord(values)


class FakeResult:
    def __init__(self, records=None) -> None:
        self.records = list(records or [])


class FakeCall(SimpleNamespace):
    @property
    def routing(self) -> str:
        value = self.kwargs.get("routing_")
        return str(getattr(value, "value", value))


class FakeDriver:
    """可编程驱动：``handler(call) -> FakeResult``；``error`` 注入语句失败。"""

    def __init__(self, *, handler=None, error=None) -> None:
        self.calls: list[FakeCall] = []
        self.handler = handler
        self.error = error
        self.close_calls = 0
        self.close_error: Exception | None = None

    def execute_query(self, query, parameters=None, **kwargs):
        call = FakeCall(
            query=query,
            text=getattr(query, "text", query),
            parameters=dict(parameters or {}),
            kwargs=kwargs,
        )
        self.calls.append(call)
        if self.error is not None:
            raise self.error
        if self.handler is not None:
            return self.handler(call)
        return FakeResult()

    def close(self) -> None:
        self.close_calls += 1
        if self.close_error is not None:
            raise self.close_error


def is_schema_call(text: str) -> bool:
    return text.startswith("CREATE CONSTRAINT") or text.startswith("CREATE INDEX")


def schema_calls(driver: FakeDriver) -> list[FakeCall]:
    return [call for call in driver.calls if is_schema_call(call.text)]


def make_settings() -> Settings:
    settings = load_settings()
    settings.graph.backend = "neo4j"
    settings.graph.neo4j_uri = "bolt://localhost:7687"
    settings.graph.neo4j_user = "neo4j"
    settings.graph.neo4j_password = "secret"
    return settings


def make_store(
    driver: FakeDriver, settings: Settings | None = None, *, ensure: bool = True
) -> Neo4jGraphStore:
    """构造 store；默认先完成 Schema 初始化并清空 DDL 调用记录，便于断言数据语句。"""

    store = Neo4jGraphStore(settings or make_settings(), driver_factory=lambda: driver)
    if ensure:
        store.ensure_schema()
        driver.calls.clear()
    return store


def fake_node(
    label: str = "Asset",
    node_id: str = "asset-1",
    *,
    props: str = "{}",
    **overrides,
) -> SimpleNamespace:
    properties = {
        "node_id": node_id,
        "props": props,
        "confidence": 0.8,
        "evidence_ids": ["ev-1"],
        "source": "test",
        "valid_from": "2026-01-02T03:04:05+00:00",
    }
    properties.update(overrides)
    return SimpleNamespace(labels=[label], _properties=properties)


def fake_rel(
    rel_type: str,
    src: SimpleNamespace,
    dst: SimpleNamespace,
    edge_id: str = "edge-1",
    *,
    props: str = '{"port": 443}',
    **overrides,
) -> SimpleNamespace:
    properties = {
        "edge_id": edge_id,
        "props": props,
        "confidence": 0.7,
        "evidence_ids": ["ev-2"],
        "source": "test",
        "valid_from": "2026-01-02T03:04:05+00:00",
    }
    properties.update(overrides)
    return SimpleNamespace(type=rel_type, _properties=properties, start_node=src, end_node=dst)


def asset(node_id: str = "asset-1") -> GraphNode:
    return GraphNode(
        node_id=node_id,
        label=NodeLabel.ASSET,
        props={"device_uuid": node_id, "os": "linux", "tags": ["camera", "iot"]},
        confidence=0.6,
        evidence_ids=["ev-1"],
        source="test",
    )


def located_edge(edge_id: str = "edge-1", src_id: str = "asset-1", dst_id: str = "space-1") -> GraphEdge:
    return GraphEdge(
        edge_id=edge_id,
        rel_type=RelationType.LOCATED_AT,
        src_label=NodeLabel.ASSET,
        src_id=src_id,
        dst_label=NodeLabel.SPACE,
        dst_id=dst_id,
        props={"floor": 3},
        confidence=0.9,
        evidence_ids=["ev-3"],
        source="test",
    )


# --------------------------------------------------------------------------------------
# 惰性导入 / 配置
# --------------------------------------------------------------------------------------
def test_import_and_construct_do_not_import_neo4j() -> None:
    code = (
        "import sys\n"
        "from campus_aegis.core.config import load_settings\n"
        "from campus_aegis.graph.backends.neo4j import Neo4jGraphStore\n"
        "settings = load_settings()\n"
        "settings.graph.neo4j_uri = 'bolt://localhost:7687'\n"
        "class FakeDriver:\n"
        "    def close(self):\n"
        "        pass\n"
        "Neo4jGraphStore(settings, driver_factory=lambda: FakeDriver())\n"
        "print('neo4j' in sys.modules)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "False"


def test_missing_driver_extra_raises_configuration_error(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "neo4j", None)
    store = Neo4jGraphStore(make_settings())
    with pytest.raises(ConfigurationError, match="requires the graph extra") as excinfo:
        store._driver_instance()
    assert isinstance(excinfo.value.__cause__, ImportError)


@pytest.mark.parametrize(
    "uri, profile, user, password, message",
    [
        ("", "local", "neo4j", "secret", "缺少 neo4j_uri"),
        ("http://localhost:7474", "local", "neo4j", "secret", "bolt"),
        ("bolt://localhost:7687", "production", "neo4j", "secret", "TLS"),
        ("neo4j+s://graph.example:7687", "production", "neo4j", "", "authentication"),
    ],
    ids=["missing-uri", "bad-scheme", "prod-no-tls", "prod-no-credentials"],
)
def test_configuration_validation(uri, profile, user, password, message) -> None:
    settings = make_settings()
    settings.app.runtime_profile = profile
    settings.graph.neo4j_uri = uri
    settings.graph.neo4j_user = user
    settings.graph.neo4j_password = password
    with pytest.raises(ConfigurationError, match=message):
        Neo4jGraphStore(settings)


def test_production_tls_and_credentials_are_accepted() -> None:
    settings = make_settings()
    settings.app.runtime_profile = "production"
    settings.graph.neo4j_uri = "neo4j+s://graph.example:7687"
    store = Neo4jGraphStore(settings, driver_factory=lambda: FakeDriver())
    assert store.uri.startswith("neo4j+s://")


# --------------------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------------------
def test_ensure_schema_creates_node_and_relationship_constraints_and_indexes_once() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)
    store.ensure_schema()
    first_run = list(driver.calls)

    constraints = [call.text for call in first_run if call.text.startswith("CREATE CONSTRAINT")]
    node_constraints = [text for text in constraints if "REQUIRE n.node_id IS UNIQUE" in text]
    rel_constraints = [text for text in constraints if "REQUIRE r.edge_id IS UNIQUE" in text]
    indexes = [call.text for call in first_run if call.text.startswith("CREATE INDEX")]

    # 19 个节点唯一约束 + 26 个关系 edge_id 唯一约束。
    assert len(node_constraints) == len(NodeLabel) == 19
    assert len(rel_constraints) == len(RelationType) == 26
    assert all("IF NOT EXISTS" in text and "REQUIRE n.node_id IS UNIQUE" in text for text in node_constraints)
    for label in NodeLabel:
        assert any(
            f"CONSTRAINT aegis_{label.value.lower()}_node_id_unique" in text
            and f"(n:{label.value})" in text
            for text in node_constraints
        )
    for rel_type in RelationType:
        expected = (
            f"CREATE CONSTRAINT aegis_{rel_type.value.lower()}_edge_id_unique IF NOT EXISTS "
            f"FOR ()-[r:{rel_type.value}]-() REQUIRE r.edge_id IS UNIQUE"
        )
        assert expected in rel_constraints, rel_type.value

    expected_indexes = [
        (label, prop)
        for label, schema in NODE_SCHEMA.items()
        for prop in schema.key_props
        if _IDENTIFIER.match(prop) and prop not in _METADATA_PROPS
    ]
    assert len(indexes) == len(expected_indexes)
    for label, prop in expected_indexes:
        index_name = f"aegis_{label.value.lower()}_{prop.lower()}_idx"
        assert any(
            f"CREATE INDEX {index_name} IF NOT EXISTS" in text and f"ON (n.{prop})" in text
            for text in indexes
        ), (label.value, prop)
    assert any("ON (n.device_uuid)" in text for text in indexes)
    assert not any("ON (n.confidence)" in text for text in indexes)
    assert all(call.parameters == {} for call in first_run)
    # DDL 不计入数据读写统计。
    stats = store.stats()
    assert stats["queries"] == 0 and stats["writes"] == 0

    store.ensure_schema()
    assert len(driver.calls) == len(first_run)  # 进程内幂等：不重复下发 DDL


def test_lazy_ensure_initializes_once_and_covers_all_entrypoints() -> None:
    def handler(call):
        text = call.text
        if "RETURN count(r) AS written" in text:
            rows = call.parameters.get("rows")
            return FakeResult([record(written=len(rows) if rows is not None else 1)])
        if "RETURN count(r) AS closed" in text:
            return FakeResult([record(closed=0)])
        if "count(n) AS total" in text or "count(r) AS total" in text:
            return FakeResult([record(total=0)])
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver, ensure=False)

    store.get_node(NodeLabel.ASSET, "asset-1")  # 首个读写入口触发 Schema 初始化
    assert store._schema_ready is True
    initialized = len(schema_calls(driver))
    assert initialized == len(NodeLabel) + len(RelationType) + sum(
        1
        for schema in NODE_SCHEMA.values()
        for prop in schema.key_props
        if _IDENTIFIER.match(prop) and prop not in _METADATA_PROPS
    )

    # 后续所有读写入口都命中 _schema_ready，不再下发 DDL。
    store.find_nodes(NodeLabel.ASSET, os="linux")
    store.neighbors("asset-1", rel_types=[RelationType.LOCATED_AT], direction="out", limit=5)
    store.subgraph("asset-1", hops=0)
    store.query(GraphQuery(cypher="MATCH (n) RETURN n"))
    store.node_count()
    store.edge_count()
    store.snapshot()
    list(store.iter_nodes(batch_size=10))
    list(store.iter_edges(batch_size=10))
    store.upsert_node(asset())
    store.upsert_edge(located_edge())
    store.upsert_many([asset("asset-2")], [located_edge("edge-2", "asset-2", "space-2")])
    store.close_active_edge(RelationType.ASSIGNED_IP, "asset-1", NodeLabel.IP_ADDRESS)

    assert len(schema_calls(driver)) == initialized


# --------------------------------------------------------------------------------------
# 写入
# --------------------------------------------------------------------------------------
def test_upsert_node_atomically_merges_props_and_evidence_in_one_cypher() -> None:
    merged = fake_node(
        props={"device_uuid": "asset-1", "os": "linux", "tags": ["camera", "iot"]},
        evidence_ids=["ev-0", "ev-1"],
    )
    driver = FakeDriver(handler=lambda call: FakeResult([record(n=merged)]))
    store = make_store(driver)

    returned = store.upsert_node(asset())

    assert returned.node_id == "asset-1"
    assert returned.label is NodeLabel.ASSET
    assert returned.props == {"device_uuid": "asset-1", "os": "linux", "tags": ["camera", "iot"]}
    assert returned.evidence_ids == ["ev-0", "ev-1"]

    # 原子合并：只发一条写语句，不存在先读后写窗口。
    assert len(driver.calls) == 1
    write_call = driver.calls[0]
    text = write_call.text
    assert write_call.routing == "w"
    assert "MERGE (n:Asset {node_id: $node_id})" in text
    on_create = text.split("ON CREATE SET", 1)[1].split("ON MATCH SET", 1)[0]
    for field in ("props", "evidence_ids", "confidence", "source", "valid_from", "valid_to"):
        assert f"n.{field} = $" in on_create
    on_match = text.split("ON MATCH SET", 1)[1]
    # props 逐键覆盖（map + 右值优先），非整体替换。
    assert "n.props = coalesce(n.props, {}) + $props" in on_match
    # evidence 去重并集：已有在前，仅追加库中不存在的证据。
    assert "n.evidence_ids = n.evidence_ids + " in on_match
    assert "[x IN $evidence_ids WHERE NOT x IN n.evidence_ids]" in on_match
    # valid_from 不写 = 保留最早时间；其余字段覆盖。
    assert "n.valid_from" not in on_match
    assert "n.valid_to = $valid_to" in on_match
    assert "APOC" not in text

    params = write_call.parameters
    assert params["node_id"] == "asset-1"
    assert params["props"] == {"device_uuid": "asset-1", "os": "linux", "tags": ["camera", "iot"]}
    assert params["evidence_ids"] == ["ev-1"]
    assert params["mirror"] == {"device_uuid": "asset-1", "os": "linux"}
    assert "confidence" not in params["mirror"]
    assert params["confidence"] == 0.6
    assert store.stats()["nodes_upserted"] == 1


def test_upsert_edge_uses_atomic_merge_on_edge_id() -> None:
    driver = FakeDriver(handler=lambda call: FakeResult([record(written=1)]))
    store = make_store(driver)

    assert store.upsert_edge(located_edge()).edge_id == "edge-1"
    assert len(driver.calls) == 1
    call = driver.calls[0]
    text = call.text
    assert "MATCH (a:Asset {node_id: $src_id})" in text
    assert "MATCH (b:Space {node_id: $dst_id})" in text
    # 原子形态：先 MATCH 两端点，再按 edge_id MERGE；不再使用 OPTIONAL MATCH/FOREACH。
    assert "MERGE (a)-[r:LOCATED_AT {edge_id: $edge_id}]->(b)" in text
    on_create = text.split("ON CREATE SET", 1)[1].split("ON MATCH SET", 1)[0]
    for field in ("props", "evidence_ids", "confidence", "source", "valid_from", "valid_to"):
        assert f"r.{field} = $" in on_create
    on_match = text.split("ON MATCH SET", 1)[1]
    assert "r.props = coalesce(r.props, {}) + $props" in on_match
    assert "[x IN $evidence_ids WHERE NOT x IN r.evidence_ids]" in on_match
    assert "r.evidence_ids = r.evidence_ids + " in on_match
    assert "r.valid_from" not in on_match
    assert "OPTIONAL MATCH" not in text
    assert "FOREACH" not in text
    assert "RETURN count(r) AS written" in text
    assert call.routing == "w"
    params = call.parameters
    assert params["edge_id"] == "edge-1" and params["src_id"] == "asset-1" and params["dst_id"] == "space-1"
    assert params["props"] == {"floor": 3}
    assert store.stats()["edges_upserted"] == 1

    missing_endpoint = FakeDriver(handler=lambda call: FakeResult([record(written=0)]))
    with pytest.raises(GraphStoreError, match="端点节点不存在") as excinfo:
        make_store(missing_endpoint).upsert_edge(located_edge())
    assert excinfo.value.detail["written"] == 0


def test_edge_schema_validation_rejects_bad_endpoints_and_missing_props() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)

    bad_endpoint = GraphEdge(
        edge_id="bad-1",
        rel_type=RelationType.LOCATED_AT,
        src_label=NodeLabel.ALERT,
        src_id="alert-1",
        dst_label=NodeLabel.SPACE,
        dst_id="space-1",
    )
    with pytest.raises(ValidationError, match="源标签非法"):
        store.upsert_edge(bad_endpoint)

    missing_props = GraphEdge(
        edge_id="bad-2",
        rel_type=RelationType.MAPS_TO,
        src_label=NodeLabel.ALERT,
        src_id="alert-1",
        dst_label=NodeLabel.TECHNIQUE,
        dst_id="technique-1",
    )
    with pytest.raises(ValidationError, match="缺少必备属性"):
        store.upsert_edge(missing_props)
    assert driver.calls == []


def test_close_active_edge_uses_valid_to_is_null_and_parses_count() -> None:
    driver = FakeDriver(handler=lambda call: FakeResult([record(closed=2)]))
    store = make_store(driver)

    closed = store.close_active_edge(RelationType.ASSIGNED_IP, "asset-1", NodeLabel.IP_ADDRESS)

    assert closed == 2
    call = driver.calls[0]
    assert "(a:Asset {node_id: $src_id})" in call.text
    assert "-[r:ASSIGNED_IP]->" in call.text
    assert "(b:IPAddress)" in call.text
    assert "WHERE r.valid_to IS NULL" in call.text
    assert "SET r.valid_to = $at" in call.text
    assert "RETURN count(r) AS closed" in call.text
    assert call.parameters["src_id"] == "asset-1"
    assert isinstance(call.parameters["at"], datetime)
    assert store.stats()["edges_closed"] == 2


def test_close_active_edge_multi_source_relation_matches_by_node_id() -> None:
    driver = FakeDriver(handler=lambda call: FakeResult([record(closed=0)]))
    make_store(driver).close_active_edge(RelationType.TRIGGERS, "alert-1", NodeLabel.ASSET)
    assert "(a {node_id: $src_id})" in driver.calls[0].text
    assert "(a:Alert" not in driver.calls[0].text


def test_upsert_many_splits_batches_and_counts_entries() -> None:
    def handler(call):
        if "RETURN count(r) AS written" in call.text:
            return FakeResult([record(written=len(call.parameters["rows"]))])
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver)
    store.BATCH_SIZE = 2
    nodes = [asset(f"asset-{index}") for index in range(5)]
    edges = [located_edge(f"edge-{index}", f"asset-{index}", f"space-{index}") for index in range(3)]

    written = store.upsert_many(nodes, edges)

    assert written == 8
    # 原子合并后不再有独立的“证据读取”往返。
    node_reads = [call for call in driver.calls if "n.evidence_ids AS evidence_ids" in call.text]
    node_calls = [call for call in driver.calls if "MERGE (n:Asset" in call.text]
    edge_calls = [call for call in driver.calls if "MERGE (a)-[r:LOCATED_AT" in call.text]
    assert node_reads == []
    assert [len(call.parameters["rows"]) for call in node_calls] == [2, 2, 1]
    assert [len(call.parameters["rows"]) for call in edge_calls] == [2, 1]
    assert all("coalesce(n.props, {}) + row.props" in call.text for call in node_calls)
    assert all("coalesce(r.props, {}) + row.props" in call.text for call in edge_calls)
    assert store.stats()["nodes_upserted"] == 5
    assert store.stats()["edges_upserted"] == 3


def test_upsert_many_unions_evidence_server_side_across_duplicate_rows_in_batch() -> None:
    writes = []

    def handler(call):
        if "MERGE (n:Asset" in call.text:
            writes.append(call)
        return FakeResult()

    store = make_store(FakeDriver(handler=handler))
    first = asset().model_copy(update={"evidence_ids": ["ev-a"]})
    second = asset().model_copy(update={"evidence_ids": ["ev-b"]})

    store.upsert_many([first, second], [])

    assert len(writes) == 1  # 两行同一批、一次 UNWIND
    # 并集在服务端 ON MATCH 表达式内完成，行参数保留原值（不再由 Python 预合并）。
    on_match = writes[0].text.split("ON MATCH SET", 1)[1]
    assert "[x IN row.evidence_ids WHERE NOT x IN n.evidence_ids]" in on_match
    assert writes[0].parameters["rows"][0]["evidence_ids"] == ["ev-a"]
    assert writes[0].parameters["rows"][1]["evidence_ids"] == ["ev-b"]


def test_upsert_many_validates_everything_before_writing() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)
    bad = GraphEdge(
        edge_id="bad",
        rel_type=RelationType.MAPS_TO,
        src_label=NodeLabel.ALERT,
        src_id="a",
        dst_label=NodeLabel.TECHNIQUE,
        dst_id="t",
    )
    with pytest.raises(ValidationError):
        store.upsert_many([asset()], [bad])
    assert driver.calls == []


def test_upsert_many_error_carries_committed_count() -> None:
    def handler(call):
        text = call.text
        if "RETURN n.node_id AS node_id" in text:
            return FakeResult()
        if "MERGE (n:Asset" in text:
            if "asset-2" in str(call.parameters["rows"]):
                raise RuntimeError("connection reset")
            return FakeResult()
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver)
    store.BATCH_SIZE = 2

    with pytest.raises(GraphStoreError, match="已提交 2 条") as excinfo:
        store.upsert_many([asset(f"asset-{index}") for index in range(4)], [])

    assert excinfo.value.detail["written"] == 2
    assert isinstance(excinfo.value.__cause__, GraphStoreError)


def test_upsert_many_distinguishes_duplicate_relationship_count() -> None:
    def handler(call):
        if "RETURN count(r) AS written" in call.text:
            # 返回条数大于本批行数：重复关系 / 唯一约束未生效场景。
            return FakeResult([record(written=len(call.parameters["rows"]) + 1)])
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver)

    with pytest.raises(GraphStoreError, match="重复关系") as excinfo:
        store.upsert_many([], [located_edge("edge-1"), located_edge("edge-2")])

    assert excinfo.value.detail["matched"] == 3
    assert excinfo.value.detail["batch_rows"] == 2


# --------------------------------------------------------------------------------------
# 读取 / 子图 / 查询
# --------------------------------------------------------------------------------------
def test_get_node_find_nodes_and_neighbors_parse_schema_rows() -> None:
    root = fake_node(props='{"device_uuid":"asset-1","os":"linux"}')
    other = fake_node(node_id="asset-2", props='{"device_uuid":"asset-2","os":"windows"}')
    edge = fake_rel("LOCATED_AT", root, fake_node("Space", "space-1"), props='{"floor":3}')

    def handler(call):
        text = call.text
        if "RETURN r, startNode(r)" in text:
            return FakeResult([record(r=edge, s=root, e=edge.end_node)])
        if "node_id: $node_id" in text:
            return FakeResult([record(n=root)])
        if text.startswith("MATCH (n:Asset) RETURN n"):
            return FakeResult([record(n=root), record(n=other)])
        return FakeResult()

    store = make_store(FakeDriver(handler=handler))
    got = store.get_node(NodeLabel.ASSET, "asset-1")
    assert got is not None and got.props["os"] == "linux"

    found = store.find_nodes(NodeLabel.ASSET, os="linux")
    assert [node.node_id for node in found] == ["asset-1"]

    edges = store.neighbors("asset-1", rel_types=[RelationType.LOCATED_AT], direction="out", limit=5)
    assert len(edges) == 1
    assert edges[0].rel_type is RelationType.LOCATED_AT
    assert edges[0].src_id == "asset-1" and edges[0].dst_id == "space-1"
    assert edges[0].props == {"floor": 3}


def test_neighbors_places_where_between_match_and_return() -> None:
    seen = []

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        seen.append(call)
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver)

    store.neighbors("asset-1", rel_types=[RelationType.LOCATED_AT, RelationType.OWNED_BY], direction="in")

    text = seen[0].text
    assert text.index("MATCH (a {node_id: $node_id})<-[r]-(b)") < text.index(" WHERE ")
    assert text.index(" WHERE ") < text.index("RETURN r, startNode(r)")
    assert "WHERE type(r) IN $rel_types RETURN r" in text
    assert seen[0].parameters["rel_types"] == ["LOCATED_AT", "OWNED_BY"]


def test_subgraph_parses_path_and_reports_query_ms() -> None:
    root = fake_node()
    space = fake_node("Space", "space-1")
    organization = fake_node("Organization", "org-1")
    unknown = SimpleNamespace(labels=["Legacy"], _properties={"node_id": "x-1"})
    first = fake_rel("LOCATED_AT", root, space)
    second = fake_rel("OWNED_BY", root, organization, edge_id="edge-2")
    path = SimpleNamespace(nodes=[root, space, organization, unknown], relationships=[first, second])

    def handler(call):
        if "RETURN root" in call.text:
            return FakeResult([record(root=root)])
        if "MATCH p=" in call.text:
            assert "-[*1..2]-" in call.text
            return FakeResult([record(p=path)])
        return FakeResult()

    store = make_store(FakeDriver(handler=handler))
    subgraph = store.subgraph("asset-1", hops=2)

    assert subgraph.root_id == "asset-1" and subgraph.hops == 2
    assert {node.node_id for node in subgraph.nodes} == {"asset-1", "space-1", "org-1"}
    assert {edge.edge_id for edge in subgraph.edges} == {"edge-1", "edge-2"}
    assert subgraph.query_ms is not None and subgraph.query_ms >= 0
    assert isinstance(subgraph.query_ms, float)

    filtered = store.subgraph("asset-1", hops=2, labels=[NodeLabel.SPACE])
    assert [node.node_id for node in filtered.nodes] == ["space-1"]
    assert filtered.edges == []


def test_subgraph_hop_limit_uses_shared_max_subgraph_hops(monkeypatch) -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)
    assert neo4j_module.MAX_SUBGRAPH_HOPS >= 0
    monkeypatch.setattr(neo4j_module, "MAX_SUBGRAPH_HOPS", 1)
    with pytest.raises(ValidationError, match="不得超过 1"):
        store.subgraph("asset-1", hops=2)
    assert driver.calls == []  # 校验失败不触发惰性 Schema 初始化


def test_query_rejects_writes_call_multi_statement_and_row_limits() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)

    invalid = [
        ("MATCH (n) MERGE (m) RETURN n", "MERGE"),
        ("MATCH (n) CREATE (m) RETURN n", "CREATE"),
        ("MATCH (n) SET n.x = 1 RETURN n", "SET"),
        ("MATCH (n) DETACH DELETE n", "DETACH"),
        ("MATCH (n) UNWIND [1,2] AS x RETURN n", "UNWIND"),
        ("MATCH (n) LOAD CSV FROM 'x' AS row RETURN n", "LOAD"),
        ("CALL db.labels()", "CALL"),
        ("MATCH (n) CALL { WITH n RETURN n } RETURN n", "CALL"),
        ("MATCH (n) RETURN n LIMIT 5", "LIMIT/SKIP"),
        ("MATCH (n) RETURN n SKIP 5", "LIMIT/SKIP"),
        ("MATCH (n) RETURN n; MATCH (m) RETURN m", "单条语句"),
        ("MATCH (n) RETURN n;;", "单条语句"),
        ("RETURN 1", "MATCH 或 OPTIONAL MATCH"),
    ]
    for cypher, message in invalid:
        with pytest.raises(ValidationError, match=message):
            store.query(GraphQuery(cypher=cypher))
    assert driver.calls == []


def test_query_allows_read_only_literals_and_appends_hard_limit() -> None:
    seen = []

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        seen.append(call)
        return FakeResult([record(answer=1, observed_at="2026-01-02T03:04:05+00:00")])

    store = make_store(FakeDriver(handler=handler))

    rows = store.query(
        GraphQuery(
            cypher="MATCH (n) WHERE n.name = 'SET' OR n.note = 'CALL { }' RETURN n",
            parameters={"limit_hint": 1},
            timeout_ms=2500,
            max_rows=25,
        )
    )
    call = seen[-1]
    assert call.text.endswith("\nLIMIT 25")
    assert "WHERE n.name = 'SET'" in call.text  # 字面量中的 SET/CALL 不算写操作
    assert call.query.timeout == 2.5  # 事务超时通过 neo4j.Query(timeout=seconds) 传递
    assert call.parameters == {"limit_hint": 1}
    assert call.routing == "r"  # 读路由 READ
    assert rows == [{"answer": 1, "observed_at": "2026-01-02T03:04:05+00:00"}]

    # 大小写不敏感、OPTIONAL MATCH 起手、单个末尾分号均可。
    store.query(GraphQuery(cypher="match (n) return n;", max_rows=10))
    assert seen[-1].text == "match (n) return n\nLIMIT 10"
    store.query(GraphQuery(cypher="OPTIONAL MATCH (n) RETURN n", max_rows=3))
    assert seen[-1].text.endswith("\nLIMIT 3")


@pytest.mark.parametrize(
    "cypher",
    [
        # 撇号转义：字符串内的 '' 是一个转义引号，'; CREATE ...' 仍是字符串内容。
        "MATCH (n) WHERE n.x = 'a''; CREATE (x) RETURN x' RETURN n",
        # 反引号标识符中的写关键字是属性名，不是子句。
        "MATCH (n) RETURN n.`create` AS create_col, n.`set` AS set_col",
        # 字符串内的 CALL / 黑名单词不误报；// 出现在字符串里不是行注释。
        "MATCH (n) WHERE n.note = 'CALL db.labels()' AND n.url = 'http://example/x' RETURN n",
        # 双引号字符串中的 SET 与注释标记同样不误报。
        'MATCH (n) WHERE n.note = "SET n.x = 1 /* not a comment */" RETURN n',
    ],
    ids=["apostrophe-escape", "backtick-identifier", "string-call-url", "double-quote-set"],
)
def test_query_guard_does_not_false_positive_on_literals_and_identifiers(cypher: str) -> None:
    seen = []

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        seen.append(call)
        return FakeResult([record(ok=1)])

    store = make_store(FakeDriver(handler=handler))
    rows = store.query(GraphQuery(cypher=cypher))

    assert rows == [{"ok": 1}]
    assert seen[-1].routing == "r"
    assert seen[-1].text.endswith("\nLIMIT 1000")


@pytest.mark.parametrize(
    "cypher, message",
    [
        # 反引号标识符结束后紧跟写语句：标识符被剥离，分号/CREATE 必须暴露。
        ("MATCH (n) `x`; CREATE (n)", "单条语句"),
        # 行注释夹带：注释只吃到换行，换行后的 ; CREATE 必须被拒绝。
        ("MATCH (n)//x\n; CREATE (n)", "单条语句"),
        ("MATCH (n)//x\nCREATE (n) RETURN n", "CREATE"),
        # 块注释夹带写关键字。
        ("MATCH (n) /* harmless */ CREATE (n) RETURN n", "CREATE"),
        # 反引号内反斜杠不是转义：真实结束反引号之后的 CREATE 必须暴露。
        ("MATCH (n) RETURN n.`a\\` CREATE (n) RETURN n", "CREATE"),
        # 未闭合 → 拒绝而非猜测。
        ("MATCH (n) WHERE n.x = 'unterminated RETURN n", "未闭合的字符串"),
        ('MATCH (n) WHERE n.x = "unterminated RETURN n', "未闭合的字符串"),
        ("MATCH (n) RETURN n.`unterminated", "未闭合的反引号标识符"),
        ("MATCH (n) /* unterminated RETURN n", "未闭合的块注释"),
    ],
    ids=[
        "backtick-then-create",
        "line-comment-smuggle",
        "line-comment-create",
        "block-comment-create",
        "backtick-backslash-close",
        "unclosed-single-quote",
        "unclosed-double-quote",
        "unclosed-backtick",
        "unclosed-block-comment",
    ],
)
def test_query_guard_rejects_comment_and_identifier_bypass_vectors(cypher: str, message: str) -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)

    with pytest.raises(ValidationError, match=message):
        store.query(GraphQuery(cypher=cypher))
    assert driver.calls == []


@pytest.mark.parametrize(
    "query, message",
    [
        (GraphQuery(cypher=""), "不能为空"),
        (GraphQuery(cypher="RETURN 1", read_only=False), "只读"),
        (GraphQuery(cypher="MATCH (n) RETURN n", timeout_ms=0), "timeout_ms"),
        (GraphQuery(cypher="MATCH (n) RETURN n", max_rows=0), "max_rows"),
    ],
    ids=["empty", "writable", "bad-timeout", "bad-max-rows"],
)
def test_query_input_validation(query, message) -> None:
    driver = FakeDriver()
    with pytest.raises(ValidationError, match=message):
        make_store(driver, ensure=False).query(query)
    assert driver.calls == []


# --------------------------------------------------------------------------------------
# keyset 分页 / 快照 / JSON 损坏
# --------------------------------------------------------------------------------------
def test_iter_nodes_uses_keyset_pagination_and_platform_labels() -> None:
    nodes = [fake_node(node_id=f"asset-{index}") for index in range(1, 4)]
    seen: list[FakeCall] = []

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        seen.append(call)
        last = call.parameters["last"]
        size = call.parameters["batch"]
        remaining = [node for node in nodes if node._properties["node_id"] > last]
        return FakeResult([record(n=node) for node in remaining[:size]])

    store = make_store(FakeDriver(handler=handler))

    pages = list(store.iter_nodes(batch_size=2))
    assert [[node.node_id for node in page] for page in pages] == [
        ["asset-1", "asset-2"],
        ["asset-3"],
    ]
    assert all(
        "n.node_id > $last RETURN n ORDER BY n.node_id LIMIT $batch" in call.text for call in seen
    )
    assert seen[0].parameters == {"last": "", "batch": 2}
    assert seen[1].parameters == {"last": "asset-2", "batch": 2}
    # label=None 显式限定为本平台 19 个标签。
    assert "MATCH (n) WHERE (" in seen[0].text and "n:Asset" in seen[0].text

    seen.clear()
    list(store.iter_nodes(NodeLabel.ASSET, batch_size=2))
    assert seen[0].text.startswith("MATCH (n:Asset) WHERE n.node_id > $last")

    with pytest.raises(ValidationError, match="batch_size"):
        list(store.iter_nodes(batch_size=0))


def test_iter_edges_uses_keyset_pagination() -> None:
    root = fake_node()
    dst = fake_node("Space", "space-1")
    edges = [
        fake_rel("LOCATED_AT", root, dst, edge_id="edge-1"),
        fake_rel("OWNED_BY", root, fake_node("Organization", "org-1"), edge_id="edge-2"),
    ]
    seen: list[FakeCall] = []

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        seen.append(call)
        last = call.parameters["last"]
        size = call.parameters["batch"]
        remaining = [edge for edge in edges if edge._properties["edge_id"] > last]
        return FakeResult([record(r=edge) for edge in remaining[:size]])

    store = make_store(FakeDriver(handler=handler))
    pages = list(store.iter_edges(batch_size=1))

    assert [[edge.edge_id for edge in page] for page in pages] == [["edge-1"], ["edge-2"]]
    assert all(
        "WHERE r.edge_id > $last RETURN r ORDER BY r.edge_id LIMIT $batch" in call.text
        for call in seen
    )
    assert seen[0].parameters == {"last": "", "batch": 1}

    with pytest.raises(ValidationError, match="batch_size"):
        list(store.iter_edges(batch_size=-1))


def test_iter_nodes_skips_single_bad_row_and_counts_decode_skipped() -> None:
    good_first = fake_node(node_id="asset-1")
    broken = fake_node(node_id="asset-2", props="{not-json")
    good_last = fake_node(node_id="asset-3")
    replies = [[record(n=good_first), record(n=broken), record(n=good_last)]]

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        return FakeResult(replies.pop(0) if replies else [])

    store = make_store(FakeDriver(handler=handler))
    pages = list(store.iter_nodes(batch_size=3))

    assert [[node.node_id for node in page] for page in pages] == [["asset-1", "asset-3"]]
    assert store.stats()["decode_skipped"] == 1


def test_iter_nodes_full_page_decode_failure_raises_instead_of_truncating() -> None:
    broken = fake_node(props="{not-json")

    def handler(call):
        return FakeResult([record(n=broken), record(n=broken)])

    store = make_store(FakeDriver(handler=handler))
    with pytest.raises(GraphStoreError, match="整页解码失败") as excinfo:
        list(store.iter_nodes(batch_size=2))
    assert excinfo.value.detail["page_records"] == 2
    assert store.stats()["decode_skipped"] == 2


def test_iter_nodes_deduplicates_repeated_ids_keeping_first() -> None:
    first = fake_node(node_id="asset-1", source="first")
    duplicate = fake_node(node_id="asset-1", source="duplicate")
    replies = [[record(n=first), record(n=duplicate)]]

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        return FakeResult(replies.pop(0) if replies else [])

    store = make_store(FakeDriver(handler=handler))
    pages = list(store.iter_nodes(batch_size=2))

    assert [[node.source for node in page] for page in pages] == [["first"]]
    assert store.stats()["decode_skipped"] == 0


def test_iter_edges_skips_bad_rows_and_deduplicates_ids() -> None:
    root = fake_node()
    dst = fake_node("Space", "space-1")
    first = fake_rel("LOCATED_AT", root, dst, edge_id="edge-1", source="first")
    duplicate = fake_rel("LOCATED_AT", root, dst, edge_id="edge-1", source="duplicate")
    broken = fake_rel("LOCATED_AT", root, dst, edge_id="edge-2", props="{broken")
    replies = [[record(r=first), record(r=duplicate), record(r=broken)]]

    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        return FakeResult(replies.pop(0) if replies else [])

    store = make_store(FakeDriver(handler=handler))
    pages = list(store.iter_edges(batch_size=3))

    assert [[edge.source for edge in page] for page in pages] == [["first"]]
    assert store.stats()["decode_skipped"] == 1


def test_iter_edges_full_page_decode_failure_raises() -> None:
    root = fake_node()
    broken = fake_rel("LOCATED_AT", root, fake_node("Space", "space-1"), props="{broken")

    def handler(call):
        return FakeResult([record(r=broken)])

    store = make_store(FakeDriver(handler=handler))
    with pytest.raises(GraphStoreError, match="整页解码失败"):
        list(store.iter_edges(batch_size=1))


def test_snapshot_is_statistical_and_uses_per_schema_counts() -> None:
    """与 Nebula 修复后结构一致：仅统计型，``full=False``，无节点/边明细。"""

    def handler(call):
        text = call.text
        if "count(n) AS total" in text:
            if "(n:Asset)" in text:
                return FakeResult([record(total=2)])
            if "(n:IPAddress)" in text:
                return FakeResult([record(total=1)])
            return FakeResult([record(total=0)])
        if "count(r) AS total" in text:
            if "[r:LOCATED_AT]" in text:
                return FakeResult([record(total=2)])
            if "[r:OWNED_BY]" in text:
                return FakeResult([record(total=1)])
            return FakeResult([record(total=0)])
        return FakeResult()

    driver = FakeDriver(handler=handler)
    store = make_store(driver)
    snapshot = store.snapshot()

    assert set(snapshot) == {
        "backend", "node_count", "edge_count", "by_label", "edge_by_type", "full",
    }
    assert snapshot["backend"] == "neo4j"
    assert snapshot["node_count"] == 3 and snapshot["edge_count"] == 3
    assert snapshot["by_label"] == {"Asset": 2, "IPAddress": 1}
    assert snapshot["edge_by_type"] == {"LOCATED_AT": 2, "OWNED_BY": 1}
    assert snapshot["full"] is False
    # 每个 Schema 标签/关系一条 count；不物化全量对象，也不返回明细字段。
    assert len(driver.calls) == len(NodeLabel) + len(RelationType)
    assert all("count(n) AS total" in call.text or "count(r) AS total" in call.text for call in driver.calls)


def test_corrupt_json_props_raise_graph_store_error() -> None:
    broken_node = fake_node(props="{not-valid-json")

    def node_handler(call):
        if "node_id: $node_id" in call.text:
            return FakeResult([record(n=broken_node)])
        return FakeResult()

    store = make_store(FakeDriver(handler=node_handler))
    with pytest.raises(GraphStoreError, match="JSON 解析失败"):
        store.get_node(NodeLabel.ASSET, "asset-1")

    root = fake_node()
    broken_rel = fake_rel("LOCATED_AT", root, fake_node("Space", "space-1"), props="{broken")

    def edge_handler(call):
        if "RETURN r, startNode(r)" in call.text:
            return FakeResult([record(r=broken_rel, s=root, e=broken_rel.end_node)])
        return FakeResult()

    store = make_store(FakeDriver(handler=edge_handler))
    with pytest.raises(GraphStoreError, match="JSON 解析失败"):
        store.neighbors("asset-1", direction="out")


# --------------------------------------------------------------------------------------
# 失败映射 / 生命周期 / 入参校验
# --------------------------------------------------------------------------------------
def test_statement_failures_map_to_graph_store_error_with_cause() -> None:
    def handler(call):
        if is_schema_call(call.text):
            return FakeResult()
        if "RETURN n.node_id AS node_id" in call.text:
            return FakeResult()
        raise RuntimeError("connection reset")

    driver = FakeDriver(handler=handler)
    store = make_store(driver)
    with pytest.raises(GraphStoreError, match="节点写入失败") as excinfo:
        store.upsert_node(asset())
    assert isinstance(excinfo.value.__cause__, RuntimeError)
    assert store.stats()["failures"] == 1

    with pytest.raises(GraphStoreError, match="时序边关闭") as excinfo:
        store.close_active_edge(RelationType.ASSIGNED_IP, "asset-1", NodeLabel.IP_ADDRESS)
    assert isinstance(excinfo.value.__cause__, RuntimeError)
    assert store.stats()["failures"] == 2


def test_driver_init_and_close_failures_map_to_graph_store_error() -> None:
    def broken_factory():
        raise RuntimeError("auth rejected")

    with pytest.raises(GraphStoreError, match="驱动初始化失败") as excinfo:
        Neo4jGraphStore(make_settings(), driver_factory=broken_factory)._driver_instance()
    assert isinstance(excinfo.value.__cause__, RuntimeError)

    driver = FakeDriver()
    driver.close_error = RuntimeError("socket closed")
    store = make_store(driver, ensure=False)
    store.node_count()  # 触发惰性建连与 Schema 初始化
    with pytest.raises(GraphStoreError, match="连接关闭失败"):
        store.close()


def test_close_releases_driver_once_and_is_lazy_before_use() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)
    assert store.stats()["queries"] == 0
    store.close()  # 从未建连：无驱动可释放，no-op
    assert driver.close_calls == 0
    store.node_count()
    store.close()
    store.close()
    assert driver.close_calls == 1


def test_input_validation_rejects_bad_types_ids_labels_and_limits() -> None:
    driver = FakeDriver()
    store = make_store(driver, ensure=False)

    with pytest.raises(ValidationError, match="需要 GraphNode"):
        store.upsert_node(SimpleNamespace(node_id="x", label=NodeLabel.ASSET, props={}))
    with pytest.raises(ValidationError, match="node_id"):
        store.upsert_node(asset().model_copy(update={"node_id": ""}))
    with pytest.raises(ValidationError, match="NodeLabel"):
        store.upsert_node(asset().model_copy(update={"label": "Bogus"}))
    with pytest.raises(ValidationError, match="props 必须是 dict"):
        store.upsert_node(asset().model_copy(update={"props": []}))

    with pytest.raises(ValidationError, match="edge_id"):
        store.upsert_edge(located_edge().model_copy(update={"edge_id": ""}))
    with pytest.raises(ValidationError, match="dst_id"):
        store.upsert_edge(located_edge().model_copy(update={"dst_id": " "}))
    with pytest.raises(ValidationError, match="RelationType"):
        store.upsert_edge(located_edge().model_copy(update={"rel_type": "NOPE"}))

    with pytest.raises(ValidationError, match="非法方向"):
        store.neighbors("asset-1", direction="sideways")
    with pytest.raises(ValidationError, match="limit"):
        store.neighbors("asset-1", limit=-1)
    with pytest.raises(ValidationError, match="node_id"):
        store.get_node(NodeLabel.ASSET, "")
    with pytest.raises(ValidationError, match="hops"):
        store.subgraph("asset-1", hops=neo4j_module.MAX_SUBGRAPH_HOPS + 1)
    assert driver.calls == []


def test_stats_expose_only_measured_counters() -> None:
    driver = FakeDriver(handler=lambda call: FakeResult([record(written=1, closed=1, total=1)]))
    store = make_store(driver)
    store.upsert_edge(located_edge())
    store.close_active_edge(RelationType.ASSIGNED_IP, "asset-1", NodeLabel.IP_ADDRESS)
    store.node_count()
    stats = store.stats()
    assert stats == {
        "queries": 1,
        "writes": 2,
        "failures": 0,
        "nodes_upserted": 0,
        "edges_upserted": 1,
        "edges_closed": 1,
        "decode_skipped": 0,
    }
