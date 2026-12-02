"""每日图快照链路与批量写入契约测试（设计方案 §5.2.3）。

覆盖：
- ``export``：流式迭代（假 store 的 iter_* 批接口）、文件落盘、SHA256SUMS 与文件哈希一致、
  JSON 结构含 schema_version / nodes / edges / counts / content_hash；
- ``export`` 计数口径：逐标签计数核对（不使用全局 node_count），枚举不完整必须报错；
- ``SHA256SUMS`` append-only：旧条目逐行原样保留、不重算；同名追加不能覆盖旧基线；
- ``restore``：空库往返、重复恢复幂等（写后 content_hash 核对）、非空拒绝 / ``--force``、
  ``.restore-in-progress`` 标记的创建/清理、content_hash 不一致报错；
- ``verify``：清单全部条目校验（篡改旧文件也报错）、未登记文件 warning、content_hash 校验；
- ``upsert_many`` 跨后端契约：memory / sqlite 的批量写结果与循环单条写一致；
- CLI ``--help`` 退出码 0，``export`` / ``restore`` 子命令在 tmp 目录端到端可用。

说明：本测试只验证快照链路的正确性，不声称任何吞吐 / 延迟指标（5000 TPS、3 跳 P95
≤300ms 需真实集群压测，见模块 docstring）。
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from campus_aegis.core.errors import GraphStoreError, ValidationError
from campus_aegis.graph import snapshot_tool
from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.graph.backends.sqlite import SqliteGraphStore
from campus_aegis.graph.store import GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

ASSET = NodeLabel.ASSET
SPACE = NodeLabel.SPACE
ORG = NodeLabel.ORGANIZATION
ACCOUNT = NodeLabel.ACCOUNT
ALERT = NodeLabel.ALERT
TECHNIQUE = NodeLabel.TECHNIQUE


# --------------------------------------------------------------------------------------
# 测试数据 / 工具
# --------------------------------------------------------------------------------------
def _nodes() -> list[GraphNode]:
    return [
        GraphNode(
            node_id="asset-1",
            label=ASSET,
            props={"name": "camera-1", "ip": "10.0.0.10"},
            confidence=0.9,
            evidence_ids=["ev-asset"],
            source="test",
        ),
        GraphNode(node_id="space-1", label=SPACE, props={"room": "304"}, source="test"),
        GraphNode(node_id="org-1", label=ORG, props={"name": "实验室"}, source="test"),
        GraphNode(node_id="account-1", label=ACCOUNT, props={"principal": "u1"}, source="test"),
        GraphNode(node_id="alert-1", label=ALERT, props={"rule_id": "r-1"}, source="test"),
        GraphNode(node_id="technique-1", label=TECHNIQUE, props={"attck_id": "T1018"}, source="test"),
    ]


def _edges() -> list[GraphEdge]:
    return [
        GraphEdge(
            edge_id="e-loc",
            rel_type=RelationType.LOCATED_AT,
            src_label=ASSET,
            src_id="asset-1",
            dst_label=SPACE,
            dst_id="space-1",
            confidence=0.8,
            evidence_ids=["ev-loc"],
            source="test",
        ),
        GraphEdge(
            edge_id="e-own",
            rel_type=RelationType.OWNED_BY,
            src_label=ASSET,
            src_id="asset-1",
            dst_label=ORG,
            dst_id="org-1",
            source="test",
        ),
        GraphEdge(
            edge_id="e-bound",
            rel_type=RelationType.BOUND_TO,
            src_label=ASSET,
            src_id="asset-1",
            dst_label=ACCOUNT,
            dst_id="account-1",
            source="test",
        ),
        GraphEdge(
            edge_id="e-map",
            rel_type=RelationType.MAPS_TO,
            src_label=ALERT,
            src_id="alert-1",
            dst_label=TECHNIQUE,
            dst_id="technique-1",
            props={"method": "rule_tag"},
            source="test",
        ),
    ]


def _seed(store: GraphStore) -> None:
    for node in _nodes():
        store.upsert_node(node.model_copy(deep=True))
    for edge in _edges():
        store.upsert_edge(edge.model_copy(deep=True))


def _graph_view(store: GraphStore) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
    """与后端无关的可比较视图（节点按 label/id，边按 edge_id）。"""

    nodes = sorted(
        (
            (node.label.value, node.node_id, node.props, node.confidence, tuple(node.evidence_ids))
            for node in store.find_nodes()
        ),
        key=lambda item: (item[0], item[1]),
    )
    edges: dict[str, tuple[Any, ...]] = {}
    for node in store.find_nodes():
        for edge in store.neighbors(node.node_id, direction="out", limit=10_000):
            edges[edge.edge_id] = (
                edge.rel_type.value,
                edge.src_label.value,
                edge.src_id,
                edge.dst_label.value,
                edge.dst_id,
                edge.props,
                edge.confidence,
                tuple(edge.evidence_ids),
            )
    return nodes, sorted(edges.items())


def _read_sums(directory: Path) -> dict[str, str]:
    """与实现一致：同名条目取首个。"""

    entries: dict[str, str] = {}
    for line in (directory / snapshot_tool.SHA256_SUMS_FILENAME).read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            entries.setdefault(name, digest)
    return entries


def _write_manifest(directory: Path, entries: dict[str, str]) -> Path:
    path = directory / snapshot_tool.SHA256_SUMS_FILENAME
    path.write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(entries.items())), encoding="utf-8")
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sqlite(tmp_path: Path, name: str = "graph.sqlite3") -> SqliteGraphStore:
    return SqliteGraphStore(tmp_path / name)


def _store_factory(kind: str, tmp_path: Path) -> GraphStore:
    if kind == "memory":
        return InMemoryGraphStore()
    if kind == "sqlite":
        return _sqlite(tmp_path, f"{kind}.sqlite3")
    raise AssertionError(f"unknown store kind: {kind}")


class _StreamingStore:
    """假 store：只实现 iter_* 流式契约，用来锁定导出不得依赖 snapshot()/find_nodes。

    ``node_count(None)`` / ``edge_count(None)`` 故意返回离谱值，证明导出走逐标签/逐类型
    计数口径而不是全局计数。
    """

    backend = "fake-stream"

    def __init__(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> None:
        self.nodes = list(nodes)
        self.edges = list(edges)
        self.batch_sizes: list[int] = []
        self.node_labels: list[NodeLabel | None] = []

    def iter_nodes(self, label: NodeLabel | None = None, *, batch_size: int = 500):  # noqa: ANN201
        self.batch_sizes.append(batch_size)
        self.node_labels.append(label)
        selected = [node for node in self.nodes if label is None or node.label == label]
        selected.sort(key=lambda node: (node.node_id, node.label.value))
        for start in range(0, len(selected), batch_size):
            yield selected[start:start + batch_size]

    def iter_edges(self, *, batch_size: int = 500):  # noqa: ANN201
        self.batch_sizes.append(batch_size)
        for start in range(0, len(self.edges), batch_size):
            yield self.edges[start:start + batch_size]

    def node_count(self, label: NodeLabel | None = None) -> int:
        if label is None:
            return 10**6
        return sum(1 for node in self.nodes if node.label == label)

    def edge_count(self, rel_type: RelationType | None = None) -> int:
        if rel_type is None:
            return 10**6
        return sum(1 for edge in self.edges if edge.rel_type == rel_type)

    def snapshot(self) -> dict[str, Any]:
        raise AssertionError("export 不得依赖 snapshot()")

    def find_nodes(self, *args: Any, **kwargs: Any) -> list[GraphNode]:
        raise AssertionError("export 不得回退到 find_nodes")


# --------------------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------------------
def test_export_writes_snapshot_and_matching_sha256sums(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"

    result = snapshot_tool.export(store, snapshot_dir)

    snapshot_file = Path(result["file"])
    assert snapshot_file.is_file()
    assert snapshot_file.parent == snapshot_dir
    assert snapshot_file.name.startswith(snapshot_tool.SNAPSHOT_FILE_PREFIX)
    assert snapshot_file.name.endswith(snapshot_tool.SNAPSHOT_FILE_SUFFIX)

    digest = hashlib.sha256(snapshot_file.read_bytes()).hexdigest()
    assert result["sha256"] == digest
    assert result["node_count"] == len(_nodes()) == 6
    assert result["edge_count"] == len(_edges()) == 4

    sums = _read_sums(snapshot_dir)
    assert sums == {snapshot_file.name: digest}

    payload = json.loads(snapshot_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == snapshot_tool.SNAPSHOT_SCHEMA_VERSION
    assert payload["backend"] == "sqlite"
    assert payload["exported_at"]
    assert payload["node_count"] == len(payload["nodes"]) == 6
    assert payload["edge_count"] == len(payload["edges"]) == 4
    assert payload["content_hash"] == result["content_hash"]
    # 内容哈希与迭代顺序无关：从落盘记录重算必须得到同一结果。
    assert payload["content_hash"] == snapshot_tool.canonical_content_hash(payload["nodes"], payload["edges"])

    # 节点按 (label, node_id)、边按 edge_id 稳定排序，便于回归 diff。
    node_keys = [(item["label"], item["node_id"]) for item in payload["nodes"]]
    assert node_keys == sorted(node_keys)
    edge_ids = [item["edge_id"] for item in payload["edges"]]
    assert edge_ids == sorted(edge_ids)

    # 所有边都必须携带时序 / 置信度 / 证据字段（§5.2.3）。
    for item in payload["edges"]:
        for key in ("valid_from", "valid_to", "confidence", "evidence_ids"):
            assert key in item
    assert {item["edge_id"] for item in payload["edges"]} == {edge.edge_id for edge in _edges()}


def test_export_streams_via_iter_batches(tmp_path: Path) -> None:
    store = _StreamingStore(list(reversed(_nodes())), list(reversed(_edges())))
    snapshot_dir = tmp_path / "streamed"

    result = snapshot_tool.export(store, snapshot_dir, batch_size=2)

    assert result["node_count"] == 6 and result["edge_count"] == 4
    assert store.batch_sizes and set(store.batch_sizes) == {2}
    # 逐平台标签枚举，绝不请求全局 (label=None) 节点。
    assert None not in store.node_labels
    assert set(store.node_labels) == set(NodeLabel)
    payload = json.loads(Path(result["file"]).read_text(encoding="utf-8"))
    assert {item["node_id"] for item in payload["nodes"]} == {node.node_id for node in _nodes()}
    assert {item["edge_id"] for item in payload["edges"]} == {edge.edge_id for edge in _edges()}


def test_content_hash_is_iteration_order_independent(tmp_path: Path) -> None:
    nodes = _nodes()
    edges = _edges()
    shuffled = _StreamingStore(list(reversed(nodes)), list(reversed(edges)))
    ordered = _StreamingStore(nodes, edges)

    first = snapshot_tool.export(shuffled, tmp_path / "a", batch_size=1)
    second = snapshot_tool.export(ordered, tmp_path / "b", batch_size=5)

    assert first["content_hash"] == second["content_hash"]
    assert first["content_hash"] == snapshot_tool.canonical_content_hash(nodes, edges)


def test_content_hash_normalizes_naive_aware_and_offset_datetimes() -> None:
    """同一时刻的 naive / UTC aware / +08:00 表示必须得到同一 content_hash。"""

    moment_utc = datetime(2026, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)
    naive = moment_utc.replace(tzinfo=None)
    offset = moment_utc.astimezone(timezone(timedelta(hours=8)))

    def node(value: datetime) -> GraphNode:
        return GraphNode(node_id="n-1", label=ASSET, props={"name": "x"}, valid_from=value, source="test")

    hash_naive = snapshot_tool.canonical_content_hash([node(naive)], [])
    hash_aware = snapshot_tool.canonical_content_hash([node(moment_utc)], [])
    hash_offset = snapshot_tool.canonical_content_hash([node(offset)], [])
    assert hash_naive == hash_aware == hash_offset

    # 落盘 JSON 记录（ISO 字符串）与模型对象必须走同一条规范化路径，哈希一致。
    assert (
        snapshot_tool.canonical_content_hash([node(naive).model_dump(mode="json")], [])
        == hash_naive
    )
    # 字段插入顺序不影响哈希（sort_keys 固定字段顺序）。
    record = {"node_id": "n-1", "label": "Asset", "valid_from": naive, "props": {"name": "x"}, "source": "test"}
    reordered = {"source": "test", "props": {"name": "x"}, "valid_from": naive, "label": "Asset", "node_id": "n-1"}
    assert snapshot_tool.canonical_content_hash([record], []) == snapshot_tool.canonical_content_hash([reordered], [])


def test_export_aborts_when_per_label_count_mismatch(tmp_path: Path) -> None:
    store = _StreamingStore(_nodes(), _edges())
    original = store.node_count

    def lying_count(label: NodeLabel | None = None) -> int:
        return original(label) + 1 if label == ASSET else original(label)

    store.node_count = lying_count  # type: ignore[method-assign]

    with pytest.raises(GraphStoreError, match="节点枚举不完整"):
        snapshot_tool.export(store, tmp_path / "snapshots")

    # 不留下残缺快照，也不登记基线。
    assert not list((tmp_path / "snapshots").glob("graph-snapshot-*.json"))
    assert not (tmp_path / "snapshots" / snapshot_tool.SHA256_SUMS_FILENAME).exists()


def test_export_aborts_when_edge_count_mismatch(tmp_path: Path) -> None:
    store = _StreamingStore(_nodes(), _edges())
    original = store.edge_count

    def lying_count(rel_type: RelationType | None = None) -> int:
        return original(rel_type) + 1 if rel_type == RelationType.MAPS_TO else original(rel_type)

    store.edge_count = lying_count  # type: ignore[method-assign]

    with pytest.raises(GraphStoreError, match="边枚举不完整"):
        snapshot_tool.export(store, tmp_path / "snapshots")


# --------------------------------------------------------------------------------------
# SHA256SUMS append-only
# --------------------------------------------------------------------------------------
def test_manifest_is_append_only_and_never_rehashes_old_entries(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"

    first = snapshot_tool.export(store, snapshot_dir)
    manifest_after_first = (snapshot_dir / snapshot_tool.SHA256_SUMS_FILENAME).read_text(encoding="utf-8")
    first_line = next(line for line in manifest_after_first.splitlines() if first["file"].endswith(line.split(None, 1)[1]))
    assert first["sha256"] in first_line

    # 篡改旧快照后再次导出：append-only 必须保留旧条目的原始哈希（绝不重算“洗白”）。
    Path(first["file"]).write_text(Path(first["file"]).read_text(encoding="utf-8") + " ", encoding="utf-8")

    second = snapshot_tool.export(store, snapshot_dir)
    manifest_after_second = (snapshot_dir / snapshot_tool.SHA256_SUMS_FILENAME).read_text(encoding="utf-8")

    assert manifest_after_second.startswith(manifest_after_first)
    assert first_line in manifest_after_second
    entries = _read_sums(snapshot_dir)
    assert entries[Path(first["file"]).name] == first["sha256"]
    assert entries[Path(second["file"]).name] == second["sha256"]


def test_verify_rejects_tampered_old_manifest_entry(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    first = snapshot_tool.export(store, snapshot_dir)
    second = snapshot_tool.export(store, snapshot_dir)

    Path(first["file"]).write_text(Path(first["file"]).read_text(encoding="utf-8") + " ", encoding="utf-8")

    # verify 校验清单全部条目：即使校验的是新快照，旧文件被篡改也必须报错。
    with pytest.raises(ValidationError, match="哈希校验失败"):
        snapshot_tool.verify(second["file"])
    with pytest.raises(ValidationError, match="哈希校验失败"):
        snapshot_tool.verify(first["file"])


def test_appended_rebaseline_cannot_override_existing_manifest_entry(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(store, snapshot_dir)
    snapshot_file = Path(result["file"])

    snapshot_file.write_text(snapshot_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with (snapshot_dir / snapshot_tool.SHA256_SUMS_FILENAME).open("a", encoding="utf-8") as handle:
        handle.write(f"{_sha256(snapshot_file)}  {snapshot_file.name}\n")

    # 旧条目优先：后追加的同名条目不能把篡改后的文件“洗白”。
    with pytest.raises(ValidationError, match="哈希校验失败"):
        snapshot_tool.verify(snapshot_file)


def test_verify_reports_unregistered_snapshot_files_as_warnings(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(store, snapshot_dir)

    unregistered = snapshot_dir / "graph-snapshot-99991231T000000000000Z.json"
    unregistered.write_text("{}\n", encoding="utf-8")

    verdict = snapshot_tool.verify(result["file"])

    assert verdict["hash_match"] is True
    assert verdict["manifest_entries"] == 1
    assert any("未登记" in warning and unregistered.name in warning for warning in verdict["warnings"])


def test_snapshot_filenames_do_not_collide_within_same_microsecond(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``datetime.utcnow`` 微秒相同也必须靠 uuid 后缀生成不同文件名。"""

    frozen = datetime(2026, 1, 1, 12, 0, 0, 123456)

    class _FrozenDatetime(datetime):
        @classmethod
        def utcnow(cls) -> datetime:
            return frozen

    monkeypatch.setattr(snapshot_tool, "datetime", _FrozenDatetime)
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"

    first = snapshot_tool.export(store, snapshot_dir)
    second = snapshot_tool.export(store, snapshot_dir)

    assert first["file"] != second["file"]
    shared_prefix = f"{snapshot_tool.SNAPSHOT_FILE_PREFIX}20260101T120000123456Z-"
    assert Path(first["file"]).name.startswith(shared_prefix)
    assert Path(second["file"]).name.startswith(shared_prefix)
    assert len(_read_sums(snapshot_dir)) == 2


def test_manifest_lock_is_released_after_export(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"

    snapshot_tool.export(store, snapshot_dir)

    assert not (snapshot_dir / snapshot_tool.MANIFEST_LOCK_FILENAME).exists()


def test_export_fails_when_manifest_lock_is_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(snapshot_tool, "MANIFEST_LOCK_RETRY_DELAY", 0.0)
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    snapshot_dir.mkdir()
    held = snapshot_dir / snapshot_tool.MANIFEST_LOCK_FILENAME
    held.write_text("held-by-other-process\n", encoding="utf-8")

    with pytest.raises(GraphStoreError, match="清单锁"):
        snapshot_tool.export(store, snapshot_dir)

    # 未获取到锁的一方不得删除其它进程的锁文件。
    assert held.exists()


def test_concurrent_exports_serialize_manifest_appends(tmp_path: Path) -> None:
    store = InMemoryGraphStore()
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    barrier = threading.Barrier(4)
    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait()
            results.append(snapshot_tool.export(store, snapshot_dir))
        except BaseException as exc:  # pragma: no cover - 断言里报告
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors
    assert len(results) == 4
    assert len({result["file"] for result in results}) == 4
    entries = _read_sums(snapshot_dir)
    assert len(entries) == 4
    for result in results:
        name = Path(result["file"]).name
        assert entries[name] == result["sha256"]
        assert _sha256(Path(result["file"])) == result["sha256"]
    assert not (snapshot_dir / snapshot_tool.MANIFEST_LOCK_FILENAME).exists()


# --------------------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("target_kind", ["memory", "sqlite"])
def test_restore_round_trip_and_idempotent(tmp_path: Path, target_kind: str) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    result = snapshot_tool.export(source, tmp_path / "snapshots")

    target = _store_factory(target_kind, tmp_path / "target")
    assert target.node_count() == 0 and target.edge_count() == 0

    restored = snapshot_tool.restore(target, result["file"])
    assert restored["node_count"] == 6
    assert restored["edge_count"] == 4
    assert restored["written"] == 10
    assert restored["already_restored"] is False
    assert restored["content_hash"] == result["content_hash"]
    assert target.node_count() == 6
    assert target.edge_count() == 4

    node = target.get_node(ASSET, "asset-1")
    assert node is not None
    assert node.props == {"name": "camera-1", "ip": "10.0.0.10"}
    assert node.confidence == pytest.approx(0.9)
    assert node.evidence_ids == ["ev-asset"]

    edge = next(item for item in target.neighbors("asset-1", direction="out", limit=100) if item.edge_id == "e-loc")
    assert edge.src_id == "asset-1" and edge.dst_id == "space-1"
    assert edge.confidence == pytest.approx(0.8)
    assert edge.evidence_ids == ["ev-loc"]
    assert edge.valid_from is not None and edge.valid_to is None

    # 重复恢复必须幂等：内容哈希一致即成功，不重写、不产生重复条目。
    again = snapshot_tool.restore(target, result["file"])
    assert again["already_restored"] is True
    assert again["written"] == 0
    assert target.node_count() == 6
    assert target.edge_count() == 4

    verification = snapshot_tool.verify(result["file"], store=target)
    assert verification["hash_match"] is True
    assert verification["content_hash_match"] is True
    assert verification["store"]["match"] is True


def test_restore_rejects_non_empty_target_without_force(tmp_path: Path) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    result = snapshot_tool.export(source, tmp_path / "snapshots")

    target = InMemoryGraphStore()
    target.upsert_node(GraphNode(node_id="other-1", label=ASSET, props={"name": "other"}, source="test"))

    with pytest.raises(GraphStoreError, match="非空"):
        snapshot_tool.restore(target, result["file"])
    assert target.node_count() == 1


def test_restore_force_replays_upsert_into_non_empty_target(tmp_path: Path) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    result = snapshot_tool.export(source, tmp_path / "snapshots")

    # 目标库用快照同一批节点但改一个属性：默认必须拒绝；--force 的 upsert 覆盖属性后收敛。
    payload = json.loads(Path(result["file"]).read_text(encoding="utf-8"))
    target = InMemoryGraphStore()
    for raw in payload["nodes"]:
        node = GraphNode.model_validate(raw)
        if node.node_id == "asset-1":
            node.props = {"name": "wrong", "ip": "10.0.0.99"}
        target.upsert_node(node)

    with pytest.raises(GraphStoreError, match="非空"):
        snapshot_tool.restore(target, result["file"])

    restored = snapshot_tool.restore(target, result["file"], force=True)
    assert restored["written"] == 10
    assert restored["already_restored"] is False
    assert target.get_node(ASSET, "asset-1").props == {"name": "camera-1", "ip": "10.0.0.10"}
    assert target.node_count() == 6 and target.edge_count() == 4
    assert snapshot_tool.verify(result["file"], store=target)["store"]["match"] is True


class _CountingStore(InMemoryGraphStore):
    def __init__(self) -> None:
        super().__init__()
        self.upsert_calls = 0

    def upsert_node(self, node: GraphNode) -> GraphNode:
        self.upsert_calls += 1
        return super().upsert_node(node)

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        self.upsert_calls += 1
        return super().upsert_edge(edge)


def test_restore_force_is_idempotent_and_never_rewrites_equal_content(tmp_path: Path) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    result = snapshot_tool.export(source, tmp_path / "snapshots")
    target = _CountingStore()

    first = snapshot_tool.restore(target, result["file"], force=True)
    assert first["written"] == 10
    assert first["already_restored"] is False
    assert target.upsert_calls == 10

    # --force 只解除“非空拒绝”，内容哈希一致时仍必须幂等短路、不重写。
    second = snapshot_tool.restore(target, result["file"], force=True)
    assert second["already_restored"] is True
    assert second["written"] == 0
    assert target.upsert_calls == 10
    assert target.node_count() == 6 and target.edge_count() == 4


class _MarkerProbeStore(InMemoryGraphStore):
    def __init__(self, marker: Path) -> None:
        super().__init__()
        self.marker = marker
        self.marker_seen_during_write = False

    def upsert_node(self, node: GraphNode) -> GraphNode:
        self.marker_seen_during_write = self.marker_seen_during_write or self.marker.exists()
        return super().upsert_node(node)


class _InterruptingStore(_MarkerProbeStore):
    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        self.marker_seen_during_write = self.marker_seen_during_write or self.marker.exists()
        raise RuntimeError("simulated interruption")


def test_restore_maintains_in_progress_marker(tmp_path: Path) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(source, snapshot_dir)
    marker = snapshot_dir / snapshot_tool.RESTORE_IN_PROGRESS_FILENAME

    target = _MarkerProbeStore(marker)
    snapshot_tool.restore(target, result["file"])

    assert target.marker_seen_during_write is True
    assert not marker.exists()


def test_restore_removes_marker_after_interruption(tmp_path: Path) -> None:
    source = _sqlite(tmp_path, "source.sqlite3")
    _seed(source)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(source, snapshot_dir)
    marker = snapshot_dir / snapshot_tool.RESTORE_IN_PROGRESS_FILENAME

    target = _InterruptingStore(marker)
    with pytest.raises(RuntimeError, match="simulated interruption"):
        snapshot_tool.restore(target, result["file"])

    assert target.marker_seen_during_write is True
    assert not marker.exists()


def test_restore_and_verify_reject_content_hash_mismatch(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(store, snapshot_dir)
    snapshot_file = Path(result["file"])

    payload = json.loads(snapshot_file.read_text(encoding="utf-8"))
    payload["nodes"][0]["props"]["name"] = "tampered"
    snapshot_file.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    # 同步重算文件哈希基线，确保失败原因只能是 content_hash，而不是文件 SHA256。
    _write_manifest(snapshot_dir, {snapshot_file.name: _sha256(snapshot_file)})

    with pytest.raises(ValidationError, match="content_hash"):
        snapshot_tool.restore(store, snapshot_file)
    with pytest.raises(ValidationError, match="content_hash"):
        snapshot_tool.verify(snapshot_file)


def test_restore_rejects_tampered_snapshot(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    result = snapshot_tool.export(store, tmp_path / "snapshots")
    snapshot_file = Path(result["file"])

    original = snapshot_file.read_text(encoding="utf-8")
    tampered = original.replace('"backend": "sqlite"', '"backend": "sqlitE"')
    assert tampered != original and len(tampered) == len(original)
    snapshot_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValidationError, match="哈希校验失败"):
        snapshot_tool.restore(store, snapshot_file)
    with pytest.raises(ValidationError, match="哈希校验失败"):
        snapshot_tool.verify(snapshot_file)


def test_restore_and_verify_reject_unknown_schema_version(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    _seed(store)
    snapshot_dir = tmp_path / "snapshots"
    result = snapshot_tool.export(store, snapshot_dir)
    snapshot_file = Path(result["file"])

    payload = json.loads(snapshot_file.read_text(encoding="utf-8"))
    payload["schema_version"] = "graph.snapshot.v999"
    snapshot_file.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    # 更新哈希基线，确保失败原因只可能是 schema_version 不受支持。
    _write_manifest(snapshot_dir, {snapshot_file.name: _sha256(snapshot_file)})

    with pytest.raises(ValidationError, match="schema_version"):
        snapshot_tool.restore(store, snapshot_file)
    with pytest.raises(ValidationError, match="schema_version"):
        snapshot_tool.verify(snapshot_file)


def test_missing_snapshot_and_checksum_errors_are_explicit(tmp_path: Path) -> None:
    store = _sqlite(tmp_path)
    missing = tmp_path / "graph-snapshot-missing.json"
    with pytest.raises(ValidationError, match="不存在"):
        snapshot_tool.restore(store, missing)
    with pytest.raises(ValidationError, match="不存在"):
        snapshot_tool.verify(missing)

    _seed(store)
    result = snapshot_tool.export(store, tmp_path / "snapshots")
    isolated_dir = tmp_path / "no-sums"
    isolated_dir.mkdir()
    copied = isolated_dir / Path(result["file"]).name
    copied.write_bytes(Path(result["file"]).read_bytes())
    with pytest.raises(ValidationError, match="SHA256SUMS"):
        snapshot_tool.verify(copied)


# --------------------------------------------------------------------------------------
# upsert_many 跨后端契约
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_upsert_many_matches_loop_upsert(tmp_path: Path, kind: str) -> None:
    bulk = _store_factory(kind, tmp_path / "bulk")
    looped = _store_factory(kind, tmp_path / "looped")

    nodes = [node.model_copy(deep=True) for node in _nodes()]
    edges = [edge.model_copy(deep=True) for edge in _edges()]

    written = bulk.upsert_many(nodes, edges)
    assert written == len(nodes) + len(edges) == 10

    for node in nodes:
        looped.upsert_node(node.model_copy(deep=True))
    for edge in edges:
        looped.upsert_edge(edge.model_copy(deep=True))

    assert bulk.node_count() == looped.node_count() == 6
    assert bulk.edge_count() == looped.edge_count() == 4
    assert _graph_view(bulk) == _graph_view(looped)

    # 幂等重放：返回条目数不变，计数不增长。
    assert bulk.upsert_many(nodes, edges) == 10
    assert bulk.node_count() == 6 and bulk.edge_count() == 4


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_upsert_many_empty_and_validation_failure(tmp_path: Path, kind: str) -> None:
    store = _store_factory(kind, tmp_path / kind)
    assert store.upsert_many([], []) == 0

    bad_edge = GraphEdge(
        edge_id="e-bad",
        rel_type=RelationType.LOCATED_AT,
        src_label=ALERT,  # 非法源端口：LOCATED_AT 只允许 Asset / SwitchPort
        src_id="alert-1",
        dst_label=SPACE,
        dst_id="space-1",
    )
    with pytest.raises(ValidationError):
        store.upsert_many([], [bad_edge])
    assert store.edge_count() == 0


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def test_cli_help_exits_zero() -> None:
    with pytest.raises(SystemExit) as excinfo:
        snapshot_tool.main(["--help"])
    assert excinfo.value.code == 0


def test_cli_export_and_restore_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    source_db = tmp_path / "cli-source.sqlite3"
    _seed(SqliteGraphStore(source_db))

    monkeypatch.setenv("AEGIS__GRAPH__BACKEND", "sqlite")
    monkeypatch.setenv("AEGIS__GRAPH__SQLITE_PATH", source_db.as_posix())

    snapshot_dir = tmp_path / "cli-snapshots"
    snapshot_tool.main(["export", "--dir", str(snapshot_dir)])
    exported = json.loads(capsys.readouterr().out)
    assert exported["node_count"] == 6 and exported["edge_count"] == 4
    snapshot_file = Path(exported["file"])
    assert snapshot_file.is_file()
    assert _read_sums(snapshot_dir)[snapshot_file.name] == exported["sha256"]
    assert exported["content_hash"]

    target_db = tmp_path / "cli-target.sqlite3"
    monkeypatch.setenv("AEGIS__GRAPH__SQLITE_PATH", target_db.as_posix())
    snapshot_tool.main(["restore", str(snapshot_file)])
    restored = json.loads(capsys.readouterr().out)
    assert restored["written"] == 10

    target = SqliteGraphStore(target_db)
    assert target.node_count() == 6
    assert target.edge_count() == 4
    assert target.get_node(ASSET, "asset-1").props["name"] == "camera-1"

    snapshot_tool.main(["verify", str(snapshot_file)])
    verified = json.loads(capsys.readouterr().out)
    assert verified["hash_match"] is True
