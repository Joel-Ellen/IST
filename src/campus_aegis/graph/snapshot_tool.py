"""每日图快照导出 / 恢复 / 完整性校验工具（设计方案 §5.2.3）。

定位：
- 每日图快照用于回归测试与取证（§5.2.3）。本模块实现**本地**可闭环的快照链路：
  ``export`` 通过 ``GraphStore.iter_nodes`` / ``iter_edges`` 逐批读取并流式写 JSON；
  ``restore`` 逐条 ``upsert_node`` / ``upsert_edge`` 回放（幂等，可重复执行）；
  ``verify`` 只做哈希、内容哈希与计数核对，不修改任何数据。
- 快照文件形如 ``graph-snapshot-<UTC 时间戳>.json``，原子写入（先写同目录 ``.tmp``、
  ``flush`` + ``fsync`` 后 ``os.replace``）。同目录的 ``SHA256SUMS``（``<hash>  <filename>``）
  是本地防篡改基线；它只是后续 MinIO WORM / immudb 锚定之前的完整性基线，**不**等同
  不可篡改存储，也不替代外部锚定。
- 上传 MinIO(WORM) 属于外部系统接入，安排在后续批次；本模块不声称已完成。

数据约定：
- 快照 schema 版本固定为 ``graph.snapshot.v1``，包含 ``schema_version`` / ``exported_at`` /
  ``backend`` / ``nodes`` / ``edges`` / ``node_count`` / ``edge_count`` / ``content_hash``。
- 节点枚举严格限于平台标签（``NodeLabel``）；每个标签的枚举数量必须等于
  ``store.node_count(label)``，全部标签求和即总节点数。**不**使用全局
  ``node_count()``：多标签节点会按标签各计一次，共享库中的外部标签节点也不会混入。
  边同理按 ``RelationType`` 逐类型核对 ``store.edge_count(rel_type)``。
- ``content_hash`` 是规范内容的 SHA-256：节点按 ``(label, node_id)`` 排序、边按
  ``edge_id`` 排序后，以稳定字段序列化（``sort_keys`` 固定字段顺序、紧凑分隔符、UTF-8）
  逐条喂给同一个哈希。规范记录中的时间字段统一折算为 **UTC epoch 微秒整数**（naive
  时间视为 UTC），因此同一时刻的 naive / aware / 不同时区表示得到相同哈希。
  导出端与恢复端共用 :func:`canonical_content_hash`，跨后端（memory / sqlite / 真实
  图库）只要记录语义相同即可复现同一内容哈希。
- 流式边界：JSON 数组按批写入（常数级额外内存），但 ``content_hash`` 需要全局排序，
  实现选择**简单正确**的做法——汇总每条的规范记录后排序再哈希，因此内容哈希阶段
  会持有 O(节点数 + 边数) 条紧凑记录；不做外部排序。此取舍在模块内明确文档化。
- ``SHA256SUMS`` 为 **append-only**：导出只追加新文件条目，旧条目逐行原样保留，
  绝不重算旧文件哈希（防止把被篡改的旧快照重新"洗白"为合法基线）。同名文件已登记时
  拒绝追加；读取时同名条目以**首个**为准，后追加的同名条目不能覆盖旧基线。
- 并发导出由文件级锁串行化：模块级 ``threading.Lock`` 负责同进程线程，同目录独占
  锁文件 ``.manifest.lock`` 负责跨进程；获取失败会重试（默认 3 次）后报错，锁文件
  在 ``finally`` 中删除。快照文件名使用 ``datetime.utcnow`` 微秒时间戳 + ``uuid4``
  前 8 位随机后缀，避免 Windows 上同一微秒内互相覆盖。
- ``restore`` 目标库非空时默认拒绝；``--force`` 显式允许回放。覆盖语义仅为 upsert：
  快照内相同 ``(label, node_id)`` / ``edge_id`` 的记录被更新，快照外条目不会被删除；
  回放后以 ``content_hash`` 全量核对，快照外多余条目会导致失败（工具不提供删除接口）。
  同一快照重复恢复时（无论是否 ``--force``），若目标库内容哈希已一致，则作为幂等
  成功（``written=0``、``already_restored=True``），不重写。

CLI（镜像 ``platform.kafka_admin``：``CampusAegisError`` → stderr + exit 1）::

    python -m campus_aegis.graph.snapshot_tool export --dir var/graph/snapshots
    python -m campus_aegis.graph.snapshot_tool restore [--force] var/graph/snapshots/graph-snapshot-XXX.json
    python -m campus_aegis.graph.snapshot_tool verify --with-store var/graph/snapshots/graph-snapshot-XXX.json

本模块不承诺 5000 TPS 边更新或 3 跳 P95≤300ms（需真实集群压测），只保证快照链路可审计。
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import CampusAegisError, GraphStoreError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.graph.store import GraphStore, build_graph_store
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

logger = get_logger(__name__)

#: 快照格式版本；恢复与校验必须严格匹配。
SNAPSHOT_SCHEMA_VERSION = "graph.snapshot.v1"

#: 快照文件命名约定（UTC 时间戳精确到微秒，避免同秒内覆盖）。
SNAPSHOT_FILE_PREFIX = "graph-snapshot-"
SNAPSHOT_FILE_SUFFIX = ".json"
SHA256_SUMS_FILENAME = "SHA256SUMS"

#: 恢复进行中标记；正常结束（成功或异常）删除，进程被强杀时残留即代表中断。
RESTORE_IN_PROGRESS_FILENAME = ".restore-in-progress"

#: 跨进程清单锁文件名（同目录）；导出开始时独占创建，结束（含异常）删除。
MANIFEST_LOCK_FILENAME = ".manifest.lock"
#: 清单锁获取失败后的重试次数（首次尝试之外额外重试的次数）。
MANIFEST_LOCK_RETRIES = 3
#: 清单锁重试间隔（秒）；测试可 monkeypatch 缩短。
MANIFEST_LOCK_RETRY_DELAY = 0.05
#: 同进程线程级清单锁：与跨进程锁文件一起保证 manifest 读-改-写串行化。
_MANIFEST_THREAD_LOCK = threading.Lock()

#: 快照记录中属于 datetime 的顶层字段：字符串形式也统一折算为 epoch 微秒整数。
_DATETIME_FIELDS = frozenset({"valid_from", "valid_to"})
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)

#: 流式导出/枚举的默认批大小；真实后端可自行覆盖 iter_* 的分页策略。
SNAPSHOT_BATCH_SIZE = 500

_HASH_CHUNK_BYTES = 1024 * 1024


# --------------------------------------------------------------------------------------
# 底层文件工具
# --------------------------------------------------------------------------------------
class _HashingWriter:
    """边写边算 SHA-256 的文本写入器，保证文件哈希与落盘字节严格一致。"""

    __slots__ = ("_handle", "_digest")

    def __init__(self, handle: Any) -> None:
        self._handle = handle
        self._digest = hashlib.sha256()

    def write(self, text: str) -> None:
        self._handle.write(text)
        self._digest.update(text.encode("utf-8"))

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


def _sha256_file(path: Path) -> str:
    """流式计算文件 SHA256（不一次性读入内存）。"""

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(_HASH_CHUNK_BYTES), b""):
                digest.update(chunk)
    except OSError as exc:
        raise GraphStoreError(f"读取文件失败: {path} ({exc})") from exc
    return digest.hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
    """原子写文本：同目录 ``.tmp`` 写入并 fsync，然后 ``os.replace``。"""

    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:  # pragma: no cover - 清理失败不掩盖主错误
            logger.warning("清理临时文件失败: %s", tmp)
        raise GraphStoreError(f"写入文件失败: {path} ({exc})") from exc


@contextmanager
def _manifest_lock(directory: Path) -> Iterator[None]:
    """串行化同目录的签名单读-改-写。

    两层锁：模块级 ``threading.Lock`` 覆盖同进程线程，独占创建的 ``.manifest.lock``
    文件覆盖跨进程。锁文件创建失败（已被其它进程占用）时按 ``MANIFEST_LOCK_RETRIES``
    重试，仍失败抛 ``GraphStoreError``；无论正常结束还是异常，锁文件都在 ``finally``
    中删除。
    """

    lock_path = directory / MANIFEST_LOCK_FILENAME
    with _MANIFEST_THREAD_LOCK:
        handle = None
        for attempt in range(MANIFEST_LOCK_RETRIES + 1):
            try:
                handle = lock_path.open("x", encoding="utf-8")
                break
            except FileExistsError:
                if attempt >= MANIFEST_LOCK_RETRIES:
                    raise GraphStoreError(
                        f"无法获取清单锁（已被其它导出进程占用，已重试 {MANIFEST_LOCK_RETRIES} 次）: {lock_path}",
                        detail={"lock": str(lock_path)},
                    ) from None
                time.sleep(MANIFEST_LOCK_RETRY_DELAY)
            except OSError as exc:
                raise GraphStoreError(f"创建清单锁失败: {lock_path} ({exc})") from exc
        assert handle is not None  # 循环要么 break、要么抛错
        try:
            handle.write(f"{os.getpid()}\n")
            handle.flush()
            yield
        finally:
            try:
                handle.close()
            except OSError:  # pragma: no cover - 关闭失败不掩盖主流程
                logger.warning("关闭清单锁失败: %s", lock_path)
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover - 清理失败不掩盖主流程
                logger.warning("删除清单锁失败: %s", lock_path)


def _snapshot_filename() -> str:
    """生成快照文件名：``utcnow`` 微秒时间戳 + ``uuid4`` 前 8 位随机后缀。

    Windows 文件时间戳精度有限，同一微秒内的两个导出可能拿到相同时间戳；随机后缀
    保证文件名仍不冲突（且并发导出另有锁串行化）。
    """

    stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    return f"{SNAPSHOT_FILE_PREFIX}{stamp}-{uuid.uuid4().hex[:8]}{SNAPSHOT_FILE_SUFFIX}"


def _snapshot_files(directory: Path) -> list[Path]:
    return sorted(
        directory.glob(f"{SNAPSHOT_FILE_PREFIX}*{SNAPSHOT_FILE_SUFFIX}"),
        key=lambda item: item.name,
    )


def _read_manifest_text(path: Path) -> str:
    """按原始字节语义读取清单文本（保留旧行换行符，便于 append-only 原样保存）。"""

    try:
        with path.open("r", encoding="utf-8", newline="") as handle:
            return handle.read()
    except OSError as exc:
        raise GraphStoreError(f"读取哈希清单失败: {path} ({exc})") from exc


def _read_sha256sums(path: Path) -> dict[str, str]:
    """解析 ``<hash>  <filename>``；**同名条目取首个**（旧基线优先，防重登记洗白）。

    非法行、非法哈希或含路径分隔符的文件名抛 ``ValidationError``。
    """

    text = _read_manifest_text(path)
    entries: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValidationError(f"SHA256SUMS 第 {lineno} 行格式非法: {raw!r}", detail={"line": lineno})
        digest, name = parts[0].lower(), parts[1].lstrip("*").strip()
        if any(char not in "0123456789abcdef" for char in digest):
            raise ValidationError(f"SHA256SUMS 第 {lineno} 行哈希非法: {raw!r}", detail={"line": lineno})
        if not name or Path(name).name != name:
            raise ValidationError(f"SHA256SUMS 第 {lineno} 行文件名非法: {raw!r}", detail={"line": lineno})
        # append-only 语义下旧条目是权威基线：后追加的同名条目不得覆盖它。
        entries.setdefault(name, digest)
    return entries


def _append_manifest_entry(directory: Path, name: str, digest: str) -> Path:
    """向 ``SHA256SUMS`` 追加一条新条目：旧行原样保留，只追加，不重算旧哈希。"""

    sums_path = directory / SHA256_SUMS_FILENAME
    existing = _read_sha256sums(sums_path) if sums_path.is_file() else {}
    if name in existing:
        raise GraphStoreError(
            f"拒绝向 SHA256SUMS 追加已登记文件（不得重算/覆盖旧基线）: {name}",
            detail={"file": name},
        )
    previous = _read_manifest_text(sums_path) if sums_path.is_file() else ""
    if previous and not previous.endswith(("\n", "\r")):
        previous += "\n"
    _atomic_write_text(sums_path, f"{previous}{digest}  {name}\n")
    return sums_path


def _existing_file(snapshot_file: str | Path) -> Path:
    path = Path(snapshot_file).expanduser()
    if not path.is_file():
        raise ValidationError(f"快照文件不存在: {path}")
    return path


def _expected_digest(snapshot_file: Path) -> str:
    """从同目录 SHA256SUMS 取该文件的期望哈希；缺失即视为无法校验。"""

    sums_path = snapshot_file.parent / SHA256_SUMS_FILENAME
    if not sums_path.is_file():
        raise ValidationError(f"缺少 {SHA256_SUMS_FILENAME}，无法校验快照完整性: {sums_path}")
    expected = _read_sha256sums(sums_path).get(snapshot_file.name)
    if expected is None:
        raise ValidationError(f"{SHA256_SUMS_FILENAME} 中缺少 {snapshot_file.name} 的哈希记录")
    return expected


def _verify_manifest_entries(directory: Path, entries: Mapping[str, str]) -> None:
    """校验清单中的**全部**条目，任何缺失或哈希不符都失败。"""

    for name, expected in entries.items():
        candidate = directory / name
        if not candidate.is_file():
            raise ValidationError(
                f"SHA256SUMS 登记的快照文件缺失: {name}",
                detail={"file": name},
            )
        actual = _sha256_file(candidate)
        if not hmac.compare_digest(actual, expected):
            raise ValidationError(
                f"快照哈希校验失败: {name}",
                detail={"expected": expected, "actual": actual, "file": name},
            )


def _unregistered_warnings(directory: Path, entries: Mapping[str, str]) -> list[str]:
    """找出目录内未登记到清单的快照文件，返回 warning 文本（不静默忽略）。"""

    warnings: list[str] = []
    for item in _snapshot_files(directory):
        if item.name in entries:
            continue
        message = f"未登记的快照文件（不在 {SHA256_SUMS_FILENAME} 中）: {item.name}"
        logger.warning(message)
        warnings.append(message)
    return warnings


def _require_schema_version(payload: dict[str, Any]) -> None:
    """快照格式版本必须严格匹配 ``SNAPSHOT_SCHEMA_VERSION``，否则拒绝使用。"""

    schema_version = payload.get("schema_version")
    if schema_version != SNAPSHOT_SCHEMA_VERSION:
        raise ValidationError(
            f"快照 schema_version 不受支持: {schema_version!r}（期望 {SNAPSHOT_SCHEMA_VERSION}）",
            detail={"schema_version": schema_version},
        )


def _load_snapshot_json(snapshot_file: Path) -> dict[str, Any]:
    try:
        text = snapshot_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise GraphStoreError(f"读取快照文件失败: {snapshot_file} ({exc})") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"快照文件不是合法 JSON: {snapshot_file.name} ({exc.msg} @ {exc.lineno}:{exc.colno})"
        ) from exc
    if not isinstance(payload, dict):
        raise ValidationError(f"快照文件根节点必须是 JSON 对象: {snapshot_file.name}")
    return payload


# --------------------------------------------------------------------------------------
# 规范内容哈希（导出端与恢复端共用）
# --------------------------------------------------------------------------------------
def _stable_json(record: Mapping[str, Any]) -> str:
    """稳定字段序列化：键排序、紧凑分隔符、保留非 ASCII 原文。

    ``sort_keys=True`` 固定字段顺序，因此映射的插入顺序、不同后端返回字段的先后
    顺序都不会影响哈希。
    """

    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _datetime_to_epoch_microseconds(value: datetime) -> int:
    """把 datetime 折算为 UTC epoch 微秒整数（naive 值按 UTC 解释）。

    使用 timedelta 整数运算而不是 ``timestamp() * 1e6``，避免浮点在 2026 年附近
    （epoch 微秒 ~1.7e15）丢失最低位。
    """

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    delta = value.astimezone(timezone.utc) - _EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _parse_datetime_string(value: str) -> datetime | None:
    """解析 ISO-8601 字符串；失败返回 ``None``（非时间字段的普通字符串保持原样）。"""

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    # 仅接受带日期与时间的完整 ISO 时间（纯日期或普通文本不折算）。
    if "T" not in value and " " not in value:
        return None
    return parsed


def _normalize_canonical_value(value: Any) -> Any:
    """递归规范化：datetime → UTC epoch 微秒整数、枚举 → 值、映射/序列保持结构。"""

    if isinstance(value, datetime):
        return _datetime_to_epoch_microseconds(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(key): _normalize_canonical_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_canonical_value(item) for item in value]
    return value


def _canonical_record(item: Any) -> dict[str, Any]:
    """把节点/边记录转为哈希用的规范映射。

    模型走 ``model_dump(mode="json")``，与落盘快照的 JSON 表示完全一致，避免
    “导出端用 Python 对象、恢复端用 JSON 解析结果”造成的跨后端哈希漂移；
    随后把 ``valid_from`` / ``valid_to`` 等 datetime 字段（无论 datetime 对象还是
    带时区的 ISO 字符串）统一折算为 UTC epoch 微秒整数。映射输入做同样的递归规范化。
    """

    if isinstance(item, (GraphNode, GraphEdge)):
        record: dict[str, Any] = item.model_dump(mode="json")
    elif isinstance(item, Mapping):
        record = dict(item)
    else:
        raise ValidationError(f"规范内容哈希收到非法记录类型: {type(item).__name__}")

    normalized = _normalize_canonical_value(record)
    assert isinstance(normalized, dict)
    for field in _DATETIME_FIELDS:
        candidate = normalized.get(field)
        if isinstance(candidate, str):
            parsed = _parse_datetime_string(candidate)
            if parsed is not None:
                normalized[field] = _datetime_to_epoch_microseconds(parsed)
    return normalized


def canonical_content_hash(
    node_list: Iterable[GraphNode | Mapping[str, Any]],
    edge_list: Iterable[GraphEdge | Mapping[str, Any]],
) -> str:
    """规范内容 SHA-256：节点按 ``(label, node_id)``、边按 ``edge_id`` 排序后稳定序列化。

    规范化规则（导出端写入 ``content_hash``、恢复端写后核对与幂等判定共用本函数，
    因此**同一份语义内容在任何后端、任何导出/恢复路径上都会得到同一哈希**）：

    - 时间：所有 datetime 统一折算为 UTC epoch 微秒整数；naive datetime 视为 UTC。
      因此 ``2026-01-01T00:00:00``（naive）、``2026-01-01T00:00:00Z`` 与
      ``2026-01-01T08:00:00+08:00`` 哈希相同。映射输入中的 ISO-8601 字符串同样折算；
    - 字段顺序：每条记录用 ``sort_keys=True`` 重新序列化，字段插入顺序不影响哈希；
    - 记录顺序：节点按 ``(label, node_id)``、边按 ``edge_id`` 排序，与迭代顺序无关；
    - 序列边界：记录逐条以 ``N``/``E`` 前缀 + 紧凑 JSON + 换行喂入，前缀/换行不可
      出现在 JSON 顶层之外，边界无歧义；枚举统一取 ``.value``，UTF-8 编码。

    快照 JSON 中的 ``exported_at`` / ``backend`` 等文件级元数据不参与内容哈希，
    内容哈希只覆盖 ``nodes`` 与 ``edges``。
    """

    node_records = [_canonical_record(item) for item in node_list]
    for index, record in enumerate(node_records):
        if not isinstance(record.get("label"), (str, NodeLabel)) or not isinstance(record.get("node_id"), str):
            raise ValidationError(
                f"节点[{index}]缺少 label/node_id，无法计算 content_hash",
                detail={"index": index},
            )
    node_records.sort(key=lambda record: (str(record["label"]), str(record["node_id"])))

    edge_records = [_canonical_record(item) for item in edge_list]
    for index, record in enumerate(edge_records):
        if not isinstance(record.get("edge_id"), str):
            raise ValidationError(
                f"边[{index}]缺少 edge_id，无法计算 content_hash",
                detail={"index": index},
            )
    edge_records.sort(key=lambda record: str(record["edge_id"]))

    digest = hashlib.sha256()
    for record in node_records:
        digest.update(b"N")
        digest.update(_stable_json(record).encode("utf-8"))
        digest.update(b"\n")
    for record in edge_records:
        digest.update(b"E")
        digest.update(_stable_json(record).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


# --------------------------------------------------------------------------------------
# 明细规范化 / 流式枚举
# --------------------------------------------------------------------------------------
def _normalize_node(item: Any, index: int) -> GraphNode:
    try:
        node = item if isinstance(item, GraphNode) else GraphNode.model_validate(item)
    except PydanticValidationError as exc:
        raise ValidationError(f"快照节点[{index}]格式非法: {exc}", detail={"index": index}) from exc
    if node.label not in NodeLabel:
        raise ValidationError(f"快照节点[{index}]标签不属于平台标签: {node.label!r}", detail={"index": index})
    return node


def _normalize_edge(item: Any, index: int) -> GraphEdge:
    try:
        edge = item if isinstance(item, GraphEdge) else GraphEdge.model_validate(item)
    except PydanticValidationError as exc:
        raise ValidationError(f"快照边[{index}]格式非法: {exc}", detail={"index": index}) from exc
    GraphSchema.validate_edge(edge.rel_type, edge.src_label, edge.dst_label, edge.props)
    return edge


def _declared_count(payload: dict[str, Any], key: str) -> int | None:
    value = payload.get(key)
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _platform_node_total(store: GraphStore) -> int:
    """平台标签节点总数（逐标签求和，不用全局 node_count()）。"""

    return sum(store.node_count(label) for label in NodeLabel)


def _iter_node_batches(store: GraphStore, batch_size: int) -> Iterator[list[GraphNode]]:
    """逐标签流式枚举平台节点，并按 ``node_count(label)`` 核对每个标签的枚举数。

    只枚举 ``NodeLabel`` 中的标签：共享库里的外部标签节点不会进入快照。
    同一标签内按 ``node_id`` 去重；多标签 vid 在不同标签下各计一次，与逐标签计数一致。
    """

    for label in sorted(NodeLabel, key=lambda item: item.value):
        declared = store.node_count(label)
        seen: set[str] = set()
        enumerated = 0
        batch: list[GraphNode] = []
        for raw_batch in store.iter_nodes(label, batch_size=batch_size):
            for item in raw_batch:
                node = _normalize_node(item, enumerated)
                if node.label != label:
                    raise GraphStoreError(
                        f"iter_nodes({label.value}) 返回了标签为 {node.label.value} 的节点",
                        detail={"expected_label": label.value, "actual_label": node.label.value},
                    )
                if node.node_id in seen:
                    continue
                seen.add(node.node_id)
                enumerated += 1
                batch.append(node)
                if len(batch) >= batch_size:
                    yield batch
                    batch = []
        if batch:
            yield batch
        if enumerated != declared:
            raise GraphStoreError(
                f"节点枚举不完整: label={label.value}, node_count(label)={declared}, 枚举={enumerated}",
                detail={"label": label.value, "declared": declared, "enumerated": enumerated},
            )


def _platform_rel_type(item: Any) -> RelationType | None:
    raw = item.get("rel_type") if isinstance(item, Mapping) else getattr(item, "rel_type", None)
    if isinstance(raw, RelationType):
        return raw
    try:
        return RelationType(str(raw))
    except ValueError:
        return None


def _platform_edge(item: Any) -> bool:
    """边只接受平台关系类型与平台端点标签（共享库外部边不进入快照）。"""

    if _platform_rel_type(item) is None:
        return False
    for key in ("src_label", "dst_label"):
        raw = item.get(key) if isinstance(item, Mapping) else getattr(item, key, None)
        if isinstance(raw, NodeLabel):
            continue
        try:
            NodeLabel(str(raw))
        except ValueError:
            return False
    return True


def _iter_edge_batches(store: GraphStore, batch_size: int) -> Iterator[list[GraphEdge]]:
    """流式枚举边，并按 ``edge_count(rel_type)`` 逐类型核对枚举数。"""

    counts = dict.fromkeys(RelationType, 0)
    seen: set[str] = set()
    enumerated = 0
    batch: list[GraphEdge] = []
    for raw_batch in store.iter_edges(batch_size=batch_size):
        for item in raw_batch:
            if not _platform_edge(item):
                continue
            edge = _normalize_edge(item, enumerated)
            if edge.edge_id in seen:
                continue
            seen.add(edge.edge_id)
            counts[edge.rel_type] += 1
            enumerated += 1
            batch.append(edge)
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch
    for rel_type in RelationType:
        declared = store.edge_count(rel_type)
        if counts[rel_type] != declared:
            raise GraphStoreError(
                f"边枚举不完整: rel_type={rel_type.value}, "
                f"edge_count(rel_type)={declared}, 枚举={counts[rel_type]}",
                detail={"rel_type": rel_type.value, "declared": declared, "enumerated": counts[rel_type]},
            )


def _collect_store_contents(store: GraphStore, batch_size: int = SNAPSHOT_BATCH_SIZE) -> tuple[int, int, str]:
    """读回存储的全部平台内容，返回 ``(node_count, edge_count, content_hash)``。"""

    node_records: list[dict[str, Any]] = []
    for batch in _iter_node_batches(store, batch_size):
        node_records.extend(node.model_dump(mode="json") for node in batch)
    edge_records: list[dict[str, Any]] = []
    for batch in _iter_edge_batches(store, batch_size):
        edge_records.extend(edge.model_dump(mode="json") for edge in batch)
    return len(node_records), len(edge_records), canonical_content_hash(node_records, edge_records)


# --------------------------------------------------------------------------------------
# 公共 API
# --------------------------------------------------------------------------------------
def _ensure_directory(target_dir: str | Path) -> Path:
    directory = Path(target_dir).expanduser()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise GraphStoreError(f"无法创建快照目录: {directory} ({exc})") from exc
    return directory


def export(
    store: GraphStore,
    target_dir: str | Path,
    *,
    batch_size: int = SNAPSHOT_BATCH_SIZE,
) -> dict[str, Any]:
    """流式导出当前图为规范化 JSON 快照，并 append-only 追加 SHA256SUMS 条目。

    返回 ``{"file", "sha256", "node_count", "edge_count", "content_hash"}``。
    JSON 数组按批写入、边写边算文件 SHA-256；``content_hash`` 为与迭代顺序无关的
    规范内容哈希（见 :func:`canonical_content_hash`）。
    """

    directory = _ensure_directory(target_dir)
    with _manifest_lock(directory):
        stamp = datetime.utcnow()
        moment = stamp.replace(tzinfo=timezone.utc)
        target = directory / _snapshot_filename()
        if target.exists():
            raise GraphStoreError(f"快照文件名冲突（拒绝覆盖已有快照）: {target}")

        tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        node_records: list[dict[str, Any]] = []
        edge_records: list[dict[str, Any]] = []
        try:
            with tmp.open("w", encoding="utf-8", newline="\n") as handle:
                writer = _HashingWriter(handle)
                writer.write("{\n")
                writer.write(f'  "schema_version": {json.dumps(SNAPSHOT_SCHEMA_VERSION)},\n')
                writer.write(f'  "exported_at": {json.dumps(moment.isoformat())},\n')
                writer.write(f'  "backend": {json.dumps(str(store.backend))},\n')

                writer.write('  "nodes": [')
                first = True
                for batch in _iter_node_batches(store, batch_size):
                    for node in batch:
                        record = node.model_dump(mode="json")
                        node_records.append(record)
                        writer.write(("\n    " if first else ",\n    ") + _stable_json(record))
                        first = False
                writer.write("],\n" if first else "\n  ],\n")

                writer.write('  "edges": [')
                first = True
                for batch in _iter_edge_batches(store, batch_size):
                    for edge in batch:
                        record = edge.model_dump(mode="json")
                        edge_records.append(record)
                        writer.write(("\n    " if first else ",\n    ") + _stable_json(record))
                        first = False
                writer.write("],\n" if first else "\n  ],\n")

                content_hash = canonical_content_hash(node_records, edge_records)
                writer.write(f'  "node_count": {len(node_records)},\n')
                writer.write(f'  "edge_count": {len(edge_records)},\n')
                writer.write(f'  "content_hash": {json.dumps(content_hash)}\n')
                writer.write("}\n")
                handle.flush()
                os.fsync(handle.fileno())
            digest = writer.hexdigest()
            os.replace(tmp, target)
        except OSError as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                logger.warning("清理临时快照失败: %s", tmp)
            raise GraphStoreError(f"写入快照失败: {target} ({exc})") from exc
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                logger.warning("清理临时快照失败: %s", tmp)
            raise

        # 锁内重新读取清单，确认目标文件名未被登记后原子追加，避免并发丢条目。
        _append_manifest_entry(directory, target.name, digest)
        logger.info(
            "图快照已导出: file=%s nodes=%d edges=%d content_hash=%s",
            target,
            len(node_records),
            len(edge_records),
            content_hash,
        )
        return {
            "file": str(target),
            "sha256": digest,
            "node_count": len(node_records),
            "edge_count": len(edge_records),
            "content_hash": content_hash,
        }


def _restore_marker_path(snapshot_file: Path) -> Path:
    return snapshot_file.parent / RESTORE_IN_PROGRESS_FILENAME


def _write_restore_marker(marker: Path, snapshot_file: Path, force: bool) -> None:
    payload = {
        "snapshot": snapshot_file.name,
        "pid": os.getpid(),
        "started_at": utcnow().isoformat(),
        "force": force,
    }
    _atomic_write_text(marker, json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")


def _remove_restore_marker(marker: Path) -> None:
    try:
        marker.unlink(missing_ok=True)
    except OSError:  # pragma: no cover - 清理失败只告警
        logger.warning("清理恢复进行中标记失败: %s", marker)


def _load_snapshot_records(payload: dict[str, Any], path: Path) -> tuple[list[GraphNode], list[GraphEdge]]:
    nodes_raw = payload.get("nodes")
    edges_raw = payload.get("edges")
    if not isinstance(nodes_raw, list) or not isinstance(edges_raw, list):
        raise ValidationError(f"快照缺少 nodes/edges 明细，无法恢复: {path.name}")

    nodes = [_normalize_node(item, index) for index, item in enumerate(nodes_raw)]
    edges = [_normalize_edge(item, index) for index, item in enumerate(edges_raw)]

    for key, actual in (("node_count", len(nodes)), ("edge_count", len(edges))):
        declared = _declared_count(payload, key)
        if declared is not None and declared != actual:
            raise ValidationError(
                f"快照 {key} 与明细不一致: 声明 {declared}, 实际 {actual}",
                detail={"declared": declared, "actual": actual},
            )

    seen_nodes: set[tuple[NodeLabel, str]] = set()
    for index, node in enumerate(nodes):
        key = (node.label, node.node_id)
        if key in seen_nodes:
            raise ValidationError(f"快照节点重复: [{index}] {node.label.value}:{node.node_id}")
        seen_nodes.add(key)
    seen_edges: set[str] = set()
    for index, edge in enumerate(edges):
        if edge.edge_id in seen_edges:
            raise ValidationError(f"快照边重复: [{index}] {edge.edge_id}")
        seen_edges.add(edge.edge_id)
    return nodes, edges


def _snapshot_content_hash(payload: dict[str, Any], nodes: list[GraphNode], edges: list[GraphEdge]) -> str:
    """计算并在快照声明了 ``content_hash`` 时先验证其与明细一致。"""

    computed = canonical_content_hash(nodes, edges)
    declared = payload.get("content_hash")
    if declared is None:
        return computed
    if not isinstance(declared, str):
        raise ValidationError(
            f"快照 content_hash 字段必须是字符串: {type(declared).__name__}",
            detail={"content_hash": declared},
        )
    if not hmac.compare_digest(computed, declared):
        raise ValidationError(
            "快照 content_hash 与 nodes/edges 明细不一致（内容被篡改或基线被重算）",
            detail={"expected": declared, "actual": computed},
        )
    return declared


def restore(
    store: GraphStore,
    snapshot_file: str | Path,
    *,
    force: bool = False,
    batch_size: int = SNAPSHOT_BATCH_SIZE,
) -> dict[str, Any]:
    """校验完整性后逐条回放（幂等），写后以 ``content_hash`` 全量核对。

    - 先校验文件 SHA-256 与 ``schema_version``，再校验快照内 ``content_hash``；
    - 目标平台库非空时默认拒绝；``--force`` 允许 upsert 回放（不删除快照外条目）；
    - 目标库内容哈希已与快照一致时视为重复恢复，直接成功且不重写；``--force``
      同样先做该检查（force 只解除“非空拒绝”，不解除幂等短路）；
    - 写入期间维护 ``.restore-in-progress``，正常结束删除；
    - 写后重新枚举并计算 ``content_hash``，不一致抛 ``GraphStoreError``，绝不宣称成功。
    """

    path = _existing_file(snapshot_file)
    expected_digest = _expected_digest(path)
    actual_digest = _sha256_file(path)
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise ValidationError(
            f"快照哈希校验失败: {path.name}",
            detail={"expected": expected_digest, "actual": actual_digest},
        )

    payload = _load_snapshot_json(path)
    _require_schema_version(payload)
    nodes, edges = _load_snapshot_records(payload, path)
    snapshot_hash = _snapshot_content_hash(payload, nodes, edges)

    marker = _restore_marker_path(path)
    previous_marker = marker.exists()
    if previous_marker:
        logger.warning("检测到上一次未完成的恢复标记（可能被中断）: %s", marker)

    base_result: dict[str, Any] = {
        "file": str(path),
        "schema_version": payload.get("schema_version"),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "content_hash": snapshot_hash,
        "previous_restore_detected": previous_marker,
    }

    # 幂等短路：无论是否 --force，目标库内容哈希已与快照一致都不重写。
    if force or _platform_node_total(store) > 0:
        _, _, existing_hash = _collect_store_contents(store, batch_size)
        if hmac.compare_digest(existing_hash, snapshot_hash):
            logger.info("图快照重复恢复（内容哈希一致，跳过写入）: file=%s force=%s", path, force)
            return {**base_result, "written": 0, "already_restored": True}
        if not force:
            raise GraphStoreError(
                "目标图存储非空且内容与快照不一致，默认拒绝恢复；确认覆盖请显式使用 --force",
                detail={
                    "snapshot": path.name,
                    "existing_content_hash": existing_hash,
                    "content_hash": snapshot_hash,
                },
            )

    _write_restore_marker(marker, path, force)
    try:
        for node in nodes:
            store.upsert_node(node)
        for edge in edges:
            store.upsert_edge(edge)

        current_nodes, current_edges, current_hash = _collect_store_contents(store, batch_size)
        if not hmac.compare_digest(current_hash, snapshot_hash):
            raise GraphStoreError(
                "快照恢复后 content_hash 不一致（目标库可能存在快照外条目或写入未生效）",
                detail={
                    "expected_content_hash": snapshot_hash,
                    "actual_content_hash": current_hash,
                    "expected_nodes": len(nodes),
                    "actual_nodes": current_nodes,
                    "expected_edges": len(edges),
                    "actual_edges": current_edges,
                },
            )
        if current_nodes != len(nodes) or current_edges != len(edges):
            raise GraphStoreError(
                f"快照恢复后计数不一致: 快照 node_count={len(nodes)}, edge_count={len(edges)}; "
                f"当前 node_count={current_nodes}, edge_count={current_edges}",
                detail={
                    "expected_nodes": len(nodes),
                    "expected_edges": len(edges),
                    "actual_nodes": current_nodes,
                    "actual_edges": current_edges,
                },
            )
    finally:
        _remove_restore_marker(marker)

    logger.info("图快照已恢复: file=%s nodes=%d edges=%d", path, len(nodes), len(edges))
    return {**base_result, "written": len(nodes) + len(edges), "already_restored": False}


def verify(snapshot_file: str | Path, store: GraphStore | None = None) -> dict[str, Any]:
    """只读校验：清单全部条目、快照哈希、schema、content_hash 与计数。

    - ``SHA256SUMS`` 中每个登记文件都必须存在且哈希匹配；
    - 目录内未登记的快照文件作为 warning 报告（不静默忽略）；
    - 快照声明 ``content_hash`` 时，重算并比对；
    - 传入 ``store`` 时附带当前平台库计数对比。
    """

    path = _existing_file(snapshot_file)
    directory = path.parent
    sums_path = directory / SHA256_SUMS_FILENAME
    if not sums_path.is_file():
        raise ValidationError(f"缺少 {SHA256_SUMS_FILENAME}，无法校验快照完整性: {sums_path}")
    entries = _read_sha256sums(sums_path)
    if path.name not in entries:
        raise ValidationError(f"{SHA256_SUMS_FILENAME} 中缺少 {path.name} 的哈希记录")

    _verify_manifest_entries(directory, entries)
    warnings = _unregistered_warnings(directory, entries)
    actual_digest = _sha256_file(path)

    payload = _load_snapshot_json(path)
    _require_schema_version(payload)

    raw_nodes = payload.get("nodes")
    raw_edges = payload.get("edges")
    nodes = [_normalize_node(item, index) for index, item in enumerate(raw_nodes)] if isinstance(raw_nodes, list) else None
    edges = [_normalize_edge(item, index) for index, item in enumerate(raw_edges)] if isinstance(raw_edges, list) else None

    node_count = len(nodes) if nodes is not None else _declared_count(payload, "node_count")
    edge_count = len(edges) if edges is not None else _declared_count(payload, "edge_count")

    declared_hash = payload.get("content_hash")
    content_hash: str | None = None
    content_hash_match: bool | None = None
    if declared_hash is not None:
        if nodes is None or edges is None:
            raise ValidationError("快照声明了 content_hash 但缺少 nodes/edges 明细，无法校验")
        if not isinstance(declared_hash, str):
            raise ValidationError(
                f"快照 content_hash 字段必须是字符串: {type(declared_hash).__name__}",
                detail={"content_hash": declared_hash},
            )
        content_hash = canonical_content_hash(nodes, edges)
        content_hash_match = hmac.compare_digest(content_hash, declared_hash)
        if not content_hash_match:
            raise ValidationError(
                "快照 content_hash 与 nodes/edges 明细不一致（内容被篡改或基线被重算）",
                detail={"expected": declared_hash, "actual": content_hash},
            )

    result: dict[str, Any] = {
        "file": str(path),
        "schema_version": payload.get("schema_version"),
        "sha256": actual_digest,
        "expected_sha256": entries[path.name],
        "hash_match": hmac.compare_digest(actual_digest, entries[path.name]),
        "node_count": node_count,
        "edge_count": edge_count,
        "content_hash": declared_hash if declared_hash is not None else content_hash,
        "content_hash_match": content_hash_match,
        "manifest_entries": len(entries),
        "warnings": warnings,
    }
    if store is not None:
        store_nodes = _platform_node_total(store)
        store_edges = sum(store.edge_count(rel_type) for rel_type in RelationType)
        node_match = None if node_count is None else store_nodes == node_count
        edge_match = None if edge_count is None else store_edges == edge_count
        result["store"] = {
            "backend": store.backend,
            "node_count": store_nodes,
            "edge_count": store_edges,
            "node_count_match": node_match,
            "edge_count_match": edge_match,
            "match": None if node_match is None or edge_match is None else node_match and edge_match,
        }
    return result


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="action", required=True)

    export_parser = subparsers.add_parser("export", help="导出当前图为 JSON 快照（流式）")
    export_parser.add_argument(
        "--dir",
        dest="target_dir",
        default=None,
        help="快照输出目录（默认 <app.data_dir>/graph/snapshots）",
    )

    restore_parser = subparsers.add_parser("restore", help="校验并回放快照（幂等）")
    restore_parser.add_argument("snapshot_file", help="graph-snapshot-*.json 路径")
    restore_parser.add_argument(
        "--force",
        action="store_true",
        help="允许向非空目标库 upsert 回放（不删除快照外条目，写后仍以 content_hash 核对）",
    )

    verify_parser = subparsers.add_parser("verify", help="校验清单/快照哈希（可选对比当前库计数）")
    verify_parser.add_argument("snapshot_file", help="graph-snapshot-*.json 路径")
    verify_parser.add_argument(
        "--with-store",
        action="store_true",
        help="同时读取当前图存储计数做对比（只读）",
    )
    return parser


def _close_store(store: GraphStore) -> None:
    close = getattr(store, "close", None)
    if callable(close):
        try:
            close()
        except Exception as exc:  # pragma: no cover - 关闭失败不掩盖主流程结果
            logger.warning("关闭图存储失败: %s", exc)


def _verification_failed(result: dict[str, Any]) -> bool:
    if not result.get("hash_match", False):
        return True
    store_result = result.get("store")
    return isinstance(store_result, dict) and store_result.get("match") is False


def main(argv: list[str] | None = None) -> None:
    args = _build_parser().parse_args(argv)
    try:
        if args.action == "export":
            settings = load_settings()
            store = build_graph_store(settings)
            try:
                target_dir = (
                    Path(args.target_dir).expanduser()
                    if args.target_dir
                    else Path(settings.app.data_dir) / "graph" / "snapshots"
                )
                result = export(store, target_dir)
            finally:
                _close_store(store)
        elif args.action == "restore":
            store = build_graph_store(load_settings())
            try:
                result = restore(store, args.snapshot_file, force=args.force)
            finally:
                _close_store(store)
        else:
            store = build_graph_store(load_settings()) if args.with_store else None
            try:
                result = verify(args.snapshot_file, store=store)
            finally:
                if store is not None:
                    _close_store(store)
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        if args.action == "verify" and _verification_failed(result):
            raise SystemExit(1)
    except CampusAegisError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
