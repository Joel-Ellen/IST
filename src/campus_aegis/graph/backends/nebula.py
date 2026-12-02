"""NebulaGraph 图存储后端（生产主存储，设计方案 §5.2.3 / §7.4 / §9）。

实现范围与关键设计决策
======================

Schema（19 Tag / 26 Edge Type）
    :meth:`NebulaGraphStore.ensure_schema` 惰性创建 ``CREATE SPACE``、19 个 Tag 与
    26 个 Edge Type（``CREATE ... IF NOT EXISTS``，幂等）。所有标签共用同一属性集::

        id string NOT NULL, props string, valid_from timestamp,
        valid_to timestamp NULL, confidence double, evidence_ids string, source string

    边额外带 ``edge_id string NOT NULL``。

    **属性统一序列化**：NebulaGraph 不支持任意嵌套 JSON 属性，``GraphNode.props`` /
    ``GraphEdge.props`` 以 **JSON 字符串**写入 ``props`` 列，``evidence_ids`` 以 JSON
    字符串数组写入。读取端逆序列化，保证与 ``memory`` / ``sqlite`` 后端的模型语义一致。
    按用户属性过滤时无法下推为 ``v.<prop>``，见 :meth:`find_nodes` 的说明。

时间戳格式
    写入时 ``datetime`` 转为 **UTC epoch 微秒的整数字面量**
    （``int(dt.timestamp() * 1_000_000)`` 的等价精确算法，见 :func:`_to_timestamp`），
    ``valid_to=None`` 写 ``NULL``；读取时 ``int`` → 带 UTC 时区的 ``datetime``。
    ``timestamp`` 列按微秒整数存储，避免亚秒精度丢失；读取侧兼容旧的秒级整数
    （``abs(value) < 10**11`` 视为秒），保证升级前的数据仍可读。选择整数字面量而非
    ISO 字符串，是为了避免 nGQL 的时区/区域解析差异。

时序边历史与 rank（edge_id 唯一 + rank 分配）
    同一 ``(src, dst)`` 之间可存在多条历史边（例如多次 IP 分配）。边主键由
    ``src + dst + rank`` 组成，而 ``edge_id`` 是逻辑身份。写入边时不再假设
    ``rank = valid_from``：先执行::

        MATCH (s)-[e]->(d) WHERE e.edge_id == $eid
        RETURN src(e), dst(e), type(e), rank(e), properties(e)

    - **命中同端点（同类型）**：复用该物理边的原 rank 执行 ``UPSERT EDGE``，并读取
      其属性做合并写回，**不产生新的物理边**；
    - **命中异端点/异类型**：同一 ``edge_id`` 指向不同逻辑边 → ``GraphStoreError``
      （edge_id 冲突），不猜测、不覆盖；
    - **未命中**：分配新 rank。时序边以 ``valid_from`` 的 UTC epoch 微秒为初值；非
      时序边先 ``MATCH`` 该 ``(src, type, dst)`` 上已占用的 rank，取
      ``max(_rank) + 1``（从 1 起）。若初值与现有边 rank 相同则递增重试，最多 16 次，
      仍冲突 → ``GraphStoreError``。

    **残余竞争窗口（跨进程）**：``MATCH 查询现有边 → 分配 rank → UPSERT`` 不是事务，
    两个进程同时写入同一 ``edge_id``、或同一对端点上同一微秒的两条时序边时，仍可能
    竞争同一个物理边主键（后写覆盖先写，或双方都判定 rank 空闲）。进程内由调用方
    串行化或幂等重放收敛；跨进程需以 ``edge_id`` 作为幂等键重试，或为同一微秒的
    多条历史边显式错开 ``valid_from``。``UPDATE EDGE`` / 关闭边路径使用查询到的
    rank，避免改到同端点其它历史边。

读取与标签还原
    ``GO`` 只返回 ``src(edge)`` / ``dst(edge)`` 的 vid，不返回节点标签。``neighbors`` 与
    ``close_active_edge`` 优先从边 Schema 推断端点标签；当某种关系的端点标签不唯一时，
    再发一次 ``MATCH ... RETURN labels(v)`` 精确还原。**关闭边时标签无法核实一律跳过**
    （不回退放行），计数只包含已核实标签的边。

批量写入与合并的并发语义
    nGQL 的 graphd 单条请求只接受一条语句，``upsert_many`` 因此**逐条**执行一条
    ``UPSERT VERTEX`` / ``UPSERT EDGE``（不拼接分号），每条写前先读取现有值做
    Python 合并。**不提供跨条目原子性**：第 N 条失败时前 N-1 条已生效，异常里带出
    已提交条数。**读取-合并-写入本身也不是原子的**：两个写者可能基于同一旧快照
    合并，后写者会覆盖先写者的 ``props``/``confidence``/``source``，且可能暂时丢失
    对方刚追加的 evidence id。该窗口的收敛性质：``evidence_ids`` 的并集按重放单调
    不减（重试会重新读取最新值并取并集），``valid_from`` 取最早值因而单调不晚，
    ``valid_to`` 以本次输入为准。因此以 ``edge_id`` / ``(label, node_id)`` 为幂等键
    重放是安全的；如果要求并发写者立即互见，需要外部串行化或服务端事务。5000 TPS
    边更新是需真实集群 + 压测验收的生产目标，本模块不宣称已达成。

性能口径
    ``upsert_many`` 是 5000 TPS 边更新的批量写基础，但 5000 TPS 与 3 跳子图
    P95 ≤300ms 都是**需要真实集群与负载验证的生产目标**，本模块不做任何性能声明；
    :meth:`subgraph` 只把实测耗时写入 ``SubGraph.query_ms``，供外部评测汇总。

超时
    已安装的 ``nebula3-python 3.8.3`` 中 ``Session.execute(stmt)`` /
    ``Session.execute_parameter(stmt, params)`` **没有服务端超时参数**，网络超时只由
    ``ConnectionPool`` 的 ``Config.timeout`` 控制连接建立。因此查询在客户端用
    ``ThreadPoolExecutor`` + ``timeout_ms`` 包成有界 future：超时后该会话标记 dirty、
    不再 release 复用，并关闭**发起该查询时捕获的连接池对象**，抛
    ``GraphStoreError("图查询超时")``。超时路径绝不关闭当前 ``self._pool``：该属性
    可能已被其它线程替换（先失败者置空并重建），关闭它会把无辜的新池一起拆掉。
    关闭旧池失败时保留其引用（``_orphan_pools``）并计入
    ``stats()["pool_close_failures"]``，留给后续清理/重试。
    **限制**：客户端超时无法中断已在服务端执行的 nGQL，后台线程可能继续跑完；被
    丢弃的连接随池关闭而释放。``get_session()`` 同样以有界 future + 池可用性检查
    防止无限阻塞。

惰性导入与测试注入
    ``nebula3`` 只在第一次真正建连时导入；缺失时抛
    ``ConfigurationError("Nebula backend requires the graph extra")``。构造参数
    ``pool_factory`` 可注入测试替身（池对象需提供 ``get_session`` / ``close``，会话需提供
    ``execute`` 与 ``release``），签名可为 0~3 个位置参数，按需自动匹配。
"""

from __future__ import annotations

import inspect
import json
import math
import re
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import CampusAegisError, ConfigurationError, GraphStoreError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import parse_iso, utcnow
from campus_aegis.graph import store as graph_store_module
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.graph.store import GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType, SubGraph

logger = get_logger(__name__)

DEFAULT_BATCH_SIZE = 256
DEFAULT_SNAPSHOT_BATCH_SIZE = 1000

#: 组件 4 在 ``graph/store.py`` 提供的全局上限；未合入时用同值兜底，绝不静默放宽。
MAX_SUBGRAPH_HOPS: int = int(getattr(graph_store_module, "MAX_SUBGRAPH_HOPS", 10))

#: ``CREATE SPACE`` 异步生效的默认等待预算（秒）；实例属性可覆盖以便测试。
DEFAULT_SPACE_READY_TIMEOUT_S = 30.0
#: 会话获取的默认有界等待（毫秒），避免 ``pool.get_session()`` 无限阻塞。
DEFAULT_SESSION_ACQUIRE_TIMEOUT_MS = 5000

#: 模块级 schema 初始化锁：多个 store 实例并发首写时也只执行一轮 DDL。
_SCHEMA_LOCK = threading.Lock()

_TAG_PROPERTIES: tuple[tuple[str, str], ...] = (
    ("id", "string NOT NULL"),
    ("props", "string"),
    ("valid_from", "timestamp"),
    ("valid_to", "timestamp NULL"),
    ("confidence", "double"),
    ("evidence_ids", "string"),
    ("source", "string"),
)
_EDGE_PROPERTIES: tuple[tuple[str, str], ...] = (*_TAG_PROPERTIES, ("edge_id", "string NOT NULL"))

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
#: 小于该量级的整数时间戳按“秒”解释（兼容升级前的旧数据）。
_SECONDS_TIMESTAMP_LIMIT = 100_000_000_000


class _BoundedTimeout(Exception):
    """``_run_bounded`` 的超时标记（区别于被调用方自己抛出的 ``TimeoutError``）。"""

_WRITE_KEYWORDS = re.compile(
    r"\b(?:MERGE|CREATE|DELETE|DROP|SET|REMOVE|UPDATE|INSERT|CLEAR|ALTER|GRANT|REVOKE|"
    r"UPSERT|SUBMIT|REBUILD|CHANGE|BALANCE|KILL|SIGN|FLUSH|RESET|CALL)\b",
    re.IGNORECASE,
)
#: 只读查询允许的起始动词（大小写不敏感）。
_READ_START_VERBS = frozenset(
    {"MATCH", "GO", "FETCH", "SHOW", "YIELD", "LOOKUP", "FIND", "EXPLAIN", "PROFILE"}
)
_START_VERB = re.compile(r"^\s*([A-Za-z]+)")
_LIMIT_OR_SKIP = re.compile(r"\b(?:LIMIT|SKIP)\b", re.IGNORECASE)
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _as_aware(value: datetime | None) -> datetime | None:
    """把 naive 时间按 UTC 解释；保持 microsecond 精度。"""

    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _to_timestamp(value: datetime | None) -> int | None:
    """``datetime`` -> UTC epoch **微秒**整数（精确整数运算，无浮点误差）。"""

    if value is None:
        return None
    if not isinstance(value, datetime):
        raise ValidationError("时序字段必须是 datetime 或 None")
    aware = _as_aware(value)
    delta = aware - _EPOCH
    return (
        delta.days * 86_400 * 1_000_000
        + delta.seconds * 1_000_000
        + delta.microseconds
    )


def _timestamp_literal(value: datetime | None) -> str:
    micros = _to_timestamp(value)
    return "NULL" if micros is None else str(micros)


def _from_timestamp(value: Any) -> datetime | None:
    """Nebula timestamp（微秒整数，兼容秒/ISO 字符串）-> 带 UTC 时区的 ``datetime``。"""

    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return _as_aware(value)
    if isinstance(value, bool):
        raise GraphStoreError("NebulaGraph 时间戳字段类型非法")
    if isinstance(value, (int, float)):
        number = int(value)
        micros = number * 1_000_000 if abs(number) < _SECONDS_TIMESTAMP_LIMIT else number
        try:
            return _EPOCH + timedelta(microseconds=micros)
        except OverflowError as exc:
            raise GraphStoreError(f"NebulaGraph 时间戳越界: {value!r}") from exc
    if isinstance(value, str):
        text = value.strip()
        try:
            return _from_timestamp(int(text))
        except ValueError:
            parsed = parse_iso(text)
            if parsed is None:
                raise GraphStoreError(f"NebulaGraph 时间戳格式非法: {value!r}") from None
            return parsed
    raise GraphStoreError(f"NebulaGraph 时间戳字段类型非法: {type(value).__name__}")


def _parse_rank(value: Any) -> int | None:
    """解析驱动返回的 rank；无法解析时返回 ``None``（调用方跳过并计数）。"""

    plain = _to_plain(value)
    if plain is None or isinstance(plain, bool):
        return None
    try:
        return int(plain)
    except (TypeError, ValueError):
        return None


def _coerce_datetime(value: Any) -> datetime | None:
    """把 datetime / ISO 字符串 / epoch 整数转 aware UTC，并截断到微秒。"""

    if isinstance(value, datetime):
        aware = _as_aware(value)
    elif isinstance(value, str):
        parsed = parse_iso(value) if value.strip() else None
        aware = _as_aware(parsed)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        aware = _from_timestamp(value)
    else:
        return None
    if aware is None:
        return None
    return aware.replace(microsecond=aware.microsecond)


def _temporal_rank(edge: GraphEdge) -> int:
    """时序边 rank = ``valid_from`` 的 UTC epoch 微秒；非时序边 rank = 0。"""

    relation = edge.rel_type
    if not isinstance(relation, RelationType):
        try:
            relation = RelationType(relation)
        except ValueError as exc:
            raise ValidationError(f"非法关系类型: {relation!r}") from exc
    schema = GraphSchema.edges.get(relation)
    if schema is not None and schema.temporal:
        micros = _to_timestamp(edge.valid_from)
        if micros is None:
            raise ValidationError("时序边 valid_from 不能为空")
        return micros
    return 0


def _quote(value: str) -> str:
    """把字符串转义为 nGQL 双引号字面量。"""

    if not isinstance(value, str):
        value = str(value)
    escapes = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}
    out: list[str] = []
    for char in value:
        escaped = escapes.get(char)
        if escaped is not None:
            out.append(escaped)
        elif ord(char) < 0x20:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def _literal(value: Any) -> str:
    """把 JSON 标量转为 nGQL 字面量（用于少量可下推的相等过滤）。"""

    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValidationError("图查询属性值必须是有限数值")
        return repr(value)
    if isinstance(value, str):
        return _quote(value)
    raise ValidationError(f"不支持的图查询属性值类型: {type(value).__name__}")


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (NodeLabel, RelationType)):
        return value.value
    raise TypeError(f"不支持序列化为 JSON 的属性值: {type(value).__name__}")


def _is_value_wrapper(value: Any) -> bool:
    return hasattr(value, "is_null") and hasattr(value, "is_vertex") and hasattr(value, "get_value")


def _is_vertex(value: Any) -> bool:
    return callable(getattr(value, "tags", None)) and callable(getattr(value, "get_id", None)) and callable(
        getattr(value, "properties", None)
    )


def _is_relationship(value: Any) -> bool:
    return callable(getattr(value, "edge_name", None)) and callable(getattr(value, "ranking", None)) and callable(
        getattr(value, "start_vertex_id", None)
    )


def _is_path(value: Any) -> bool:
    return callable(getattr(value, "nodes", None)) and callable(getattr(value, "relationships", None))


def _vertex_dict(node: Any) -> dict[str, Any]:
    vid = _to_plain(node.get_id())
    tags = [str(tag) for tag in node.tags()]
    props: dict[str, Any] = {}
    for tag in tags:
        try:
            props.update({key: _to_plain(val) for key, val in node.properties(tag).items()})
        except Exception:  # 标签属性损坏时保留其余标签，最终由调用方按需报错
            logger.warning("NebulaGraph 顶点标签属性读取失败 vid=%s tag=%s", vid, tag, exc_info=True)
    return {"id": vid, "vid": vid, "labels": tags, "tags": tags, "properties": props, "props": props}


def _relationship_dict(rel: Any) -> dict[str, Any]:
    props = {key: _to_plain(val) for key, val in rel.properties().items()}
    return {
        "src": _to_plain(rel.start_vertex_id()),
        "dst": _to_plain(rel.end_vertex_id()),
        "rel_type": rel.edge_name(),
        "rank": rel.ranking(),
        "properties": props,
        "props": props,
    }


def _path_dict(path: Any) -> dict[str, Any]:
    return {
        "nodes": [_vertex_dict(node) for node in path.nodes()],
        "relationships": [_relationship_dict(rel) for rel in path.relationships()],
    }


def _to_plain(value: Any) -> Any:
    """把驱动返回值（ValueWrapper / Node / Relationship / Path）转为 JSON 友好结构。"""

    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, datetime):
        return value.isoformat()
    if _is_value_wrapper(value):
        try:
            if value.is_null():
                return None
            if value.is_bool():
                return value.as_bool()
            if value.is_int():
                return value.as_int()
            if value.is_double():
                return value.as_double()
            if value.is_string():
                return value.as_string()
            if value.is_list():
                return [_to_plain(item) for item in value.as_list()]
            if value.is_set():
                return [_to_plain(item) for item in value.as_set()]
            if value.is_map():
                return {key: _to_plain(item) for key, item in value.as_map().items()}
            if value.is_vertex():
                return _vertex_dict(value.as_node())
            if value.is_edge():
                return _relationship_dict(value.as_relationship())
            if value.is_path():
                return _path_dict(value.as_path())
            if value.is_datetime():
                return value.as_datetime().get_datetime().isoformat()
            if value.is_date():
                return value.as_date().get_date().isoformat()
            if value.is_time():
                return value.as_time().get_time().isoformat()
            if value.is_duration():
                return str(value.as_duration().get_seconds())
            return value.get_value()
        except Exception:
            raw = value.get_value()
            if raw is None or isinstance(
                raw, (bool, int, float, str, bytes, bytearray, Mapping, list, tuple, set, frozenset)
            ):
                return _to_plain(raw)
            return str(raw)
    if _is_vertex(value):
        return _vertex_dict(value)
    if _is_relationship(value):
        return _relationship_dict(value)
    if _is_path(value):
        return _path_dict(value)
    if isinstance(value, Mapping):
        return {str(key): _to_plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_to_plain(item) for item in value]
    isoformat = getattr(value, "isoformat", None)
    if callable(isoformat):
        try:
            return isoformat()
        except Exception:
            pass
    return value


def _as_id(value: Any) -> str | None:
    plain = _to_plain(value)
    if plain is None:
        return None
    if isinstance(plain, bytes):
        plain = plain.decode("utf-8", "replace")
    text = str(plain)
    return text or None


def _row_get(row: Mapping[str, Any], *names: str) -> Any:
    """按列名取值；兼容大小写与非精确别名。"""

    for name in names:
        if name in row:
            return row[name]
    lowered = {str(key).lower(): value for key, value in row.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _unwrap_driver_value(value: Any) -> Any:
    """把 ValueWrapper 解包为 Node/Relationship/映射；空值返回 ``None``。"""

    if value is None or not _is_value_wrapper(value):
        return value
    try:
        if value.is_null():
            return None
        if value.is_vertex():
            return value.as_node()
        if value.is_edge():
            return value.as_relationship()
        if value.is_map():
            return value.as_map()
    except Exception:  # pragma: no cover - 损坏的 wrapper 交由常规解析报错
        return value
    return value


def _raw_node_id(value: Any) -> str | None:
    """不依赖 Schema 地读取顶点 id（用于 keyset 推进与外来标签跳过）。"""

    value = _unwrap_driver_value(value)
    if _is_vertex(value):
        try:
            return _as_id(value.get_id())
        except Exception:
            return None
    if isinstance(value, Mapping):
        return _as_id(value.get("id") or value.get("vid") or value.get("node_id"))
    return None


def _raw_tags(value: Any) -> list[str] | None:
    """不抛错地读取顶点标签列表；无法读取时返回 ``None``。"""

    value = _unwrap_driver_value(value)
    if _is_vertex(value):
        try:
            return [str(tag) for tag in value.tags()]
        except Exception:
            return None
    if isinstance(value, Mapping):
        raw = value.get("labels") or value.get("tags") or value.get("label")
        if raw is None:
            return None
        if isinstance(raw, str):
            return [raw]
        if isinstance(raw, (Mapping, list, tuple, set, frozenset)):
            return [str(item) for item in raw]
    return None


def _raw_edge_type(value: Any) -> str | None:
    """不抛错地读取边类型；无法读取时返回 ``None``。"""

    value = _unwrap_driver_value(value)
    if _is_relationship(value):
        try:
            return str(value.edge_name())
        except Exception:
            return None
    if isinstance(value, Mapping):
        raw = value.get("rel_type") or value.get("type") or value.get("edge_name")
        if raw is not None:
            return str(_to_plain(raw))
    return None


def _raw_edge_id(value: Any) -> str | None:
    """不依赖关系 Schema 地读取 ``edge_id``（用于 keyset 推进与去重）。"""

    value = _unwrap_driver_value(value)
    if _is_relationship(value):
        try:
            properties = value.properties() or {}
        except Exception:
            return None
        return _as_id(properties.get("edge_id"))
    if isinstance(value, Mapping):
        properties = value.get("properties") or value.get("props")
        if isinstance(properties, Mapping):
            candidate = properties.get("edge_id")
            if candidate not in (None, ""):
                return _as_id(candidate)
        return _as_id(value.get("edge_id"))
    return None


def _looks_like_vertex(value: Any) -> bool:
    if _is_vertex(value):
        return True
    if isinstance(value, Mapping):
        has_id = any(key in value for key in ("vid", "node_id", "id"))
        has_labels = any(key in value for key in ("labels", "tags", "label"))
        return has_id and has_labels
    return False


def _clean_query(cypher: str) -> str:
    """移除块/行注释与引号包裹的字符串/标识符，得到用于语法守卫的“骨架”。

    规则（单遍词法扫描，避免注释里的引号吞掉后续语句或字符串里的 ``/*`` 被误当
    注释而绕过检查）：

    1. ``/* ... */`` 块注释与 ``// ...`` 行注释替换为空格；块注释未闭合 → 拒绝。
    2. ``'...'`` 单引号字符串：``''`` 表示字符串内的一个引号字符，不得提前结束。
    3. ``"..."`` 双引号字符串：``""`` 同理。
    4. 反引号标识符（如 `` `create` ``）：内部双反引号转义，整段剥离；因此
       `` `create` `` 作属性名不会误报。
    5. 引号未闭合（到 EOF）→ :class:`ValidationError`，拒绝而非猜测。

    被剥离的片段统一替换为空格，既保留词边界，也保证字面量中的分号/写关键字不会
    影响后续单语句与黑名单检查。反斜杠转义按驱动语义跳过下一个字符。
    """

    out: list[str] = []
    index = 0
    length = len(cypher)
    while index < length:
        char = cypher[index]
        following = cypher[index + 1] if index + 1 < length else ""
        if char == "/" and following == "*":
            end = cypher.find("*/", index + 2)
            if end == -1:
                raise ValidationError("NebulaGraph 只读查询包含未闭合的块注释")
            index = end + 2
            out.append(" ")
            continue
        if char == "/" and following == "/":
            newline = cypher.find("\n", index + 2)
            index = length if newline == -1 else newline
            out.append(" ")
            continue
        if char in {"'", '"', "`"}:
            quote = char
            index += 1
            closed = False
            while index < length:
                current = cypher[index]
                if current == "\\":
                    index += 2
                    continue
                if current == quote:
                    if index + 1 < length and cypher[index + 1] == quote:
                        # 双写引号是转义，继续留在字符串内。
                        index += 2
                        continue
                    index += 1
                    closed = True
                    break
                index += 1
            if not closed:
                raise ValidationError(f"NebulaGraph 只读查询包含未闭合的引号: {quote}")
            out.append(" ")
            continue
        out.append(char)
        index += 1
    return "".join(out)


class NebulaGraphStore(GraphStore):
    """基于 ``nebula3-python`` 的时序知识图谱存储（生产主存储）。

    连接、会话均惰性创建；``close()`` 释放连接池。所有驱动/语句异常统一转换为
    :class:`GraphStoreError`，配置问题为 :class:`ConfigurationError`，输入/Schema
    校验失败为 :class:`ValidationError`。
    """

    backend = "nebula"

    def __init__(self, settings: Settings, *, pool_factory: Callable[..., Any] | None = None) -> None:
        self.settings = settings
        self.config = settings.graph
        self.hosts = self._parse_hosts(self.config.nebula_hosts)
        self.space = self.config.nebula_space
        self.user = self.config.nebula_user
        self.password = self.config.nebula_password
        # ``batch_size`` 仅为兼容旧配置保留：graphd 单请求单语句，批量写已逐条执行。
        self.batch_size = DEFAULT_BATCH_SIZE
        self.snapshot_batch_size = DEFAULT_SNAPSHOT_BATCH_SIZE
        self.session_acquire_timeout_ms = DEFAULT_SESSION_ACQUIRE_TIMEOUT_MS
        self.space_ready_timeout_s = DEFAULT_SPACE_READY_TIMEOUT_S
        self.space_poll_interval_s = 0.2
        self._pool_factory = pool_factory
        self._pool: Any | None = None
        self._lock = threading.RLock()
        self._schema_ready = False
        self._counts: dict[str, int] = {
            "queries": 0,
            "writes": 0,
            "failures": 0,
            "timeouts": 0,
            "session_acquire_timeouts": 0,
            "session_release_failures": 0,
            "dirty_sessions_skipped": 0,
            "close_label_skipped": 0,
            "close_rank_skipped": 0,
            "out_of_order_dropped": 0,
            "duplicate_edges": 0,
            "foreign_skipped": 0,
            "pool_close_failures": 0,
        }
        #: 超时路径关闭失败、仍待清理的旧连接池引用（不得静默丢失）。
        self._orphan_pools: list[Any] = []
        self._validate_configuration()

    def stats(self) -> dict[str, int]:
        """可观测计数器（超时 / 会话释放失败 / 关闭边跳过等）。"""

        with self._lock:
            return dict(self._counts)

    def _bump(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._counts[key] = self._counts.get(key, 0) + amount

    # -- 配置 -------------------------------------------------------------------------
    @staticmethod
    def _parse_hosts(raw: Any) -> list[tuple[str, int]]:
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigurationError("NebulaGraph 需要配置 nebula_hosts（host:port[,host:port...]）")
        hosts: list[tuple[str, int]] = []
        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue
            if ":" not in item:
                raise ConfigurationError(f"NebulaGraph 地址缺少端口: {item}")
            host, _, port_text = item.rpartition(":")
            host = host.strip()
            if not host:
                raise ConfigurationError(f"NebulaGraph 地址缺少主机: {item}")
            try:
                port = int(port_text)
            except ValueError as exc:
                raise ConfigurationError(f"NebulaGraph 端口非法: {item}") from exc
            if not 1 <= port <= 65535:
                raise ConfigurationError(f"NebulaGraph 端口越界: {item}")
            hosts.append((host, port))
        if not hosts:
            raise ConfigurationError("NebulaGraph 需要至少一个 graphd 地址")
        return hosts

    def _validate_configuration(self) -> None:
        if not self.space or not _IDENTIFIER.fullmatch(self.space):
            raise ConfigurationError("NebulaGraph nebula_space 必须是以字母/下划线开头的合法标识符")
        if self.settings.app.runtime_profile == "production":
            # 按 (host, port) 去重后再要求 3 个，避免重复地址冒充多 graphd。
            unique_hosts = {(host.strip().lower(), port) for host, port in self.hosts}
            if len(unique_hosts) < 3:
                raise ConfigurationError("Production NebulaGraph requires at least 3 graphd hosts")
            if not self.user or not self.password:
                raise ConfigurationError("Production NebulaGraph requires nebula_user and nebula_password")

    # -- 连接池 / 会话 ----------------------------------------------------------------
    def _invoke_pool_factory(self, factory: Callable[..., Any]) -> Any:
        """按工厂签名自动传入 ``(hosts, user, password)`` 的前缀参数。

        兼容测试替身的 0 参数工厂（``lambda: fake_pool``）与真实构造器风格。
        """

        try:
            parameters = inspect.signature(factory).parameters
        except (TypeError, ValueError):
            parameters = {}
        positional = [
            parameter
            for parameter in parameters.values()
            if parameter.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            and parameter.default is inspect.Parameter.empty
        ]
        if any(parameter.kind is inspect.Parameter.VAR_POSITIONAL for parameter in parameters.values()):
            return factory(self.hosts, self.user, self.password)
        if len(positional) >= 3:
            return factory(self.hosts, self.user, self.password)
        if len(positional) == 2:
            return factory(self.hosts, self.user)
        if len(positional) == 1:
            return factory(self.hosts)
        return factory()

    def _new_pool(self) -> Any:
        if self._pool_factory is not None:
            try:
                return self._invoke_pool_factory(self._pool_factory)
            except CampusAegisError:
                raise
            except Exception as exc:
                raise GraphStoreError("NebulaGraph 注入连接池创建失败") from exc
        try:
            from nebula3.Config import Config
            from nebula3.gclient.net import ConnectionPool
        except ImportError as exc:
            raise ConfigurationError("Nebula backend requires the graph extra") from exc
        config = Config()
        config.max_connection_pool_size = 10
        # Config.timeout 单位为秒，控制连接建立/读超时；查询级超时由 _execute 的
        # 有界 future 兜底（nebula3 的 Session.execute 没有超时参数）。
        config.timeout = max(self.session_acquire_timeout_ms, 1) / 1000.0
        pool = ConnectionPool()
        try:
            ok = pool.init(self.hosts, config)
        except Exception as exc:
            raise GraphStoreError("NebulaGraph 连接池初始化失败") from exc
        if ok is False:
            raise GraphStoreError("NebulaGraph 连接池初始化失败：无法连接 graphd")
        return pool

    def _ensure_pool(self) -> Any:
        with self._lock:
            if self._pool is not None:
                return self._pool
        pool = self._new_pool()
        with self._lock:
            if self._pool is None:
                self._pool = pool
                return pool
            stale = pool
        self._close_pool_quietly(stale)
        return self._pool

    @staticmethod
    def _close_pool_quietly(pool: Any) -> None:
        close = getattr(pool, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                logger.warning("NebulaGraph 多余连接池关闭失败", exc_info=True)

    @staticmethod
    def _run_bounded(call: Callable[[], Any], timeout_ms: int) -> Any:
        """在有界工作线程上执行 ``call``；真正超时抛 ``_BoundedTimeout``。

        ``ThreadPoolExecutor`` 的 ``shutdown(wait=False)`` 不会中断已经提交的任务；
        这是 ``nebula3`` 缺少服务端超时参数时的固有限制（见模块 docstring）。
        若被调用方自己抛 ``TimeoutError``（例如 socket 超时），future 已 done，
        原样抛出，不误判为查询超时。
        """

        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="nebula-bounded")
        future = executor.submit(call)
        try:
            return future.result(timeout=max(int(timeout_ms), 1) / 1000.0)
        except FutureTimeoutError:
            if future.done():
                raise
            raise _BoundedTimeout(str(timeout_ms)) from None
        finally:
            executor.shutdown(wait=False)

    def _pool_has_available_host(self, pool: Any) -> bool:
        """池可用性检查：真实 ``ConnectionPool`` 提供 ``get_ok_servers_num()``。"""

        checker = getattr(pool, "get_ok_servers_num", None)
        if not callable(checker):
            return True  # 测试替身未实现时跳过检查
        try:
            return int(checker()) > 0
        except Exception:
            return True

    def _acquire_session(self) -> Any:
        pool = self._ensure_pool()
        if not self._pool_has_available_host(pool):
            raise GraphStoreError("NebulaGraph 连接池没有可用的 graphd")
        getter = getattr(pool, "get_session", None)
        if not callable(getter):
            raise GraphStoreError("NebulaGraph 连接池不支持 get_session()")
        try:
            parameters = inspect.signature(getter).parameters
        except (TypeError, ValueError):
            parameters = {}
        positional = [
            parameter
            for parameter in parameters.values()
            if parameter.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            and parameter.default is inspect.Parameter.empty
        ]
        if len(positional) >= 2 or any(
            parameter.kind is inspect.Parameter.VAR_POSITIONAL for parameter in parameters.values()
        ):
            call = lambda: getter(self.user, self.password)  # noqa: E731
        elif len(positional) == 1:
            call = lambda: getter(self.user)  # noqa: E731
        else:
            call = lambda: getter()  # noqa: E731
        try:
            session = self._run_bounded(call, self.session_acquire_timeout_ms)
        except _BoundedTimeout as exc:
            self._bump("session_acquire_timeouts")
            raise GraphStoreError(
                "NebulaGraph 获取会话超时",
                detail={"timeout_ms": self.session_acquire_timeout_ms},
            ) from exc
        except CampusAegisError:
            raise
        except Exception as exc:
            raise GraphStoreError("NebulaGraph 获取会话失败") from exc
        if session is None:
            raise GraphStoreError("NebulaGraph 无法获取可用会话")
        # 记录会话所属的池对象：超时路径只关闭“发起查询时捕获的这个池”，
        # 绝不关闭可能已被其它线程替换的 self._pool。
        try:
            session._aegis_pool = pool
        except Exception:  # pragma: no cover - 驱动会话不可写属性时退回 _pool
            logger.debug("NebulaGraph 会话无法记录所属连接池", exc_info=True)
        return session

    def _safe_release(self, session: Any) -> None:
        """释放会话；失败计数并告警，超时后的 dirty 会话不得复用/归还。"""

        if getattr(session, "_aegis_dirty", False):
            self._bump("dirty_sessions_skipped")
            return
        release = getattr(session, "release", None)
        if not callable(release):
            return
        try:
            release()
        except Exception:
            self._bump("session_release_failures")
            logger.warning("NebulaGraph 会话释放失败", exc_info=True)

    @contextmanager
    def _session_scope(self, *, use_space: bool = True):
        """获取会话、切换到目标 space，并在任何退出路径统一 ``release()``。"""

        session = self._acquire_session()
        try:
            if use_space:
                self._execute(session, f"USE {self.space}")
            yield session
        finally:
            self._safe_release(session)

    # -- 语句执行 ---------------------------------------------------------------------
    @staticmethod
    def _timeout_kwargs(method: Callable[..., Any], timeout_ms: int | None) -> dict[str, Any]:
        """若会话实现支持逐语句超时则额外转发；真实 ``nebula3`` 的 execute 无此参数。

        客户端有界 future 仍是主机制；这里只兼容支持毫秒超时参数的替身/扩展实现。
        """

        if timeout_ms is None:
            return {}
        try:
            parameters = inspect.signature(method).parameters
        except (TypeError, ValueError):
            return {}
        if "timeout_ms" in parameters:
            return {"timeout_ms": int(timeout_ms)}
        if "timeout" in parameters:
            return {"timeout": int(timeout_ms)}
        if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters.values()):
            return {"timeout": int(timeout_ms)}
        return {}

    @staticmethod
    def _session_pool(session: Any) -> Any | None:
        """返回会话所属的连接池；优先使用获取会话时记录的对象。"""

        pool = getattr(session, "_aegis_pool", None)
        if pool is None:
            # 真实 nebula3 Session 在 __init__ 中保存了来源池 ``self._pool``。
            pool = getattr(session, "_pool", None)
        return pool

    def _close_timeout_pool(self, pool: Any) -> None:
        """关闭超时查询捕获的连接池；失败保留引用并计数（不静默丢失）。"""

        close = getattr(pool, "close", None)
        if not callable(close):
            return
        try:
            close()
        except Exception:
            self._bump("pool_close_failures")
            with self._lock:
                self._orphan_pools.append(pool)
            logger.warning("NebulaGraph 超时连接池关闭失败，保留引用待清理", exc_info=True)

    def _on_query_timeout(self, session: Any, statement: str, timeout_ms: int, pool: Any | None) -> None:
        """标记会话 dirty，并只丢弃“发起该查询时捕获的”连接池对象。

        超时发生在后台线程时，其它线程可能已经替换 ``self._pool``；此处不得关闭
        当前 ``self._pool``，否则会误伤无辜的新池。关闭失败保留池引用并计数。
        """

        self._bump("timeouts")
        try:
            session._aegis_dirty = True
        except Exception:  # pragma: no cover - 驱动对象不可写属性时忽略
            logger.warning("NebulaGraph 无法标记会话为 dirty", exc_info=True)
        if pool is not None:
            with self._lock:
                if self._pool is pool:
                    self._pool = None
            self._close_timeout_pool(pool)
        logger.warning(
            "NebulaGraph 查询超时（%sms），已丢弃发起查询时的连接池: %s",
            timeout_ms,
            statement.splitlines()[0][:120],
        )

    def _execute(
        self,
        session: Any,
        statement: str,
        *,
        timeout_ms: int | None = None,
        parameters: Mapping[str, Any] | None = None,
    ) -> Any:
        """执行单条 nGQL；驱动/语句失败统一转 :class:`GraphStoreError`。

        ``timeout_ms`` 为毫秒；``nebula3 3.8.3`` 的 ``Session.execute`` 无服务端超时
        参数，因此用有界 future 实现客户端超时。``None`` 返回值按“空结果的成功执行”
        处理，便于注入不返回结果集的测试替身。
        """

        if parameters:
            method = getattr(session, "execute_parameter", None)
            if not callable(method):
                raise GraphStoreError("当前 NebulaGraph 会话不支持参数化查询")
            kwargs = self._timeout_kwargs(method, timeout_ms)
            call = lambda: method(statement, dict(parameters), **kwargs)  # noqa: E731
            operation = "NebulaGraph 参数化语句执行失败"
        else:
            method = getattr(session, "execute", None)
            if not callable(method):
                raise GraphStoreError("NebulaGraph 会话不支持 execute()")
            kwargs = self._timeout_kwargs(method, timeout_ms)
            call = lambda: method(statement, **kwargs)  # noqa: E731
            operation = "NebulaGraph 语句执行失败"
        # 调用前捕获池引用：超时后只能关闭这个池，不能关闭当前 self._pool。
        captured_pool = self._session_pool(session)
        try:
            result = self._run_bounded(call, timeout_ms) if timeout_ms is not None else call()
        except _BoundedTimeout as exc:
            self._on_query_timeout(session, statement, int(timeout_ms or 0), captured_pool)
            raise GraphStoreError("图查询超时", detail={"timeout_ms": timeout_ms}) from exc
        except CampusAegisError:
            raise
        except Exception as exc:
            self._bump("failures")
            raise GraphStoreError(operation) from exc
        if result is None:
            return None
        succeeded = getattr(result, "is_succeeded", None)
        if callable(succeeded):
            try:
                ok = bool(succeeded())
            except Exception as exc:
                self._bump("failures")
                raise GraphStoreError("NebulaGraph 结果集状态读取失败") from exc
            if not ok:
                self._bump("failures")
                try:
                    message = result.error_msg()
                except Exception:
                    message = "未知错误"
                raise GraphStoreError(f"NebulaGraph 语句执行失败: {message}", detail={"statement": statement})
        return result

    # -- 结果集解析 -------------------------------------------------------------------
    @staticmethod
    def _column_names(result: Any) -> list[str]:
        keys = getattr(result, "keys", None)
        if isinstance(keys, (list, tuple)):
            return [str(key) for key in keys]
        if callable(keys):
            try:
                return [str(key) for key in keys()]
            except Exception:
                return []
        return []

    def _result_rows(self, result: Any) -> list[dict[str, Any]]:
        """把 ResultSet / 测试替身统一成 ``list[dict[column, raw_value]]``。"""

        if result is None:
            return []
        if isinstance(result, list):
            rows: list[dict[str, Any]] = []
            for row in result:
                if isinstance(row, Mapping):
                    rows.append(dict(row))
                elif isinstance(row, (list, tuple)):
                    rows.append({str(index): value for index, value in enumerate(row)})
                else:
                    rows.append({"value": row})
            return rows
        row_size = getattr(result, "row_size", None)
        if callable(row_size):
            try:
                size = int(row_size())
            except Exception as exc:
                raise GraphStoreError("NebulaGraph 结果集行数读取失败") from exc
            columns = self._column_names(result)
            rows = []
            for index in range(size):
                try:
                    values = result.row_values(index)
                except Exception as exc:
                    raise GraphStoreError("NebulaGraph 结果集行读取失败") from exc
                if isinstance(values, Mapping):
                    rows.append(dict(values))
                elif columns and len(columns) == len(values):
                    rows.append(
                        {columns[position]: values[position] for position in range(len(values))}
                    )
                else:
                    rows.append({str(position): value for position, value in enumerate(values)})
            return rows
        rows_attr = getattr(result, "rows", None)
        if callable(rows_attr):
            try:
                return self._result_rows(list(rows_attr()))
            except GraphStoreError:
                raise
            except Exception as exc:
                raise GraphStoreError("NebulaGraph 结果集遍历失败") from exc
        return []

    @staticmethod
    def _row_first(row: Mapping[str, Any]) -> Any:
        for value in row.values():
            return value
        return None

    # -- Schema 校验 ------------------------------------------------------------------
    @staticmethod
    def _coerce_label(value: Any) -> NodeLabel:
        if isinstance(value, NodeLabel):
            return value
        if isinstance(value, str):
            try:
                return NodeLabel(value)
            except ValueError as exc:
                raise ValidationError(f"非法节点标签: {value!r}") from exc
        raise ValidationError(f"非法节点标签: {value!r}")

    @staticmethod
    def _coerce_rel(value: Any) -> RelationType:
        if isinstance(value, RelationType):
            return value
        if isinstance(value, str):
            try:
                return RelationType(value)
            except ValueError as exc:
                raise ValidationError(f"非法关系类型: {value!r}") from exc
        raise ValidationError(f"非法关系类型: {value!r}")

    @staticmethod
    def _require_id(value: Any, field: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"{field} 必须为非空字符串")
        return value

    def _validate_node(self, node: Any) -> GraphNode:
        if not isinstance(node, GraphNode):
            raise ValidationError("node 必须是 GraphNode")
        self._require_id(node.node_id, "node_id")
        self._coerce_label(node.label)
        if node.valid_from is None:
            raise ValidationError("node.valid_from 不能为空")
        return node

    def _validate_edge(self, edge: Any) -> GraphEdge:
        if not isinstance(edge, GraphEdge):
            raise ValidationError("edge 必须是 GraphEdge")
        self._require_id(edge.edge_id, "edge_id")
        self._require_id(edge.src_id, "src_id")
        self._require_id(edge.dst_id, "dst_id")
        rel_type = self._coerce_rel(edge.rel_type)
        src_label = self._coerce_label(edge.src_label)
        dst_label = self._coerce_label(edge.dst_label)
        if edge.valid_from is None:
            raise ValidationError("edge.valid_from 不能为空")
        GraphSchema.validate_edge(rel_type, src_label, dst_label, edge.props)
        return edge

    # -- Schema 初始化 ----------------------------------------------------------------
    @staticmethod
    def _tag_ddl(label: NodeLabel) -> str:
        properties = ", ".join(f"{name} {type_}" for name, type_ in _TAG_PROPERTIES)
        return f"CREATE TAG IF NOT EXISTS {label.value} ({properties})"

    @staticmethod
    def _edge_ddl(rel_type: RelationType) -> str:
        properties = ", ".join(f"{name} {type_}" for name, type_ in _EDGE_PROPERTIES)
        return f"CREATE EDGE IF NOT EXISTS {rel_type.value} ({properties})"

    def _wait_for_space(self, session: Any) -> None:
        """``CREATE SPACE`` 异步生效：轮询 ``DESC SPACE`` 直到成功或预算耗尽。"""

        deadline = time.monotonic() + max(float(self.space_ready_timeout_s), 0.0)
        while True:
            try:
                self._execute(session, f"DESC SPACE {self.space}")
                return
            except GraphStoreError as exc:
                if time.monotonic() >= deadline:
                    raise GraphStoreError(
                        f"NebulaGraph space {self.space} 等待生效超时",
                        detail={"space": self.space, "timeout_s": self.space_ready_timeout_s},
                    ) from exc
                time.sleep(max(float(self.space_poll_interval_s), 0.01))

    def _activate_space(self, session: Any) -> None:
        """切换到目标 space（``DESC SPACE`` 成功后再 ``USE``，有限次重试）。"""

        attempts = 3
        for attempt in range(attempts):
            try:
                self._execute(session, f"USE {self.space}")
                return
            except GraphStoreError:
                if attempt == attempts - 1:
                    raise
                time.sleep(0.2)

    def _lazy_ensure(self) -> None:
        with self._lock:
            if self._schema_ready:
                return
        self.ensure_schema()

    def ensure_schema(self) -> None:
        """惰性、幂等地创建 space / Tag / Edge Type（首次读写前自动调用）。

        模块级锁 + 实例锁双检，保证多实例/多线程并发首写只执行一轮 DDL；
        ``CREATE SPACE`` 后轮询 ``DESC SPACE``（预算默认约 30s）再建 Tag/Edge。
        """

        with self._lock:
            if self._schema_ready:
                return
        with _SCHEMA_LOCK:
            with self._lock:
                if self._schema_ready:
                    return
            with self._session_scope(use_space=False) as session:
                self._execute(
                    session,
                    f"CREATE SPACE IF NOT EXISTS {self.space} (vid_type=FIXED_STRING(256))",
                )
                self._wait_for_space(session)
                self._activate_space(session)
                for label in GraphSchema.nodes:
                    self._execute(session, self._tag_ddl(label))
                for rel_type in GraphSchema.edges:
                    self._execute(session, self._edge_ddl(rel_type))
            with self._lock:
                self._schema_ready = True

    # -- 写入语句构造 -----------------------------------------------------------------
    @staticmethod
    def _encode_json_object(value: Any, field: str) -> str:
        if value is None:
            return "{}"
        if isinstance(value, str):
            try:
                decoded = json.loads(value)
            except ValueError as exc:
                raise ValidationError(f"{field} 必须是 JSON 对象") from exc
            if not isinstance(decoded, dict):
                raise ValidationError(f"{field} 必须是 JSON 对象")
            return value
        if not isinstance(value, Mapping):
            raise ValidationError(f"{field} 必须是 JSON 对象")
        try:
            return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=_json_default)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"{field} 必须是 JSON 可序列化对象") from exc

    @staticmethod
    def _encode_json_list(value: Any, field: str) -> str:
        if value is None:
            return "[]"
        if isinstance(value, str):
            try:
                decoded = json.loads(value)
            except ValueError as exc:
                raise ValidationError(f"{field} 必须是 JSON 数组") from exc
            if not isinstance(decoded, list):
                raise ValidationError(f"{field} 必须是 JSON 数组")
            return value
        if not isinstance(value, (list, tuple)):
            raise ValidationError(f"{field} 必须是字符串数组")
        for item in value:
            if not isinstance(item, str):
                raise ValidationError(f"{field} 只能包含字符串")
        return json.dumps(list(value), ensure_ascii=False)

    def _node_set_clause(self, node: GraphNode) -> str:
        props_json = self._encode_json_object(node.props, "node.props")
        evidence_json = self._encode_json_list(node.evidence_ids, "node.evidence_ids")
        return (
            f"id = {_quote(node.node_id)}, "
            f"props = {_quote(props_json)}, "
            f"valid_from = {_timestamp_literal(node.valid_from)}, "
            f"valid_to = {_timestamp_literal(node.valid_to)}, "
            f"confidence = {_literal(float(node.confidence))}, "
            f"evidence_ids = {_quote(evidence_json)}, "
            f"source = {_quote(node.source)}"
        )

    def _edge_set_clause(self, edge: GraphEdge) -> str:
        props_json = self._encode_json_object(edge.props, "edge.props")
        evidence_json = self._encode_json_list(edge.evidence_ids, "edge.evidence_ids")
        return (
            f"id = {_quote(edge.edge_id)}, "
            f"props = {_quote(props_json)}, "
            f"valid_from = {_timestamp_literal(edge.valid_from)}, "
            f"valid_to = {_timestamp_literal(edge.valid_to)}, "
            f"confidence = {_literal(float(edge.confidence))}, "
            f"evidence_ids = {_quote(evidence_json)}, "
            f"source = {_quote(edge.source)}, "
            f"edge_id = {_quote(edge.edge_id)}"
        )

    def _upsert_node_stmt(self, node: GraphNode) -> str:
        label = self._coerce_label(node.label)
        return f"UPSERT VERTEX ON {label.value} {_quote(node.node_id)} SET {self._node_set_clause(node)}"

    def _upsert_edge_stmt(self, edge: GraphEdge, rank: int | None = None) -> str:
        relation = self._coerce_rel(edge.rel_type)
        if rank is None:
            rank = _temporal_rank(edge)
        return (
            f"UPSERT EDGE ON {relation.value} {_quote(edge.src_id)} -> {_quote(edge.dst_id)} "
            f"@{rank} SET {self._edge_set_clause(edge)}"
        )

    @staticmethod
    def _fetch_node_stmt(node: GraphNode) -> str:
        label = NebulaGraphStore._coerce_label(node.label)
        return (
            f"FETCH PROP ON {label.value} {_quote(node.node_id)} "
            "YIELD properties(vertex) AS props"
        )

    @staticmethod
    def _merge_evidence(existing: Any, incoming: Any) -> list[str]:
        merged = [str(item) for item in (existing or [])]
        for item in incoming or []:
            text = str(item)
            if text not in merged:
                merged.append(text)
        return merged

    @staticmethod
    def _earliest(left: datetime | None, right: datetime | None) -> datetime | None:
        left_aware, right_aware = _as_aware(left), _as_aware(right)
        if left_aware is None:
            return right_aware
        if right_aware is None:
            return left_aware
        return left_aware if left_aware <= right_aware else right_aware

    @classmethod
    def _merge_nodes(cls, existing: GraphNode, incoming: GraphNode) -> GraphNode:
        """memory 语义：props 覆盖合并、valid_from 保留最早、evidence 并集去重。"""

        return GraphNode(
            node_id=incoming.node_id,
            label=incoming.label,
            props={**dict(existing.props), **dict(incoming.props)},
            valid_from=cls._earliest(existing.valid_from, incoming.valid_from),
            valid_to=incoming.valid_to,
            confidence=incoming.confidence,
            evidence_ids=cls._merge_evidence(existing.evidence_ids, incoming.evidence_ids),
            source=incoming.source,
        )

    @classmethod
    def _merge_edges(cls, existing: GraphEdge, incoming: GraphEdge) -> GraphEdge:
        return GraphEdge(
            edge_id=incoming.edge_id,
            rel_type=incoming.rel_type,
            src_label=incoming.src_label,
            src_id=incoming.src_id,
            dst_label=incoming.dst_label,
            dst_id=incoming.dst_id,
            props={**dict(existing.props), **dict(incoming.props)},
            valid_from=cls._earliest(existing.valid_from, incoming.valid_from),
            valid_to=incoming.valid_to,
            confidence=incoming.confidence,
            evidence_ids=cls._merge_evidence(existing.evidence_ids, incoming.evidence_ids),
            source=incoming.source,
        )

    def _fetch_existing_node(self, session: Any, node: GraphNode) -> GraphNode | None:
        rows = self._result_rows(self._execute(session, self._fetch_node_stmt(node)))
        if not rows:
            return None
        value = _row_get(rows[0], "props", "properties", "v")
        if value is None:
            return None
        return self._build_node(value, self._coerce_label(node.label), node.node_id)

    def _find_edge_by_id(self, session: Any, edge_id: str) -> tuple[str, str, str, int, Any] | None:
        """按逻辑身份 ``edge_id`` 查物理边：返回 ``(src, dst, rel_type, rank, props)``。

        使用参数化 ``$eid``，避免把调用方字符串拼进语句。查不到返回 ``None``；查到
        多条物理边说明 ``edge_id`` 唯一性已被破坏，直接报冲突而不猜测。
        """

        statement = (
            "MATCH (s)-[e]->(d) WHERE e.edge_id == $eid "
            "RETURN src(e) AS src, dst(e) AS dst, type(e) AS rel_type, "
            "rank(e) AS rank, properties(e) AS props LIMIT 2"
        )
        rows = self._result_rows(self._execute(session, statement, parameters={"eid": edge_id}))
        if not rows:
            return None
        if len(rows) > 1:
            raise GraphStoreError(
                "NebulaGraph edge_id 冲突：同一 edge_id 命中多条物理边",
                detail={"edge_id": edge_id, "matches": len(rows)},
            )
        row = rows[0]
        src = _as_id(_row_get(row, "src", "src(e)"))
        dst = _as_id(_row_get(row, "dst", "dst(e)"))
        rel_raw = _to_plain(_row_get(row, "rel_type", "type", "type(e)"))
        rank = _parse_rank(_row_get(row, "rank", "rank(e)"))
        props = _to_plain(_row_get(row, "props", "properties", "properties(e)"))
        if not src or not dst or rel_raw is None or rank is None or not isinstance(props, Mapping):
            raise GraphStoreError(
                "NebulaGraph edge_id 查询结果不完整（缺少端点/类型/rank/属性）",
                detail={"edge_id": edge_id},
            )
        return src, dst, str(rel_raw), rank, props

    def _endpoint_ranks(
        self, session: Any, relation: RelationType, src_id: str, dst_id: str
    ) -> set[int]:
        """读取 ``(src, type, dst)`` 上已占用的物理 rank 集合（时序边碰撞检测）。"""

        statement = (
            f"MATCH (s)-[e:{relation.value}]->(d) "
            "WHERE id(s) == $src AND id(d) == $dst RETURN rank(e) AS rank"
        )
        rows = self._result_rows(
            self._execute(session, statement, parameters={"src": src_id, "dst": dst_id})
        )
        ranks: set[int] = set()
        for row in rows:
            rank = _parse_rank(_row_get(row, "rank", "rank(e)"))
            if rank is not None:
                ranks.add(rank)
        return ranks

    def _endpoint_max_rank(
        self, session: Any, relation: RelationType, src_id: str, dst_id: str
    ) -> int | None:
        """``MATCH`` 聚合读取 ``(src, type, dst)`` 上的最大物理 rank。"""

        statement = (
            f"MATCH (s)-[e:{relation.value}]->(d) "
            "WHERE id(s) == $src AND id(d) == $dst RETURN max(rank(e)) AS max_rank"
        )
        rows = self._result_rows(
            self._execute(session, statement, parameters={"src": src_id, "dst": dst_id})
        )
        if not rows:
            return None
        return _parse_rank(_row_get(rows[0], "max_rank", "max(rank(e))", "rank", "rank(e)"))

    def _allocate_edge_rank(self, session: Any, edge: GraphEdge, relation: RelationType) -> int:
        """为新边分配 rank：时序边用 ``valid_from`` 微秒，非时序边用最大 rank+1。

        时序边若初值与端点已有物理边相同，则递增重试，最多 16 次；仍冲突抛
        ``GraphStoreError``。非时序边通过 ``MATCH ... RETURN max(rank(e))`` 取
        ``最大 rank + 1``（从 1 起）。该分配是“查询后写入”，跨进程仍有竞争窗口
        （见模块 docstring）。
        """

        schema = GraphSchema.edges.get(relation)
        if schema is not None and schema.temporal:
            base = _to_timestamp(edge.valid_from)
            if base is None:
                raise ValidationError("时序边 valid_from 不能为空")
            occupied = self._endpoint_ranks(session, relation, edge.src_id, edge.dst_id)
            rank = base
            for _ in range(16):
                if rank not in occupied:
                    return rank
                rank += 1
            raise GraphStoreError(
                "NebulaGraph 无法为边分配唯一 rank（16 次递增仍冲突）",
                detail={"src": edge.src_id, "dst": edge.dst_id, "rel_type": relation.value,
                        "base_rank": base, "edge_id": edge.edge_id},
            )
        max_rank = self._endpoint_max_rank(session, relation, edge.src_id, edge.dst_id)
        return (max_rank if max_rank is not None else 0) + 1

    def _write_node_once(self, session: Any, node: GraphNode) -> GraphNode:
        existing = self._fetch_existing_node(session, node)
        merged = self._merge_nodes(existing, node) if existing is not None else node
        self._execute(session, self._upsert_node_stmt(merged))
        self._bump("writes")
        return merged

    def _write_edge_once(self, session: Any, edge: GraphEdge) -> GraphEdge:
        """读取-合并-写入一条边（非原子，幂等重放安全，见模块 docstring）。

        先按 ``edge_id`` 查现有物理边：同端点同类型 → 以原 rank 合并写回；异端点/
        异类型 → ``edge_id`` 冲突错误；未命中 → 分配新 rank 后写入。
        """

        relation = self._coerce_rel(edge.rel_type)
        found = self._find_edge_by_id(session, edge.edge_id)
        if found is not None:
            found_src, found_dst, found_rel_raw, found_rank, found_props = found
            try:
                found_rel = self._coerce_rel(found_rel_raw)
            except ValidationError as exc:
                raise GraphStoreError(
                    f"NebulaGraph edge_id 命中的关系类型非法: {found_rel_raw!r}",
                    detail={"edge_id": edge.edge_id},
                ) from exc
            if found_src != edge.src_id or found_dst != edge.dst_id or found_rel != relation:
                raise GraphStoreError(
                    "NebulaGraph edge_id 冲突：同一 edge_id 指向不同端点或关系类型",
                    detail={
                        "edge_id": edge.edge_id,
                        "existing": {"src": found_src, "dst": found_dst, "rel_type": found_rel.value},
                        "incoming": {"src": edge.src_id, "dst": edge.dst_id, "rel_type": relation.value},
                    },
                )
            existing = self._build_edge(
                found_props,
                relation,
                self._coerce_label(edge.src_label),
                self._coerce_label(edge.dst_label),
                found_src,
                found_dst,
                found_rank,
            )
            merged = self._merge_edges(existing, edge)
            self._execute(session, self._upsert_edge_stmt(merged, found_rank))
            self._bump("writes")
            return merged
        rank = self._allocate_edge_rank(session, edge, relation)
        self._execute(session, self._upsert_edge_stmt(edge, rank))
        self._bump("writes")
        return edge

    # -- 写入 -------------------------------------------------------------------------
    def upsert_node(self, node: GraphNode) -> GraphNode:
        self._validate_node(node)
        self._lazy_ensure()
        with self._session_scope() as session:
            return self._write_node_once(session, node)

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        self._validate_edge(edge)
        self._lazy_ensure()
        with self._session_scope() as session:
            return self._write_edge_once(session, edge)

    def upsert_many(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> int:
        """逐条写入节点与边，返回提交条目数（``len(nodes) + len(edges)``）。

        graphd 单条请求只接受一条语句，因此**一条 UPSERT 一次 execute 调用**，不拼接
        分号。每条写前先 FETCH 现有值做 memory 语义合并。**不提供跨条目原子性**：第
        N 条失败时前 N-1 条已生效，异常带出已提交条数。5000 TPS 边更新需真实集群
        验收（多条 UPSERT 的吞吐上限受 graphd RTT 限制）。
        """

        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValidationError("upsert_many 的 nodes/edges 必须是列表")
        for node in nodes:
            self._validate_node(node)
        for edge in edges:
            self._validate_edge(edge)
        if not nodes and not edges:
            return 0
        self._lazy_ensure()
        written = 0
        with self._session_scope() as session:
            for node in nodes:
                try:
                    self._write_node_once(session, node)
                except CampusAegisError as exc:
                    raise self._batch_write_error(exc, written) from exc
                written += 1
            for edge in edges:
                try:
                    self._write_edge_once(session, edge)
                except CampusAegisError as exc:
                    raise self._batch_write_error(exc, written) from exc
                written += 1
        return written

    @staticmethod
    def _batch_write_error(exc: CampusAegisError, written: int) -> CampusAegisError:
        """给批量写入异常附加已提交条数，尽量保留原异常类型。"""

        detail = dict(exc.detail)
        detail.update({"written": written, "committed": written})
        if isinstance(exc, GraphStoreError):
            return GraphStoreError(
                f"NebulaGraph 批量写入失败：已提交 {written} 条；"
                "graphd 单语句限制要求逐条执行，不提供跨条目原子性",
                detail=detail,
            )
        message = f"{exc.message}（批量写入已提交 {written} 条）"
        try:
            return type(exc)(message, detail=detail)
        except TypeError:  # pragma: no cover - 异常子类签名不兼容时退回基类
            return CampusAegisError(message, detail=detail)

    def close_active_edge(
        self, rel_type: RelationType, src_id: str, dst_label: NodeLabel, at: datetime | None = None
    ) -> int:
        """关闭 ``src_id`` 上指向 ``dst_label`` 的仍有效时序边，返回关闭条数。

        标签核实规则：行内标签、单目标 Schema 或批量 ``labels(v)`` 查询任一能证实
        目标标签才关闭；**标签还原失败/缺失一律跳过**，不回退放行。rank 解析失败同样
        跳过并计入 ``stats()["close_rank_skipped"]``；标签跳过计入
        ``stats()["close_label_skipped"]``。返回计数只含已核实标签且 rank 合法的边。
        """

        relation = self._coerce_rel(rel_type)
        destination = self._coerce_label(dst_label)
        self._require_id(src_id, "src_id")
        if at is not None and not isinstance(at, datetime):
            raise ValidationError("at 必须是 datetime 或 None")
        moment = at or utcnow()
        self._lazy_ensure()
        schema = GraphSchema.edges[relation]
        with self._session_scope() as session:
            statement = (
                f"GO FROM {_quote(src_id)} OVER {relation.value} "
                "YIELD src(edge) AS src, dst(edge) AS dst, type(edge) AS rel_type, "
                "rank(edge) AS rank, properties(edge) AS props"
            )
            rows = self._result_rows(self._execute(session, statement))
            candidates: list[tuple[str, int]] = []
            unresolved: list[tuple[str, int]] = []
            for row in rows:
                props = _to_plain(_row_get(row, "props", "properties", "properties(edge)")) or {}
                if not isinstance(props, Mapping):
                    continue
                if _to_plain(props.get("valid_to")) not in (None, ""):
                    continue
                dst_id = _as_id(_row_get(row, "dst", "dst_id", "dst(edge)"))
                if not dst_id:
                    continue
                rank = _parse_rank(_row_get(row, "rank", "rank(edge)"))
                if rank is None:
                    self._bump("close_rank_skipped")
                    continue
                row_labels = self._row_labels(row, "dst")
                if row_labels is not None:
                    if destination.value in row_labels:
                        candidates.append((dst_id, rank))
                    else:
                        self._bump("close_label_skipped")
                    continue
                if len(schema.dst_labels) == 1:
                    # Schema 唯一目标标签可视为已核实。
                    if schema.dst_labels[0] == destination:
                        candidates.append((dst_id, rank))
                    else:
                        self._bump("close_label_skipped")
                    continue
                unresolved.append((dst_id, rank))
            if unresolved:
                label_map = self._lookup_labels(session, [dst_id for dst_id, _ in unresolved])
                for dst_id, rank in unresolved:
                    labels = label_map.get(dst_id)
                    if labels and destination in labels:
                        candidates.append((dst_id, rank))
                    else:
                        self._bump("close_label_skipped")
            closed = 0
            for dst_id, rank in candidates:
                update = (
                    f"UPDATE EDGE ON {relation.value} {_quote(src_id)} -> {_quote(dst_id)} @{rank} "
                    f"SET valid_to = {_timestamp_literal(moment)}"
                )
                self._execute(session, update)
                closed += 1
        return closed

    @staticmethod
    def _row_labels(row: Mapping[str, Any], prefix: str) -> list[str] | None:
        value = _row_get(row, f"{prefix}_labels", f"{prefix}_tags")
        if value is None:
            return None
        plain = _to_plain(value)
        if isinstance(plain, str):
            return [plain]
        if isinstance(plain, Mapping):
            return [str(item) for item in plain]
        if isinstance(plain, (list, tuple, set, frozenset)):
            return [str(item) for item in plain]
        return None

    def _lookup_labels(self, session: Any, node_ids: list[str]) -> dict[str, list[NodeLabel]]:
        """一次查询还原若干 vid 的标签（仅在多候选端点时使用）。"""

        unique = sorted({node_id for node_id in node_ids if node_id})
        if not unique:
            return {}
        statement = (
            "MATCH (v) WHERE id(v) IN ["
            + ", ".join(_quote(node_id) for node_id in unique)
            + "] RETURN id(v) AS vid, labels(v) AS labels"
        )
        try:
            rows = self._result_rows(self._execute(session, statement))
        except GraphStoreError:
            logger.warning("NebulaGraph 端点标签还原失败；调用方将跳过无法核实的边", exc_info=True)
            return {}
        result: dict[str, list[NodeLabel]] = {}
        for row in rows:
            vid = _as_id(_row_get(row, "vid", "id", "id(v)"))
            if not vid:
                continue
            plain = _to_plain(_row_get(row, "labels", "tags", "labels(v)"))
            if isinstance(plain, str):
                plain = [plain]
            labels: list[NodeLabel] = []
            if isinstance(plain, (list, tuple, set, frozenset)):
                for item in plain:
                    try:
                        labels.append(NodeLabel(str(item)))
                    except ValueError:
                        continue
            result[vid] = labels
        return result

    # -- 读取：节点 -------------------------------------------------------------------
    @staticmethod
    def _decode_json_object(raw: Any, field: str) -> dict[str, Any]:
        plain = _to_plain(raw)
        if plain is None or plain == "":
            return {}
        if isinstance(plain, Mapping):
            return dict(plain)
        if isinstance(plain, str):
            try:
                decoded = json.loads(plain)
            except ValueError as exc:
                raise GraphStoreError(f"NebulaGraph {field} JSON 解析失败") from exc
            if not isinstance(decoded, dict):
                raise GraphStoreError(f"NebulaGraph {field} 必须是 JSON 对象")
            return decoded
        raise GraphStoreError(f"NebulaGraph {field} 类型非法: {type(plain).__name__}")

    @staticmethod
    def _decode_json_list(raw: Any, field: str) -> list[str]:
        plain = _to_plain(raw)
        if plain is None or plain == "":
            return []
        if isinstance(plain, str):
            try:
                decoded = json.loads(plain)
            except ValueError as exc:
                raise GraphStoreError(f"NebulaGraph {field} JSON 解析失败") from exc
            if not isinstance(decoded, list):
                raise GraphStoreError(f"NebulaGraph {field} 必须是 JSON 数组")
            return [str(item) for item in decoded]
        if isinstance(plain, (list, tuple)):
            return [str(item) for item in plain]
        raise GraphStoreError(f"NebulaGraph {field} 类型非法: {type(plain).__name__}")

    def _build_node(self, props_map: Any, label: NodeLabel, fallback_id: str | None) -> GraphNode:
        props_map = _to_plain(props_map)
        if not isinstance(props_map, Mapping):
            raise GraphStoreError("NebulaGraph 节点属性不是映射")
        node_id = _as_id(props_map.get("id")) or fallback_id
        if not node_id:
            raise GraphStoreError("NebulaGraph 节点缺少 id")
        user_props = self._decode_json_object(props_map.get("props"), "node.props")
        evidence = self._decode_json_list(props_map.get("evidence_ids"), "node.evidence_ids")
        valid_from = _from_timestamp(_to_plain(props_map.get("valid_from"))) or utcnow()
        valid_to = _from_timestamp(_to_plain(props_map.get("valid_to")))
        confidence_raw = _to_plain(props_map.get("confidence"))
        source = props_map.get("source")
        source_text = "unknown" if source is None else str(_to_plain(source))
        try:
            confidence = 1.0 if confidence_raw is None else float(confidence_raw)
            return GraphNode(
                node_id=node_id,
                label=label,
                props=user_props,
                valid_from=valid_from,
                valid_to=valid_to,
                confidence=confidence,
                evidence_ids=evidence,
                source=source_text,
            )
        except (TypeError, ValueError, PydanticValidationError) as exc:
            raise GraphStoreError("NebulaGraph 节点数据不符合模型约束") from exc

    def _node_from_value(
        self, value: Any, fallback_label: NodeLabel | None = None, fallback_id: str | None = None
    ) -> GraphNode | None:
        if value is None:
            return None
        if _is_value_wrapper(value):
            if value.is_null():
                return None
            if value.is_vertex():
                value = value.as_node()
            elif value.is_map():
                value = value.as_map()
        if _is_vertex(value):
            vid = _as_id(value.get_id())
            tags = [str(tag) for tag in value.tags()]
            tag = None
            if fallback_label is not None and fallback_label.value in tags:
                tag = fallback_label.value
            elif tags:
                # 共享 space 中顶点可能同时带平台标签与外来标签：优先平台标签。
                for candidate in tags:
                    try:
                        self._coerce_label(candidate)
                    except ValidationError:
                        continue
                    tag = candidate
                    break
                if tag is None:
                    tag = tags[0]  # 全部为外来标签，交给 _coerce_label 拒绝
            if tag is None:
                raise GraphStoreError("NebulaGraph 顶点缺少 Tag")
            label = self._coerce_label(tag)
            props_map = dict(value.properties(tag))
            return self._build_node(props_map, label, vid or fallback_id)
        if isinstance(value, Mapping):
            if _looks_like_vertex(value):
                raw_labels = value.get("labels") or value.get("tags") or value.get("label")
                label = self._label_from_value(raw_labels, fallback_label)
                props_map = value.get("properties") or value.get("props") or {}
                vid = _as_id(value.get("id") or value.get("vid") or value.get("node_id"))
                return self._build_node(props_map, label, vid or fallback_id)
            if fallback_label is None:
                raise GraphStoreError("NebulaGraph 节点返回值缺少标签")
            return self._build_node(value, fallback_label, fallback_id)
        raise GraphStoreError(f"NebulaGraph 节点返回值类型非法: {type(value).__name__}")

    def _label_from_value(self, raw_labels: Any, fallback_label: NodeLabel | None = None) -> NodeLabel:
        labels: list[str] = []
        if isinstance(raw_labels, str):
            labels = [raw_labels]
        elif isinstance(raw_labels, (Mapping, list, tuple, set, frozenset)):
            labels = [str(item) for item in raw_labels]
        if fallback_label is not None and fallback_label.value in labels:
            return fallback_label
        for item in labels:
            try:
                return NodeLabel(item)
            except ValueError:
                continue
        if fallback_label is not None:
            return fallback_label
        raise GraphStoreError("NebulaGraph 节点返回值缺少合法标签")

    def get_node(self, label: NodeLabel, node_id: str) -> GraphNode | None:
        node_label = self._coerce_label(label)
        self._require_id(node_id, "node_id")
        self._lazy_ensure()
        statement = (
            f"FETCH PROP ON {node_label.value} {_quote(node_id)} YIELD properties(vertex) AS props"
        )
        with self._session_scope() as session:
            rows = self._result_rows(self._execute(session, statement))
        if not rows:
            return None
        row = rows[0]
        for key in ("node", "v", "vertex", "v(node)"):
            if key in row:
                return self._node_from_value(row[key], node_label, node_id)
        if _looks_like_vertex(row):
            return self._node_from_value(row, node_label, node_id)
        value = _row_get(row, "props", "properties")
        if _looks_like_vertex(value):
            return self._node_from_value(value, node_label, node_id)
        if value is None:
            return None
        return self._build_node(value, node_label, node_id)

    @staticmethod
    def _has_platform_tag(tags: list[str]) -> bool:
        """标签列表中是否至少有一个平台 ``NodeLabel``。"""

        for tag in tags:
            try:
                NodeLabel(tag)
            except ValueError:
                continue
            return True
        return False

    def find_nodes(self, label: NodeLabel | None = None, **props: Any) -> list[GraphNode]:
        """按标签 + 用户属性查找节点，语义与 memory 后端完全一致。

        只匹配 ``node.props``：``node_id/label/confidence/source/valid_*`` 等元数据
        不参与 props 匹配（即使调用方传入同名键，也只在 props 字典里查）。用户属性
        序列化为 JSON 字符串无法下推为 ``v.<prop>``，因此先按标签扫描、再在 Python
        侧精确匹配；``datetime`` 与 ISO 字符串按微秒截断后比较。
        """

        node_label = self._coerce_label(label) if label is not None else None
        for key in props:
            if not isinstance(key, str) or not _IDENTIFIER.fullmatch(key):
                raise ValidationError(f"非法属性名: {key!r}")
        self._lazy_ensure()
        statement = f"MATCH (v:{node_label.value})" if node_label is not None else "MATCH (v)"
        statement += " RETURN v AS node"
        with self._session_scope() as session:
            rows = self._result_rows(self._execute(session, statement))
        nodes: list[GraphNode] = []
        for row in rows:
            value = _row_get(row, "node", "v", "vertex", "v(node)")
            if value is None:
                value = row if _looks_like_vertex(row) else self._row_first(row)
            tags = _raw_tags(value)
            if tags is not None and not self._has_platform_tag(tags):
                # 共享 space 中的外来标签：跳过并计数，不抛 ValidationError。
                self._bump("foreign_skipped")
                continue
            node = self._node_from_value(value, node_label, None)
            if node is None:
                continue
            if node_label is not None and node.label is not node_label:
                self._bump("foreign_skipped")
                continue
            nodes.append(node)
        return [node for node in nodes if self._matches_props(node, props)]

    @staticmethod
    def _matches_props(node: GraphNode, props: Mapping[str, Any]) -> bool:
        return all(
            NebulaGraphStore._prop_equal(node.props.get(key), value) for key, value in props.items()
        )

    @staticmethod
    def _prop_equal(actual: Any, expected: Any) -> bool:
        """属性相等；datetime 与 ISO 字符串统一到 UTC 微秒精度后比较。"""

        if isinstance(actual, datetime) or isinstance(expected, datetime):
            left = _coerce_datetime(actual)
            right = _coerce_datetime(expected)
            return left is not None and right is not None and left == right
        return actual == expected

    # -- 读取：邻接 / 子图 ------------------------------------------------------------
    def neighbors(
        self,
        node_id: str,
        *,
        rel_types: list[RelationType] | None = None,
        direction: str = "both",
        limit: int = 100,
    ) -> list[GraphEdge]:
        self._require_id(node_id, "node_id")
        if direction not in {"in", "out", "both"}:
            raise ValidationError(f"非法方向: {direction}")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise ValidationError("limit 必须是非负整数")
        relations = list(GraphSchema.edges) if not rel_types else [self._coerce_rel(rel) for rel in rel_types]
        if limit == 0:
            return []
        self._lazy_ensure()
        over = ", ".join(relation.value for relation in relations)
        # nGQL 的双向关键字是 BIDIRECT（不是 BOTH）。
        direction_clause = {"out": "", "in": "REVERSELY", "both": "BIDIRECT"}[direction]
        statement = (
            f"GO FROM {_quote(node_id)} OVER {over}"
            f"{'' if not direction_clause else ' ' + direction_clause} "
            "YIELD src(edge) AS src, dst(edge) AS dst, type(edge) AS rel_type, "
            f"rank(edge) AS rank, properties(edge) AS props | LIMIT {limit}"
        )
        with self._session_scope() as session:
            rows = self._result_rows(self._execute(session, statement))
            return self._edges_from_rows(session, rows)

    def _edges_from_rows(self, session: Any, rows: list[dict[str, Any]]) -> list[GraphEdge]:
        parsed: list[tuple[RelationType, str, str, Any, Mapping[str, Any], list[str] | None, list[str] | None]] = []
        label_map: dict[str, list[NodeLabel]] = {}
        ambiguous: set[str] = set()
        for row in rows:
            rel_raw = _to_plain(_row_get(row, "rel_type", "type", "edge_type", "rel", "type(edge)"))
            if rel_raw is None:
                continue
            try:
                relation = self._coerce_rel(rel_raw)
            except ValidationError as exc:
                raise GraphStoreError(f"NebulaGraph 返回未定义的关系类型: {rel_raw!r}") from exc
            src_id = _as_id(_row_get(row, "src", "src_id", "src(edge)"))
            dst_id = _as_id(_row_get(row, "dst", "dst_id", "dst(edge)"))
            if not src_id or not dst_id:
                continue
            rank = _to_plain(_row_get(row, "rank", "rank(edge)"))
            props = _to_plain(_row_get(row, "props", "properties", "properties(edge)")) or {}
            if not isinstance(props, Mapping):
                props = {}
            src_labels = self._row_labels(row, "src")
            dst_labels = self._row_labels(row, "dst")
            schema = GraphSchema.edges[relation]
            if src_labels is None and len(schema.src_labels) > 1:
                ambiguous.add(src_id)
            if dst_labels is None and len(schema.dst_labels) > 1:
                ambiguous.add(dst_id)
            parsed.append((relation, src_id, dst_id, rank, props, src_labels, dst_labels))
        if ambiguous:
            label_map = self._lookup_labels(session, sorted(ambiguous))
        edges: list[GraphEdge] = []
        seen: set[str] = set()
        for relation, src_id, dst_id, rank, props, src_labels, dst_labels in parsed:
            schema = GraphSchema.edges[relation]
            src_label = self._resolve_label(schema.src_labels, src_id, src_labels, label_map)
            dst_label = self._resolve_label(schema.dst_labels, dst_id, dst_labels, label_map)
            edge = self._build_edge(props, relation, src_label, dst_label, src_id, dst_id, rank)
            if edge.edge_id in seen:  # BIDIRECT 方向的自环边可能被 GO 返回两次
                continue
            seen.add(edge.edge_id)
            edges.append(edge)
        return edges

    @staticmethod
    def _resolve_label(
        candidates: list[NodeLabel],
        node_id: str,
        row_labels: list[str] | None,
        label_map: Mapping[str, list[NodeLabel]],
    ) -> NodeLabel:
        if row_labels:
            for candidate in candidates:
                if candidate.value in row_labels:
                    return candidate
        for candidate in label_map.get(node_id, []):
            if candidate in candidates:
                return candidate
        return candidates[0]

    def _build_edge(
        self,
        props_map: Any,
        relation: RelationType,
        src_label: NodeLabel,
        dst_label: NodeLabel,
        src_id: str,
        dst_id: str,
        rank: Any,
    ) -> GraphEdge:
        props_map = _to_plain(props_map)
        if not isinstance(props_map, Mapping):
            props_map = {}
        user_props = self._decode_json_object(props_map.get("props"), "edge.props")
        evidence = self._decode_json_list(props_map.get("evidence_ids"), "edge.evidence_ids")
        edge_id_raw = _to_plain(props_map.get("edge_id"))
        edge_id = str(edge_id_raw) if edge_id_raw not in (None, "") else f"{src_id}->{dst_id}:{relation.value}@{rank or 0}"
        valid_from = _from_timestamp(_to_plain(props_map.get("valid_from"))) or utcnow()
        valid_to = _from_timestamp(_to_plain(props_map.get("valid_to")))
        confidence_raw = _to_plain(props_map.get("confidence"))
        source_raw = props_map.get("source")
        source = "unknown" if source_raw is None else str(_to_plain(source_raw))
        try:
            confidence = 1.0 if confidence_raw is None else float(confidence_raw)
            return GraphEdge(
                edge_id=edge_id,
                rel_type=relation,
                src_label=src_label,
                src_id=src_id,
                dst_label=dst_label,
                dst_id=dst_id,
                props=user_props,
                valid_from=valid_from,
                valid_to=valid_to,
                confidence=confidence,
                evidence_ids=evidence,
                source=source,
            )
        except (TypeError, ValueError, PydanticValidationError) as exc:
            raise GraphStoreError("NebulaGraph 边数据不符合模型约束") from exc

    @staticmethod
    def _path_parts(value: Any) -> tuple[list[Any], list[Any]]:
        if value is None:
            return [], []
        if _is_value_wrapper(value):
            if value.is_null():
                return [], []
            if value.is_path():
                value = value.as_path()
            elif value.is_vertex():
                return [value.as_node()], []
            elif value.is_edge():
                return [], [value.as_relationship()]
            elif value.is_map():
                value = value.as_map()
        if _is_path(value):
            return list(value.nodes()), list(value.relationships())
        if isinstance(value, Mapping):
            nodes = value.get("nodes") or value.get("vertices") or []
            relationships = value.get("relationships") or value.get("edges") or []
            return list(nodes), list(relationships)
        if isinstance(value, (list, tuple)):
            return list(value), []
        return [], []

    def subgraph(self, root_id: str, hops: int = 2, *, labels: list[NodeLabel] | None = None) -> SubGraph:
        """N 跳子图；只记录实测 ``query_ms``，不宣称任何性能预算已达成。"""

        self._require_id(root_id, "root_id")
        if not isinstance(hops, int) or isinstance(hops, bool) or hops < 0:
            raise ValidationError("hops 必须是非负整数")
        if hops > MAX_SUBGRAPH_HOPS:
            raise ValidationError(
                f"hops 不得超过 {MAX_SUBGRAPH_HOPS}",
                detail={"hops": hops, "max_hops": MAX_SUBGRAPH_HOPS},
            )
        allowed = None if labels is None else [self._coerce_label(label) for label in labels]
        self._lazy_ensure()
        started = utcnow()
        started_perf = time.perf_counter()
        with self._session_scope() as session:
            if hops == 0:
                statement = f"MATCH (root) WHERE id(root) == {_quote(root_id)} RETURN root AS node"
                rows = self._result_rows(self._execute(session, statement))
                nodes = self._nodes_from_rows(rows)
                edges: list[GraphEdge] = []
            else:
                statement = (
                    f"MATCH p=(root)-[e*1..{hops}]-() WHERE id(root) == {_quote(root_id)} RETURN p AS path"
                )
                rows = self._result_rows(self._execute(session, statement))
                nodes, edges = self._collect_subgraph(session, rows)
                if not rows:
                    root_rows = self._result_rows(
                        self._execute(
                            session,
                            f"MATCH (root) WHERE id(root) == {_quote(root_id)} RETURN root AS node",
                        )
                    )
                    # 根节点不存在时返回空子图（与 memory 后端一致），但仍记录实测 query_ms。
                    nodes = self._nodes_from_rows(root_rows)
                    edges = []
        if allowed is not None:
            nodes = [node for node in nodes if node.label in allowed]
        node_ids = {node.node_id for node in nodes}
        edges = [edge for edge in edges if edge.src_id in node_ids and edge.dst_id in node_ids]
        query_ms = round((time.perf_counter() - started_perf) * 1000.0, 3)
        return SubGraph(
            root_id=root_id,
            hops=hops,
            nodes=nodes,
            edges=edges,
            extracted_at=started,
            query_ms=query_ms,
        )

    def _nodes_from_rows(self, rows: list[dict[str, Any]]) -> list[GraphNode]:
        nodes: list[GraphNode] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            value = _row_get(row, "node", "v", "vertex", "root", "v(node)")
            if value is None:
                value = row if _looks_like_vertex(row) else self._row_first(row)
            node = self._node_from_value(value)
            if node is None:
                continue
            key = (node.label.value, node.node_id)
            if key not in seen:
                seen.add(key)
                nodes.append(node)
        return nodes

    def _collect_subgraph(
        self, session: Any, rows: list[dict[str, Any]]
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        nodes: dict[tuple[str, str], GraphNode] = {}
        labels_by_id: dict[str, list[NodeLabel]] = defaultdict(list)
        pending_edges: list[Any] = []
        for row in rows:
            path_value = _row_get(row, "path", "p", "p(path)")
            if path_value is None:
                path_value = self._row_first(row)
            node_values, edge_values = self._path_parts(path_value)
            for raw_node in node_values:
                node = self._node_from_value(raw_node)
                if node is None:
                    continue
                key = (node.label.value, node.node_id)
                if key not in nodes:
                    nodes[key] = node
                if node.label not in labels_by_id[node.node_id]:
                    labels_by_id[node.node_id].append(node.label)
            pending_edges.extend(edge_values)
        edges: dict[str, GraphEdge] = {}
        for raw_edge in pending_edges:
            edge = self._edge_from_value(raw_edge, labels_by_id)
            if edge is not None and edge.edge_id not in edges:
                edges[edge.edge_id] = edge
        return list(nodes.values()), list(edges.values())

    def _edge_from_value(
        self, value: Any, labels_by_id: Mapping[str, list[NodeLabel]] | None = None
    ) -> GraphEdge | None:
        labels_by_id = labels_by_id or {}
        if value is None:
            return None
        if _is_value_wrapper(value):
            if value.is_null():
                return None
            if value.is_edge():
                value = value.as_relationship()
            elif value.is_map():
                value = value.as_map()
        if _is_relationship(value):
            relation = self._coerce_rel(value.edge_name())
            src_id = _as_id(value.start_vertex_id())
            dst_id = _as_id(value.end_vertex_id())
            if not src_id or not dst_id:
                return None
            props_map = dict(value.properties())
            schema = GraphSchema.edges[relation]
            src_label = self._resolve_label(schema.src_labels, src_id, None, labels_by_id)
            dst_label = self._resolve_label(schema.dst_labels, dst_id, None, labels_by_id)
            return self._build_edge(props_map, relation, src_label, dst_label, src_id, dst_id, value.ranking())
        if isinstance(value, Mapping):
            rel_raw = value.get("rel_type") or value.get("type") or value.get("edge_name")
            if rel_raw is None:
                return None
            relation = self._coerce_rel(rel_raw)
            src_id = _as_id(value.get("src") or value.get("src_id") or value.get("start"))
            dst_id = _as_id(value.get("dst") or value.get("dst_id") or value.get("end"))
            if not src_id or not dst_id:
                return None
            props_map = value.get("properties") or value.get("props") or {}
            schema = GraphSchema.edges[relation]
            raw_src_labels = value.get("src_labels") or value.get("src_tags")
            raw_dst_labels = value.get("dst_labels") or value.get("dst_tags")
            src_label = (
                self._resolve_label(schema.src_labels, src_id, [str(item) for item in raw_src_labels], labels_by_id)
                if isinstance(raw_src_labels, (list, tuple, set, frozenset))
                else self._resolve_label(schema.src_labels, src_id, None, labels_by_id)
            )
            dst_label = (
                self._resolve_label(schema.dst_labels, dst_id, [str(item) for item in raw_dst_labels], labels_by_id)
                if isinstance(raw_dst_labels, (list, tuple, set, frozenset))
                else self._resolve_label(schema.dst_labels, dst_id, None, labels_by_id)
            )
            return self._build_edge(
                props_map, relation, src_label, dst_label, src_id, dst_id, value.get("rank")
            )
        return None

    # -- 只读 openCypher --------------------------------------------------------------
    def query(self, query: GraphQuery) -> list[dict[str, Any]]:
        if not isinstance(query, GraphQuery):
            raise ValidationError("query 必须是 GraphQuery")
        if query.read_only is not True:
            raise ValidationError("NebulaGraph 仅允许只读查询（read_only=True）")
        cypher = query.cypher
        if not isinstance(cypher, str) or not cypher.strip():
            raise ValidationError("cypher 必须是非空字符串")
        if not isinstance(query.timeout_ms, int) or isinstance(query.timeout_ms, bool) or query.timeout_ms <= 0:
            raise ValidationError("timeout_ms 必须是正整数")
        if not isinstance(query.max_rows, int) or isinstance(query.max_rows, bool) or query.max_rows <= 0:
            raise ValidationError("max_rows 必须是正整数")
        # 先用词法清洗剥离注释/单双引号字符串/反引号标识符，再在“骨架”上做语法
        # 守卫，避免字面量里的分号/关键字绕过检查，或把字面量中的词误判为写操作。
        cleaned = _clean_query(cypher).strip()
        if not cleaned:
            raise ValidationError("cypher 必须是非空字符串")
        # (a) 只允许单条语句：去掉一个尾部 ``;`` 后不得再出现分号。
        without_trailing = cleaned[:-1].rstrip() if cleaned.endswith(";") else cleaned
        if ";" in without_trailing:
            raise ValidationError("NebulaGraph 只读查询仅允许单条语句")
        # (b) 起始动词白名单。
        head = _START_VERB.match(without_trailing)
        verb = head.group(1).upper() if head else ""
        if verb not in _READ_START_VERBS:
            raise ValidationError(
                f"NebulaGraph 只读查询起始动词非法: {verb or '(空)'}",
                detail={"allowed": sorted(_READ_START_VERBS)},
            )
        # (c) 写操作关键字整词黑名单。
        match = _WRITE_KEYWORDS.search(without_trailing)
        if match:
            raise ValidationError(f"NebulaGraph 只读查询禁止写操作关键字: {match.group(0).upper()}")
        # (d) 用户不得自带 LIMIT/SKIP；行数硬上限由后端统一追加。
        if _LIMIT_OR_SKIP.search(without_trailing):
            raise ValidationError("NebulaGraph 只读查询不得包含 LIMIT/SKIP（后端统一追加硬上限）")
        statement = cypher.strip()
        if statement.endswith(";"):
            statement = statement[:-1].rstrip()
        # 换行追加，避免把 LIMIT 拼进行尾 ``//`` 注释里。
        statement = f"{statement}\nLIMIT {query.max_rows}"
        self._lazy_ensure()
        with self._session_scope() as session:
            result = self._execute(
                session,
                statement,
                timeout_ms=query.timeout_ms,
                parameters=query.parameters or None,
            )
            self._bump("queries")
            rows = self._result_rows(result)
        return [{str(key): _to_plain(value) for key, value in row.items()} for row in rows]

    # -- 统计与快照 -------------------------------------------------------------------
    @staticmethod
    def _count_from_rows(rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        row = rows[0]
        value = _row_get(row, "cnt", "count", "count(v)", "count(e)", "COUNT(*)")
        if value is None:
            value = NebulaGraphStore._row_first(row)
        plain = _to_plain(value)
        try:
            return int(plain)
        except (TypeError, ValueError) as exc:
            raise GraphStoreError(f"NebulaGraph count 结果非法: {plain!r}") from exc

    def node_count(self, label: NodeLabel | None = None) -> int:
        node_label = self._coerce_label(label) if label is not None else None
        self._lazy_ensure()
        pattern = f"MATCH (v:{node_label.value})" if node_label is not None else "MATCH (v)"
        with self._session_scope() as session:
            rows = self._result_rows(self._execute(session, f"{pattern} RETURN count(v) AS cnt"))
        return self._count_from_rows(rows)

    def edge_count(self, rel_type: RelationType | None = None) -> int:
        # 有向模式 ``-[e:TYPE]->`` 恰好遍历每条边一次；无向/双向遍历需用 BOTH/REVERSELY，
        # 否则同一无向边会被计算两次，因此这里固定使用有向模式。
        relation = self._coerce_rel(rel_type) if rel_type is not None else None
        self._lazy_ensure()
        pattern = (
            f"MATCH ()-[e:{relation.value}]->()" if relation is not None else "MATCH ()-[e]->()"
        )
        with self._session_scope() as session:
            rows = self._result_rows(self._execute(session, f"{pattern} RETURN count(e) AS cnt"))
        return self._count_from_rows(rows)

    def _batch_size(self, batch_size: Any) -> int:
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size <= 0:
            raise ValidationError("batch_size 必须是正整数")
        return batch_size

    def iter_nodes(
        self, label: NodeLabel | None = None, *, batch_size: int = DEFAULT_SNAPSHOT_BATCH_SIZE
    ) -> Iterator[list[GraphNode]]:
        """keyset 分页按批遍历节点（禁止 ``SKIP`` 分页，与 ABC 契约一致）。

        语句形态::

            MATCH (v) WHERE id(v) > $last RETURN v AS node
            ORDER BY id(v) LIMIT $batch

        - 每批 ``list[GraphNode]``，``1 <= len(batch) <= batch_size``，空批不 yield；
        - ``label=None`` 时只产出平台 ``NodeLabel`` 上的节点，共享 space 中的外来标签
          跳过并计入 ``stats()["foreign_skipped"]``（不抛 ``ValidationError``）；
        - 读取侧丢弃 ``node_id <= last`` 的乱序/重复行并计入
          ``stats()["out_of_order_dropped"]``，``last`` 只增不减；
        - 整页原始行为空 → 正常终止；非空但没有任何 id 越过 ``last``（全重复）→
          抛 :class:`GraphStoreError`，绝不静默死循环。
        """

        node_label = self._coerce_label(label) if label is not None else None
        size = self._batch_size(batch_size)
        self._lazy_ensure()
        pattern = f"MATCH (v:{node_label.value})" if node_label is not None else "MATCH (v)"
        statement = (
            f"{pattern} WHERE id(v) > $last RETURN v AS node ORDER BY id(v) LIMIT $batch"
        )
        last = ""
        while True:
            with self._session_scope() as session:
                rows = self._result_rows(
                    self._execute(session, statement, parameters={"last": last, "batch": size})
                )
            if not rows:
                return
            page_floor = last
            batch: list[GraphNode] = []
            for row in rows:
                value = _row_get(row, "node", "v", "vertex", "v(node)")
                if value is None:
                    value = row if _looks_like_vertex(row) else self._row_first(row)
                tags = _raw_tags(value)
                node: GraphNode | None
                if tags is not None and not self._has_platform_tag(tags):
                    self._bump("foreign_skipped")
                    node = None
                else:
                    node = self._node_from_value(value, node_label, None)
                    if node is not None and node_label is not None and node.label is not node_label:
                        self._bump("foreign_skipped")
                        node = None
                raw_id = node.node_id if node is not None else _raw_node_id(value)
                if raw_id is None:
                    continue
                if raw_id <= last:
                    self._bump("out_of_order_dropped")
                    continue
                last = raw_id  # 只前进，绝不回退
                if node is not None:
                    batch.append(node)
            if last <= page_floor:
                raise GraphStoreError(
                    "NebulaGraph iter_nodes keyset 分页未推进：整页均为重复/乱序数据"
                )
            # 即使驱动返回超过 LIMIT 的行，也保证每批不超过 batch_size。
            for start in range(0, len(batch), size):
                yield batch[start:start + size]
            if len(rows) < size:
                return

    def iter_edges(self, *, batch_size: int = DEFAULT_SNAPSHOT_BATCH_SIZE) -> Iterator[list[GraphEdge]]:
        """keyset 分页按批遍历边（禁止 ``SKIP`` 分页，与 ABC 契约一致）。

        边没有顶点式全局 ``id()``，这里以统一属性 ``edge_id`` 作为 keyset::

            MATCH ()-[e]->() WHERE e.edge_id > $last RETURN e AS edge
            ORDER BY e.edge_id LIMIT $batch

        - 每批 ``list[GraphEdge]``，``1 <= len(batch) <= batch_size``，空批不 yield；
        - 只产出平台 ``RelationType`` 的边，共享 space 中的外来边跳过并计入
          ``stats()["foreign_skipped"]``；
        - 同一个 ``edge_id`` 的多条物理行只取第一条并 ``warning``（计入
          ``stats()["duplicate_edges"]``）；
        - 乱序/已越界的行丢弃并计入 ``stats()["out_of_order_dropped"]``，``last``
          只增不减；整页原始行为空 → 正常终止，非空但全为重复 → 抛
          :class:`GraphStoreError`。
        """

        size = self._batch_size(batch_size)
        self._lazy_ensure()
        statement = (
            "MATCH ()-[e]->() WHERE e.edge_id > $last RETURN e AS edge "
            "ORDER BY e.edge_id LIMIT $batch"
        )
        last = ""
        seen: set[str] = set()
        while True:
            with self._session_scope() as session:
                rows = self._result_rows(
                    self._execute(session, statement, parameters={"last": last, "batch": size})
                )
            if not rows:
                return
            page_floor = last
            batch: list[GraphEdge] = []
            for row in rows:
                value = _row_get(row, "edge", "e", "e(edge)")
                if value is None:
                    value = row if _row_get(row, "rel_type", "type", "edge_name") else self._row_first(row)
                raw_type = _raw_edge_type(value)
                edge: GraphEdge | None
                if raw_type is not None:
                    try:
                        RelationType(raw_type)
                    except ValueError:
                        self._bump("foreign_skipped")
                        edge = None
                    else:
                        edge = self._edge_from_value(value)
                else:
                    edge = self._edge_from_value(value)
                if edge is not None and edge.edge_id in seen:
                    self._bump("duplicate_edges")
                    logger.warning(
                        "NebulaGraph iter_edges 跳过重复 edge_id 的物理行: %s", edge.edge_id
                    )
                    continue
                raw_id = edge.edge_id if edge is not None else _raw_edge_id(value)
                if raw_id is None:
                    continue
                if raw_id <= last:
                    self._bump("out_of_order_dropped")
                    continue
                last = raw_id  # 只前进，绝不回退
                if edge is None:
                    continue
                seen.add(edge.edge_id)
                batch.append(edge)
            if last <= page_floor:
                raise GraphStoreError(
                    "NebulaGraph iter_edges keyset 分页未推进：整页均为重复/乱序数据"
                )
            # 即使驱动返回超过 LIMIT 的行，也保证每批不超过 batch_size。
            for start in range(0, len(batch), size):
                yield batch[start:start + size]
            if len(rows) < size:
                return

    def snapshot(self) -> dict[str, Any]:
        """统计式每日快照；**不返回节点/边明细**，避免亿级图全量物化。

        返回 ``backend/node_count/edge_count/by_label/edge_by_type/full=False``。
        计数通过对每个 Schema 标签/关系发一条 ``count()`` 查询完成；需要明细导出时
        使用 :meth:`iter_nodes` / :meth:`iter_edges`。
        """

        self._lazy_ensure()
        by_label: dict[str, int] = {}
        by_type: dict[str, int] = {}
        node_total = 0
        edge_total = 0
        with self._session_scope() as session:
            for label in GraphSchema.nodes:
                count = self._count_from_rows(
                    self._result_rows(
                        self._execute(
                            session, f"MATCH (v:{label.value}) RETURN count(v) AS cnt"
                        )
                    )
                )
                node_total += count
                if count:
                    by_label[label.value] = count
            for rel_type in GraphSchema.edges:
                count = self._count_from_rows(
                    self._result_rows(
                        self._execute(
                            session, f"MATCH ()-[e:{rel_type.value}]->() RETURN count(e) AS cnt"
                        )
                    )
                )
                edge_total += count
                if count:
                    by_type[rel_type.value] = count
        return {
            "backend": self.backend,
            "node_count": node_total,
            "edge_count": edge_total,
            "by_label": dict(sorted(by_label.items())),
            "edge_by_type": dict(sorted(by_type.items())),
            "full": False,
        }

    # -- 生命周期 ---------------------------------------------------------------------
    def close(self) -> None:
        """关闭连接池：先执行关闭、成功后才置 None；失败保留引用并抛错。

        整个关闭过程持有实例锁，并发 ``_ensure_pool()`` 不会在关闭窗口内把新池
        误登记为可用。重复调用幂等。
        """

        with self._lock:
            pool = self._pool
            if pool is None:
                self._schema_ready = False
                return
            close = getattr(pool, "close", None)
            if not callable(close):
                self._pool = None
                self._schema_ready = False
                return
            try:
                close()
            except CampusAegisError:
                raise
            except Exception as exc:
                # 保留 self._pool 引用，便于调用方重试关闭。
                raise GraphStoreError("NebulaGraph 连接池关闭失败") from exc
            self._pool = None
            self._schema_ready = False
