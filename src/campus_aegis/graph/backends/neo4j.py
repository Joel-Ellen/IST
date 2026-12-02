"""Neo4j 图后端（D1 小规模可选，兼容 Cartography 生态，设计方案 §5.2.3）。

实现边界与设计选择：
- **惰性导入**：模块顶层不 import ``neo4j``；首次建连时才导入 ``GraphDatabase``。
  未安装驱动时抛 ``ConfigurationError("Neo4j backend requires the graph extra")``。
- **属性存储与合并**：``node.props`` / ``relationship.props`` 以原生 map 属性 ``props``
  写入，合并由服务端在**单条 Cypher 内原子完成**（``coalesce(n.props, {}) + $props``
  ／``coalesce(r.props, {}) + $props``；Cypher 的 map ``+`` 为逐键覆盖，无需 APOC）。
  读取端兼容历史版本写入的 JSON 字符串（``_decode_json_object``）。
  ``NodeSchema.key_props`` 中合法且可持久化的标量属性同时镜像到节点顶层
  （``n.<key>``），供 ``CREATE INDEX`` 使用；与元数据同名的 key_prop（如
  ``confidence``）不镜像。``find_nodes`` 的用户属性过滤在 Python 侧精确匹配
  （与 Nebula 后端一致）。
- **时序边**：关系类型 + ``edge_id`` 共同标识一条边。写入时先 ``MATCH`` 两端点，再
  ``MERGE (a)-[r:REL {edge_id: $eid}]->(b)`` 并分别用 ``ON CREATE`` / ``ON MATCH``
  写入属性；并发去重依赖 ``edge_id`` 关系唯一约束（Neo4j 5.7+）。不同 ``edge_id``
  的同类型关系天然并存，即历史边保留。
- **Schema 初始化**：``ensure_schema`` 创建 19 个节点 ``node_id`` 唯一约束、26 个关系
  ``edge_id`` 唯一约束与 ``key_props`` 索引，全部 ``IF NOT EXISTS``。关系唯一约束使用
  ``CREATE CONSTRAINT ... FOR ()-[r:TYPE]-() REQUIRE r.edge_id IS UNIQUE`` 语法，
  **要求 Neo4j 服务器 ≥ 5.7**。所有读写入口通过 ``_lazy_ensure`` 在首次执行前初始化。
- **节点/边恢复幂等（与 memory、Nebula 规范语义对齐）**：``ON CREATE`` 写入全部字段；
  ``ON MATCH`` 在服务端原子完成——``props`` **逐键覆盖**（``coalesce(...) + $props``）、
  ``evidence_ids`` **去重并集**（``已有 + [新证据中不在已有的项]``，已有在前）、
  ``confidence`` / ``source`` / ``valid_to`` 覆盖本次输入，**不写 ``valid_from``**
  （保留最早的生命周期起点）。全程单条 Cypher、无先读后写、无 APOC。
- **查询清洗**：``_clean_query`` 依次剥离块注释、行注释、单/双引号字符串（``''`` /
  ``""`` 为转义，不得提前结束）与反引号标识符（连续两个反引号为转义），未闭合的
  注释/引号一律 ``ValidationError``；随后再做单语句、起始动词白名单、写关键字黑名单
  与 ``LIMIT``/``SKIP`` 检查。
- **查询超时**：已核对已安装 neo4j 6.4.1 源码：``Driver.execute_query`` 接受
  ``neo4j.Query``，事务超时通过 ``Query(text, timeout=seconds)`` 传入（单位为秒，等价
  ``unit_of_work``），而不是 ``execute_query`` 的独立参数。
- **keyset 分页容错**：整页记录全部无法解码 → ``GraphStoreError``（绝不静默截断）；
  单行解码失败跳过并计入 ``stats()["decode_skipped"]``；同一 id 的重复行取首条。
- **批量写入**：``upsert_many`` 按 (标签) / (关系类型, 端点标签) 分组后使用 ``UNWIND``
  批量参数，``BATCH_SIZE`` 条/批；单批原子、跨批不保证原子。失败时抛
  ``GraphStoreError``，异常 ``detail`` 带已提交条数（``written``）。不宣称 5000 TPS
  ——吞吐需真实集群压测。
- **只读查询**：``query`` 仅路由到 READ；强制单语句、必须以 ``MATCH`` / ``OPTIONAL MATCH``
  起手，剥离字面量/注释后整词拒绝 ``MERGE|CREATE|DELETE|SET|REMOVE|DROP|DETACH|
  FOREACH|LOAD|UNWIND|CALL``；用户自带 ``LIMIT`` / ``SKIP`` 一律拒绝，后端统一追加
  ``LIMIT max_rows`` 作为硬上限；``timeout_ms`` 转为事务超时（秒）。
- 错误只抛 ``CampusAegisError`` 子类（``GraphStoreError`` / ``ConfigurationError`` /
  ``ValidationError``），保留原异常链；驱动生命周期与统计计数加锁。

与内存后端的已知语义差异（如实记录，不掩盖）：
- Neo4j 关系必须依附已存在的端点节点：``upsert_edge`` 在端点缺失时抛
  ``GraphStoreError``（内存后端允许悬空边）。
- ``props`` 的合并由 Neo4j 服务端在单条 Cypher 内完成（逐键覆盖），与 memory /
  Nebula 的规范合并语义一致；差异仅在旧数据兼容：历史行若仍是 JSON 字符串，
  读取端可解析，但再次写入时会被本次 map 覆盖。
- ``find_nodes`` / ``neighbors`` 未声明 ORDER BY，返回顺序由 Neo4j 决定（内存后端按插入序）。
- ``close_active_edge`` 的签名不含源标签；当关系的 Schema 仅有一个源标签时按其匹配，
  多源标签关系（如 ``TRIGGERS``）只按 ``node_id`` 匹配，目标标签按参数过滤。
- 非本平台 schema 的节点/关系（同一数据库中的外来数据）在读取时被跳过并记录警告；
  ``snapshot`` 只统计平台 Schema 的 19 个标签 / 26 个关系类型（``full=False``），
  外来标签/关系不计入 ``by_label`` / ``edge_by_type``。
"""

from __future__ import annotations

import inspect
import json
import re
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timezone
from typing import Any, ClassVar

from pydantic import ValidationError as PydanticValidationError

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import CampusAegisError, ConfigurationError, GraphStoreError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import parse_iso, utcnow
from campus_aegis.graph.schema import EDGE_SCHEMA, NODE_SCHEMA, GraphSchema
from campus_aegis.graph.store import MAX_SUBGRAPH_HOPS, GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType, SubGraph

logger = get_logger(__name__)

_DESIGN_REF = "§5.2.3（Neo4j 可选后端）"
_MISSING_EXTRA = "Neo4j backend requires the graph extra"

#: 写/过程关键字（整词匹配；``CALL {`` 子查询与过程调用一并拒绝）。
_FORBIDDEN_CLAUSE = re.compile(
    r"\b(?:MERGE|CREATE|DELETE|SET|REMOVE|DROP|DETACH|FOREACH|LOAD|UNWIND|CALL)\b",
    re.IGNORECASE,
)

#: 只读查询的起始子句白名单（清洗后、大小写不敏感）。
_START_CLAUSE = re.compile(r"^(?:MATCH|OPTIONAL\s+MATCH)\b", re.IGNORECASE)

#: 用户自带的行数控制子句；后端统一追加 ``LIMIT max_rows``，不接受调用方覆盖。
_LIMIT_OR_SKIP = re.compile(r"\b(?:LIMIT|SKIP)\b", re.IGNORECASE)

#: 合法的 Cypher 标识符（用于镜像 key_props 与建索引）。
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_METADATA_PROPS = frozenset({"node_id", "props", "valid_from", "valid_to", "confidence", "evidence_ids", "source"})
_TLS_URI_SCHEMES = frozenset({"bolt+s", "neo4j+s"})
_ALLOWED_URI_SCHEMES = frozenset({"bolt", "neo4j", "bolt+s", "neo4j+s", "bolt+ssc", "neo4j+ssc"})
_MISSING = object()


def _decode_json_object(value: Any, field: str = "props") -> dict[str, Any]:
    """解析对象属性，兼容历史版本写入的 JSON 字符串。

    新写入走原生 map 参数；旧行可能是 JSON 字符串。损坏的 JSON **不得**静默回退为
    空对象（否则会以空属性覆盖真实数据），统一抛 ``GraphStoreError``。
    """

    if isinstance(value, Mapping):
        return dict(value)
    if value is None or value == "":
        return {}
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except ValueError as exc:
            raise GraphStoreError(f"Neo4j {field} JSON 解析失败") from exc
        if not isinstance(decoded, dict):
            raise GraphStoreError(f"Neo4j {field} 必须是 JSON 对象")
        return decoded
    raise GraphStoreError(f"Neo4j {field} 类型非法: {type(value).__name__}")


def _mirror_value(value: Any) -> Any:
    """筛选可作为 Neo4j 顶层属性持久化的值（标量或同构标量数组）。"""

    if isinstance(value, (bool, str)):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    if isinstance(value, (list, tuple)) and value:
        items = list(value)
        if all(isinstance(item, str) for item in items):
            return items
        if all(isinstance(item, (int, float)) and not isinstance(item, bool) for item in items):
            return items
        if all(isinstance(item, bool) for item in items):
            return items
    return _MISSING


def _skip_quoted(
    text: str, index: int, quote: str, *, what: str, backslash_escape: bool = True
) -> int:
    """跳过以 ``quote`` 开始的字符串/标识符，返回结束引号之后的下标。

    Cypher 中两个连续的同种引号表示一个转义引号字符（单引号、双引号、反引号
    均如此），不得把它当作字符串结束。字符串还接受反斜杠转义；反引号标识符
    只认双反引号转义（反斜杠在符号名内是普通字符，若把它当转义会漏看真实的
    结束反引号并放行其后的写语句）。未闭合直接 ``ValidationError``（拒绝而非猜测）。
    """

    length = len(text)
    index += 1
    while index < length:
        char = text[index]
        if backslash_escape and char == "\\":
            index += 2
            continue
        if char == quote:
            if index + 1 < length and text[index + 1] == quote:
                index += 2
                continue
            return index + 1
        index += 1
    raise ValidationError(f"Neo4j 只读查询存在未闭合的{what}")


def _clean_query(text: str) -> str:
    """剥离注释、字符串字面量与反引号标识符，供只读护栏判定。

    处理顺序固定为：块注释 ``/*...*/`` → 行注释 ``//...`` → 单引号字符串 →
    双引号字符串 → 反引号标识符。扫描为单遍状态机：引号内的 ``//`` / ``/*``
    不会被误当注释，注释内的引号也不会吞掉后续语句（任一种顺序错误都会造成
    误报或绕过）。字符串内的 ``''`` / ``""`` 是转义引号，反引号标识符内的
    两个反引号同理，均不得提前结束。未闭合的注释/引号一律 ``ValidationError``。
    """

    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        following = text[index + 1] if index + 1 < length else ""
        if char == "/" and following == "*":
            end = text.find("*/", index + 2)
            if end < 0:
                raise ValidationError("Neo4j 只读查询存在未闭合的块注释")
            index = end + 2
            out.append(" ")
            continue
        if char == "/" and following == "/":
            newline = text.find("\n", index + 2)
            index = length if newline < 0 else newline
            out.append(" ")
            continue
        if char in {"'", '"'}:
            index = _skip_quoted(text, index, char, what="字符串")
            out.append(" '' ")
            continue
        if char == "`":
            index = _skip_quoted(
                text, index, "`", what="反引号标识符", backslash_escape=False
            )
            out.append(" `` ")
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _require_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Neo4j 图存储参数 {name} 必须是非空字符串")
    return value


def _require_node_label(value: Any, name: str = "label") -> NodeLabel:
    if isinstance(value, NodeLabel):
        return value
    if isinstance(value, str):
        try:
            return NodeLabel(value)
        except ValueError:
            pass
    raise ValidationError(f"Neo4j 图存储参数 {name} 必须是合法 NodeLabel: {value!r}")


def _require_rel_type(value: Any, name: str = "rel_type") -> RelationType:
    if isinstance(value, RelationType):
        return value
    if isinstance(value, str):
        try:
            return RelationType(value)
        except ValueError:
            pass
    raise ValidationError(f"Neo4j 图存储参数 {name} 必须是合法 RelationType: {value!r}")


def _as_utc(value: datetime | None, name: str = "datetime") -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise ValidationError(f"Neo4j 图存储参数 {name} 必须是 datetime")
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    # neo4j 6.x 驱动默认返回 ``neo4j.time.DateTime``（不是 datetime 子类），
    # 需要显式转换为原生 datetime。
    to_native = getattr(value, "to_native", None)
    if callable(to_native):
        try:
            native = to_native()
        except Exception:  # 转换失败按缺失值处理
            return None
        if isinstance(native, datetime):
            return native if native.tzinfo else native.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            return parse_iso(value)
        except ValueError:
            return None
    return None


def _plain_value(value: Any) -> Any:
    """把查询结果转为 JSON 友好结构（neo4j 时间类型 → ISO 字符串）。"""

    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, Mapping):
        return {str(key): _plain_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain_value(item) for item in value]
    native = _as_datetime(value)
    if native is not None:
        return native.isoformat()
    return str(value)


def _as_confidence(value: Any) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError):
        return 1.0
    return min(1.0, max(0.0, confidence))


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(item) for item in value if isinstance(item, str)]


def _as_props(value: Any) -> dict[str, Any]:
    return _decode_json_object(value, "props")


def _object_properties(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, Mapping):
        return dict(obj)
    # neo4j 6.x 的 Node/Relationship 是 Mapping；这里额外兼容测试替身
    # （SimpleNamespace / 自定义对象）暴露的 ``_properties`` 或实例属性。
    properties = getattr(obj, "_properties", None)
    if isinstance(properties, Mapping):
        return dict(properties)
    try:
        return dict(obj)
    except (TypeError, ValueError):
        pass
    raw = getattr(obj, "__dict__", None)
    return dict(raw) if isinstance(raw, Mapping) else {}


def _labels_of(obj: Any) -> list[str]:
    labels = getattr(obj, "labels", None)
    if labels is None and isinstance(obj, Mapping):
        labels = obj.get("_labels")
    return [str(label) for label in labels or []]


def _node_label(labels: list[str]) -> NodeLabel | None:
    for label in NodeLabel:
        if label.value in labels:
            return label
    return None


def _column(record: Any, name: str, index: int = 0) -> Any:
    """从 neo4j Record（或测试替身的 dict/list）取列值。"""

    try:
        return record[name]
    except (KeyError, IndexError, TypeError):
        pass
    try:
        return record[index]
    except (KeyError, IndexError, TypeError):
        return None


def _chunks(rows: list[dict[str, Any]], size: int) -> list[list[dict[str, Any]]]:
    if size <= 0:
        raise ValueError("batch size 必须为正数")
    return [rows[start : start + size] for start in range(0, len(rows), size)]


class Neo4jGraphStore(GraphStore):
    """生产级 Neo4j 图存储（neo4j 6.x 官方驱动，惰性连接）。

    构造参数 ``driver_factory`` 用于注入测试替身，支持
    ``driver_factory(uri, auth=(user, password) | None)`` 与 ``driver_factory()``
    两种约定；也可直接传入驱动对象。驱动在首次使用前不会建立连接。
    """

    backend = "neo4j"

    #: ``upsert_many`` 单批 UNWIND 行数。
    BATCH_SIZE: ClassVar[int] = 500

    def __init__(self, settings: Settings, *, driver_factory: Callable[..., Any] | Any | None = None) -> None:
        self.settings = settings
        self.config = settings.graph
        self.uri = str(self.config.neo4j_uri or "").strip()
        self.user = str(self.config.neo4j_user or "").strip()
        self.password = str(self.config.neo4j_password or "")
        self._validate_configuration()
        self._driver_factory = driver_factory
        self._driver: Any | None = None
        self._schema_ready = False
        self._lock = threading.RLock()
        self._counts: dict[str, int] = {
            "queries": 0,
            "writes": 0,
            "failures": 0,
            "nodes_upserted": 0,
            "edges_upserted": 0,
            "edges_closed": 0,
            "decode_skipped": 0,
        }

    # -- 配置与驱动生命周期 ----------------------------------------------------------
    def _validate_configuration(self) -> None:
        if not self.uri:
            raise ConfigurationError("Neo4j 后端缺少 neo4j_uri 配置")
        scheme = self.uri.split("://", 1)[0].lower() if "://" in self.uri else ""
        if scheme not in _ALLOWED_URI_SCHEMES:
            raise ConfigurationError(
                "Neo4j uri 必须是 bolt:// 或 neo4j://（生产档需 bolt+s:// 或 neo4j+s://）"
            )
        production = getattr(self.settings.app, "runtime_profile", "local") == "production"
        if production:
            if scheme not in _TLS_URI_SCHEMES:
                raise ConfigurationError("Production Neo4j requires a TLS uri (neo4j+s:// 或 bolt+s://)")
            if not self.user or not self.password:
                raise ConfigurationError("Production Neo4j requires authentication (user/password 非空)")

    @staticmethod
    def _graph_database() -> Any:
        try:
            from neo4j import GraphDatabase
        except ImportError as exc:  # pragma: no cover - 依赖安装环境已具备该 extra
            raise ConfigurationError(_MISSING_EXTRA) from exc
        return GraphDatabase

    @staticmethod
    def _call_factory(factory: Callable[..., Any], uri: str, auth: tuple[str, str] | None) -> Any:
        """兼容两种注入约定：``factory(uri, auth=...)`` 与仓库内常见的 ``factory()``。"""

        try:
            signature = inspect.signature(factory)
        except (TypeError, ValueError):
            signature = None
        accepts_arguments = signature is None or any(
            parameter.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL)
            for parameter in signature.parameters.values()
        )
        return factory(uri, auth=auth) if accepts_arguments else factory()

    def _driver_instance(self) -> Any:
        with self._lock:
            if self._driver is None:
                factory = self._driver_factory
                auth = (self.user, self.password) if self.user and self.password else None
                try:
                    if factory is None:
                        driver = self._graph_database().driver(self.uri, auth=auth)
                    elif callable(factory):
                        driver = self._call_factory(factory, self.uri, auth)
                    else:
                        driver = factory
                except CampusAegisError:
                    raise
                except Exception as exc:
                    raise GraphStoreError("Neo4j 驱动初始化失败") from exc
                self._driver = driver
            return self._driver

    @staticmethod
    def _routing(read: bool) -> Any:
        try:
            from neo4j import RoutingControl
        except ImportError:
            return "r" if read else "w"
        return RoutingControl.READ if read else RoutingControl.WRITE

    @staticmethod
    def _query_object(cypher: str, timeout_s: float | None) -> Any:
        if timeout_s is None:
            return cypher
        try:
            from neo4j import Query
        except ImportError as exc:  # pragma: no cover - 依赖安装环境已具备该 extra
            raise ConfigurationError(_MISSING_EXTRA) from exc
        return Query(cypher, timeout=timeout_s)

    @staticmethod
    def _records(result: Any) -> list[Any]:
        if result is None:
            return []
        records = getattr(result, "records", None)
        if records is not None:
            return list(records)
        if isinstance(result, tuple) and len(result) == 3 and isinstance(result[0], (list, tuple)):
            return list(result[0])
        if isinstance(result, (list, tuple)):
            return list(result)
        return []

    def _execute(
        self,
        cypher: str,
        parameters: dict[str, Any] | None = None,
        *,
        operation: str,
        read: bool = False,
        timeout_s: float | None = None,
        count: bool = True,
    ) -> Any:
        """执行单条 Cypher；``count=False`` 用于 Schema DDL（不计入数据读写统计）。"""

        driver = self._driver_instance()
        query = self._query_object(cypher, timeout_s)
        try:
            result = driver.execute_query(query, parameters or {}, routing_=self._routing(read))
        except CampusAegisError:
            with self._lock:
                self._counts["failures"] += 1
            raise
        except Exception as exc:
            with self._lock:
                self._counts["failures"] += 1
            raise GraphStoreError(f"Neo4j {operation}失败") from exc
        if count:
            with self._lock:
                self._counts["queries" if read else "writes"] += 1
        return result

    @staticmethod
    def _as_int(value: Any) -> int:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    def _count_value(self, result: Any, name: str = "written") -> int:
        records = self._records(result)
        if not records:
            return 0
        return self._as_int(_column(records[0], name, 0))

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def close(self) -> None:
        with self._lock:
            driver, self._driver = self._driver, None
            # 重连后重新执行幂等 DDL，避免复用已关闭连接时误认为 Schema 已就绪。
            self._schema_ready = False
        if driver is None:
            return
        try:
            driver.close()
        except CampusAegisError:
            raise
        except Exception as exc:
            raise GraphStoreError("Neo4j 连接关闭失败") from exc

    # -- Schema 初始化 --------------------------------------------------------------
    @staticmethod
    def _mirror_props(label: NodeLabel) -> list[str]:
        schema = NODE_SCHEMA.get(label)
        if schema is None:
            return []
        return [prop for prop in schema.key_props if _IDENTIFIER.match(prop) and prop not in _METADATA_PROPS]

    def _lazy_ensure(self) -> None:
        """首次读写入口前确保 Schema 已初始化（锁 + 双检）。

        ``ensure_schema`` 内部再次加锁检查 ``_schema_ready``，因此并发首次调用也只会
        下发一轮 DDL；进程内后续调用直接命中已就绪标记。
        """

        with self._lock:
            if self._schema_ready:
                return
        self.ensure_schema()

    def ensure_schema(self) -> None:
        """幂等创建节点/关系唯一约束与 key_props 索引。

        - 19 个 ``NodeLabel``：``REQUIRE n.node_id IS UNIQUE``。
        - 26 个 ``RelationType``：``FOR ()-[r:TYPE]-() REQUIRE r.edge_id IS UNIQUE``
          （Neo4j **服务器 ≥ 5.7** 才支持关系属性唯一约束；更早版本会拒绝该 DDL）。
        - ``NodeSchema.key_props`` 中可持久化的标量属性创建索引。

        服务端的 ``IF NOT EXISTS`` 保证跨进程/重连幂等；本进程内再用 ``_schema_ready``
        去重，避免每次复用存储时重复下发 100+ 条 DDL。
        """

        with self._lock:
            if self._schema_ready:
                return
            statements: list[str] = []
            for label in NodeLabel:
                base = f"aegis_{label.value.lower()}_node_id"
                statements.append(
                    f"CREATE CONSTRAINT {base}_unique IF NOT EXISTS FOR (n:{label.value}) REQUIRE n.node_id IS UNIQUE"
                )
                for prop in self._mirror_props(label):
                    index = f"aegis_{label.value.lower()}_{prop.lower()}_idx"
                    statements.append(
                        f"CREATE INDEX {index} IF NOT EXISTS FOR (n:{label.value}) ON (n.{prop})"
                    )
            for rel_type in RelationType:
                constraint = f"aegis_{rel_type.value.lower()}_edge_id_unique"
                statements.append(
                    f"CREATE CONSTRAINT {constraint} IF NOT EXISTS "
                    f"FOR ()-[r:{rel_type.value}]-() REQUIRE r.edge_id IS UNIQUE"
                )
            # 持锁完成首轮 DDL：并发首调只会有一次初始化（RLock 允许 _execute 重入）。
            for statement in statements:
                self._execute(statement, None, operation="Schema 初始化", count=False)
            self._schema_ready = True

    # -- 写入 -----------------------------------------------------------------------
    def _validate_node(self, node: Any) -> None:
        if not isinstance(node, GraphNode):
            raise ValidationError("Neo4j upsert_node 需要 GraphNode")
        _require_id(node.node_id, "node_id")
        _require_node_label(node.label)
        if not isinstance(node.props, dict):
            raise ValidationError("Neo4j 节点 props 必须是 dict")

    def _validate_edge(self, edge: Any) -> None:
        if not isinstance(edge, GraphEdge):
            raise ValidationError("Neo4j upsert_edge 需要 GraphEdge")
        _require_rel_type(edge.rel_type)
        _require_node_label(edge.src_label, "src_label")
        _require_node_label(edge.dst_label, "dst_label")
        _require_id(edge.edge_id, "edge_id")
        _require_id(edge.src_id, "src_id")
        _require_id(edge.dst_id, "dst_id")
        if not isinstance(edge.props, dict):
            raise ValidationError("Neo4j 边 props 必须是 dict")
        GraphSchema.validate_edge(edge.rel_type, edge.src_label, edge.dst_label, edge.props)

    def _node_row(self, node: GraphNode) -> dict[str, Any]:
        mirror: dict[str, Any] = {}
        for key in self._mirror_props(node.label):
            if key not in node.props:
                continue
            value = _mirror_value(node.props[key])
            if value is not _MISSING:
                mirror[key] = value
        return {
            "node_id": node.node_id,
            "props": dict(node.props),
            "valid_from": _as_utc(node.valid_from, "valid_from"),
            "valid_to": _as_utc(node.valid_to, "valid_to"),
            "confidence": float(node.confidence),
            "evidence_ids": _as_str_list(node.evidence_ids),
            "source": str(node.source),
            "mirror": mirror,
        }

    @staticmethod
    def _edge_row(edge: GraphEdge) -> dict[str, Any]:
        return {
            "src_id": edge.src_id,
            "dst_id": edge.dst_id,
            "edge_id": edge.edge_id,
            "props": dict(edge.props),
            "valid_from": _as_utc(edge.valid_from, "valid_from"),
            "valid_to": _as_utc(edge.valid_to, "valid_to"),
            "confidence": float(edge.confidence),
            "evidence_ids": _as_str_list(edge.evidence_ids),
            "source": str(edge.source),
        }

    @classmethod
    def _node_upsert_cypher(cls, label: NodeLabel) -> str:
        """单节点 MERGE 语句：服务端单条 Cypher 内原子合并（无先读后写）。

        合并语义与 memory / Nebula 的规范语义一致：
        - ``props`` 逐键覆盖（``coalesce(n.props, {}) + $props``，map ``+`` 右值优先）；
        - ``evidence_ids`` 去重并集，库中已有证据在前
          （``n.evidence_ids + [x IN $evidence_ids WHERE NOT x IN n.evidence_ids]``）；
        - ``confidence`` / ``source`` / ``valid_to`` 采用本次输入；
        - ``ON MATCH`` 不写 ``valid_from``，保留最早的生命周期起点。

        纯 Cypher，不依赖 APOC。
        """

        mirror = cls._mirror_props(label)
        create_extra = "".join(f",\n              n.{prop} = $mirror.{prop}" for prop in mirror)
        match_extra = "".join(f",\n             n.{prop} = $mirror.{prop}" for prop in mirror)
        return (
            f"MERGE (n:{label.value} {{node_id: $node_id}})\n"
            "ON CREATE SET n.props = $props,\n"
            "              n.evidence_ids = $evidence_ids,\n"
            "              n.confidence = $confidence,\n"
            "              n.source = $source,\n"
            "              n.valid_from = $valid_from,\n"
            "              n.valid_to = $valid_to"
            f"{create_extra}\n"
            "ON MATCH SET n.props = coalesce(n.props, {}) + $props,\n"
            "             n.evidence_ids = n.evidence_ids + "
            "[x IN $evidence_ids WHERE NOT x IN n.evidence_ids],\n"
            "             n.confidence = $confidence,\n"
            "             n.source = $source,\n"
            "             n.valid_to = $valid_to"
            f"{match_extra}\n"
            "RETURN n"
        )

    @classmethod
    def _node_batch_upsert_cypher(cls, label: NodeLabel) -> str:
        """批量节点 MERGE（``UNWIND $rows``）；每行仍在同一条 Cypher 内原子合并。"""

        mirror = cls._mirror_props(label)
        create_extra = "".join(f",\n              n.{prop} = row.mirror.{prop}" for prop in mirror)
        match_extra = "".join(f",\n             n.{prop} = row.mirror.{prop}" for prop in mirror)
        return (
            "UNWIND $rows AS row\n"
            f"MERGE (n:{label.value} {{node_id: row.node_id}})\n"
            "ON CREATE SET n.props = row.props,\n"
            "              n.evidence_ids = row.evidence_ids,\n"
            "              n.confidence = row.confidence,\n"
            "              n.source = row.source,\n"
            "              n.valid_from = row.valid_from,\n"
            "              n.valid_to = row.valid_to"
            f"{create_extra}\n"
            "ON MATCH SET n.props = coalesce(n.props, {}) + row.props,\n"
            "             n.evidence_ids = n.evidence_ids + "
            "[x IN row.evidence_ids WHERE NOT x IN n.evidence_ids],\n"
            "             n.confidence = row.confidence,\n"
            "             n.source = row.source,\n"
            "             n.valid_to = row.valid_to"
            f"{match_extra}\n"
        )

    @staticmethod
    def _edge_upsert_cypher(
        rel_type: RelationType,
        src_label: NodeLabel,
        dst_label: NodeLabel,
        *,
        batch: bool,
    ) -> str:
        """边 MERGE 语句：先 MATCH 两端点，再按 ``edge_id`` 原子 MERGE。

        ``MERGE (a)-[r:TYPE {edge_id: ...}]->(b)`` 的并发去重由
        ``FOR ()-[r:TYPE]-() REQUIRE r.edge_id IS UNIQUE`` 唯一约束保证；同一
        ``edge_id`` 不会被并发事务重复创建。端点缺失时匹配行数会小于输入行数，
        由调用方核对 ``written`` 计数并报错。

        ``ON MATCH`` 与节点一致：``props`` 逐键覆盖、``evidence_ids`` 去重并集、
        其余字段覆盖，**不写 ``valid_from``**（保留最早时间）。``batch=True`` 时使用
        ``UNWIND $rows AS row`` 前缀并以 ``row.*`` 取参，否则直接使用 ``$`` 参数。
        """

        prefix = "UNWIND $rows AS row\n" if batch else ""
        src_id = "row.src_id" if batch else "$src_id"
        dst_id = "row.dst_id" if batch else "$dst_id"
        edge_id = "row.edge_id" if batch else "$edge_id"
        props = "row.props" if batch else "$props"
        evidence = "row.evidence_ids" if batch else "$evidence_ids"
        confidence = "row.confidence" if batch else "$confidence"
        source = "row.source" if batch else "$source"
        valid_from = "row.valid_from" if batch else "$valid_from"
        valid_to = "row.valid_to" if batch else "$valid_to"
        return (
            f"{prefix}"
            f"MATCH (a:{src_label.value} {{node_id: {src_id}}})\n"
            f"MATCH (b:{dst_label.value} {{node_id: {dst_id}}})\n"
            f"MERGE (a)-[r:{rel_type.value} {{edge_id: {edge_id}}}]->(b)\n"
            "ON CREATE SET r.props = "
            f"{props},\n"
            f"              r.evidence_ids = {evidence},\n"
            f"              r.confidence = {confidence},\n"
            f"              r.source = {source},\n"
            f"              r.valid_from = {valid_from},\n"
            f"              r.valid_to = {valid_to}\n"
            f"ON MATCH SET r.props = coalesce(r.props, {{}}) + {props},\n"
            "             r.evidence_ids = r.evidence_ids + "
            f"[x IN {evidence} WHERE NOT x IN r.evidence_ids],\n"
            f"             r.confidence = {confidence},\n"
            f"             r.source = {source},\n"
            f"             r.valid_to = {valid_to}\n"
            "RETURN count(r) AS written"
        )

    def upsert_node(self, node: GraphNode) -> GraphNode:
        self._validate_node(node)
        self._lazy_ensure()
        row = self._node_row(node)
        cypher = self._node_upsert_cypher(node.label)
        result = self._execute(cypher, row, operation="节点写入")
        records = self._records(result)
        if records:
            merged = self._node_from_object(_column(records[0], "n", 0))
            if merged is not None:
                with self._lock:
                    self._counts["nodes_upserted"] += 1
                return merged
        with self._lock:
            self._counts["nodes_upserted"] += 1
        return node

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        self._validate_edge(edge)
        self._lazy_ensure()
        cypher = self._edge_upsert_cypher(edge.rel_type, edge.src_label, edge.dst_label, batch=False)
        result = self._execute(cypher, self._edge_row(edge), operation="边写入")
        if self._count_value(result) == 0:
            raise GraphStoreError(
                f"Neo4j 边写入失败：端点节点不存在或关系创建失败 "
                f"src={edge.src_label.value}:{edge.src_id} dst={edge.dst_label.value}:{edge.dst_id}",
                detail={"written": 0, "src_id": edge.src_id, "dst_id": edge.dst_id},
            )
        with self._lock:
            self._counts["edges_upserted"] += 1
        return edge

    def upsert_many(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> int:
        """批量写入节点与边（UNWIND 参数化，按标签/关系分组分批）。

        返回成功提交的条目数；任一批失败立即抛 ``GraphStoreError``，异常 ``detail``
        携带已提交条数 ``written``（跨批不保证原子）。所有条目在写入前先完成入参校验。
        每条记录在同一批 Cypher 的 ``ON MATCH`` 内原子合并（props 逐键覆盖、evidence
        去重并集、valid_from 保留最早），不存在先读后写窗口。
        """

        node_list = list(nodes or [])
        edge_list = list(edges or [])
        for node in node_list:
            self._validate_node(node)
        for edge in edge_list:
            self._validate_edge(edge)
        self._lazy_ensure()

        written = 0
        grouped_nodes: dict[NodeLabel, list[dict[str, Any]]] = defaultdict(list)
        for node in node_list:
            grouped_nodes[node.label].append(self._node_row(node))
        for label, rows in grouped_nodes.items():
            cypher = self._node_batch_upsert_cypher(label)
            for chunk in _chunks(rows, self.BATCH_SIZE):
                operation = f"节点批量写入({label.value})"
                try:
                    self._execute(cypher, {"rows": chunk}, operation=operation)
                except GraphStoreError as exc:
                    raise GraphStoreError(
                        f"Neo4j {operation}失败：已提交 {written} 条；"
                        "批量写不提供跨批原子性",
                        detail={"written": written, "operation": operation},
                    ) from exc
                written += len(chunk)
                with self._lock:
                    self._counts["nodes_upserted"] += len(chunk)

        grouped_edges: dict[tuple[RelationType, NodeLabel, NodeLabel], list[dict[str, Any]]] = defaultdict(list)
        for edge in edge_list:
            grouped_edges[(edge.rel_type, edge.src_label, edge.dst_label)].append(self._edge_row(edge))
        for (rel_type, src_label, dst_label), rows in grouped_edges.items():
            cypher = self._edge_upsert_cypher(rel_type, src_label, dst_label, batch=True)
            for chunk in _chunks(rows, self.BATCH_SIZE):
                operation = f"边批量写入({rel_type.value})"
                try:
                    result = self._execute(cypher, {"rows": chunk}, operation=operation)
                except GraphStoreError as exc:
                    raise GraphStoreError(
                        f"Neo4j {operation}失败：已提交 {written} 条；"
                        "批量写不提供跨批原子性",
                        detail={"written": written, "operation": operation},
                    ) from exc
                count = self._count_value(result)
                if count != len(chunk):
                    detail = {
                        "written": written,
                        "batch_rows": len(chunk),
                        "matched": count,
                        "rel_type": rel_type.value,
                    }
                    if count > len(chunk):
                        raise GraphStoreError(
                            f"Neo4j 边批量写入计数异常：本批 {len(chunk)} 行返回 {count} 条，"
                            f"疑似存在重复关系（edge_id 唯一约束未生效或历史脏数据）"
                            f"rel={rel_type.value}；已提交 {written} 条",
                            detail=detail,
                        )
                    raise GraphStoreError(
                        f"Neo4j 边批量写入失败：{len(chunk) - count} 条边的端点节点不存在 "
                        f"rel={rel_type.value}；已提交 {written} 条",
                        detail=detail,
                    )
                written += len(chunk)
                with self._lock:
                    self._counts["edges_upserted"] += len(chunk)
        return written

    def close_active_edge(
        self,
        rel_type: RelationType,
        src_id: str,
        dst_label: NodeLabel,
        at: datetime | None = None,
    ) -> int:
        rel_type = _require_rel_type(rel_type)
        src_id = _require_id(src_id, "src_id")
        dst_label = _require_node_label(dst_label, "dst_label")
        moment = _as_utc(at, "at") or utcnow()
        self._lazy_ensure()
        # 签名不含源标签；当关系 schema 只有单一源标签时收紧到该标签，
        # 多源标签（如 TRIGGERS）只按 node_id 匹配。
        src_labels = EDGE_SCHEMA[rel_type].src_labels
        src_pattern = (
            f"(a:{src_labels[0].value} {{node_id: $src_id}})"
            if len(src_labels) == 1
            else "(a {node_id: $src_id})"
        )
        cypher = (
            f"MATCH {src_pattern}"
            f"-[r:{rel_type.value}]->"
            f"(b:{dst_label.value})\n"
            "WHERE r.valid_to IS NULL\n"
            "SET r.valid_to = $at\n"
            "RETURN count(r) AS closed"
        )
        result = self._execute(cypher, {"src_id": src_id, "at": moment}, operation="时序边关闭")
        closed = self._count_value(result, "closed")
        with self._lock:
            self._counts["edges_closed"] += closed
        return closed

    # -- 读取 -----------------------------------------------------------------------
    def _node_from_object(self, obj: Any) -> GraphNode | None:
        label = _node_label(_labels_of(obj))
        properties = _object_properties(obj)
        node_id = properties.get("node_id")
        if label is None or not isinstance(node_id, str) or not node_id:
            logger.warning("Neo4j 读取到不符合 CampusAegis schema 的节点，已跳过 label=%s", label)
            return None
        try:
            return GraphNode(
                node_id=node_id,
                label=label,
                props=_as_props(properties.get("props")),
                valid_from=_as_datetime(properties.get("valid_from")) or utcnow(),
                valid_to=_as_datetime(properties.get("valid_to")),
                confidence=_as_confidence(properties.get("confidence")),
                evidence_ids=_as_str_list(properties.get("evidence_ids")),
                source=str(properties.get("source") or "unknown"),
            )
        except PydanticValidationError:
            logger.warning("Neo4j 节点字段非法，已跳过 %s:%s", label.value, node_id, exc_info=True)
            return None

    @staticmethod
    def _endpoint(obj: Any) -> tuple[NodeLabel, str] | None:
        label = _node_label(_labels_of(obj))
        node_id = _object_properties(obj).get("node_id")
        if label is None or not isinstance(node_id, str) or not node_id:
            return None
        return label, node_id

    def _edge_from_object(self, obj: Any) -> GraphEdge | None:
        properties = _object_properties(obj)
        edge_id = properties.get("edge_id")
        relation_name = getattr(obj, "type", None) or properties.get("rel_type") or properties.get("type")
        try:
            rel_type = RelationType(relation_name)
        except (TypeError, ValueError):
            logger.warning("Neo4j 读取到未知关系类型，已跳过 type=%s", relation_name)
            return None
        src = self._endpoint(getattr(obj, "start_node", None))
        dst = self._endpoint(getattr(obj, "end_node", None))
        if src is None or dst is None or not isinstance(edge_id, str) or not edge_id:
            logger.warning("Neo4j 读取到不符合 CampusAegis schema 的关系，已跳过")
            return None
        try:
            return GraphEdge(
                edge_id=edge_id,
                rel_type=rel_type,
                src_label=src[0],
                src_id=src[1],
                dst_label=dst[0],
                dst_id=dst[1],
                props=_as_props(properties.get("props")),
                valid_from=_as_datetime(properties.get("valid_from")) or utcnow(),
                valid_to=_as_datetime(properties.get("valid_to")),
                confidence=_as_confidence(properties.get("confidence")),
                evidence_ids=_as_str_list(properties.get("evidence_ids")),
                source=str(properties.get("source") or "unknown"),
            )
        except PydanticValidationError:
            logger.warning("Neo4j 关系字段非法，已跳过 %s", edge_id, exc_info=True)
            return None

    def get_node(self, label: NodeLabel, node_id: str) -> GraphNode | None:
        label = _require_node_label(label)
        node_id = _require_id(node_id, "node_id")
        self._lazy_ensure()
        result = self._execute(
            f"MATCH (n:{label.value} {{node_id: $node_id}}) RETURN n",
            {"node_id": node_id},
            operation="节点读取",
            read=True,
        )
        records = self._records(result)
        if not records:
            return None
        return self._node_from_object(_column(records[0], "n", 0))

    def find_nodes(self, label: NodeLabel | None = None, **props: Any) -> list[GraphNode]:
        """按标签 + 用户属性查找节点。

        ``props`` 与 memory 后端语义一致：只匹配 ``GraphNode.props``（不是模型元数据）。
        用户属性整包存放在 ``props`` map 属性中，无法直接按 ``n.<key>`` 下推过滤，
        因此先按标签取候选，再在 Python 侧做精确匹配（与 Nebula 后端一致；
        ``key_props`` 的顶层镜像索引预留给后续可下推的查询）。
        """

        node_label = _require_node_label(label) if label is not None else None
        self._lazy_ensure()
        match = f"MATCH (n:{node_label.value})" if node_label is not None else "MATCH (n)"
        result = self._execute(f"{match} RETURN n", None, operation="节点检索", read=True)
        nodes: list[GraphNode] = []
        for record in self._records(result):
            node = self._node_from_object(_column(record, "n", 0))
            if node is not None and all(node.props.get(key) == value for key, value in props.items()):
                nodes.append(node)
        return nodes

    def neighbors(
        self,
        node_id: str,
        *,
        rel_types: list[RelationType] | None = None,
        direction: str = "both",
        limit: int = 100,
    ) -> list[GraphEdge]:
        node_id = _require_id(node_id, "node_id")
        if direction not in {"in", "out", "both"}:
            raise ValidationError(f"非法方向: {direction}")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise ValidationError("Neo4j neighbors limit 必须是非负整数")
        self._lazy_ensure()
        patterns = {
            "out": "(a {node_id: $node_id})-[r]->(b)",
            "in": "(a {node_id: $node_id})<-[r]-(b)",
            "both": "(a {node_id: $node_id})-[r]-(b)",
        }
        parameters: dict[str, Any] = {"node_id": node_id}
        conditions: list[str] = []
        if rel_types:
            parameters["rel_types"] = [_require_rel_type(item).value for item in rel_types]
            conditions.append("type(r) IN $rel_types")
        # 真实 Cypher 语法：WHERE 必须位于 MATCH 模式之后、RETURN 之前。
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        cypher = (
            f"MATCH {patterns[direction]}{where} "
            f"RETURN r, startNode(r) AS s, endNode(r) AS e LIMIT {limit}"
        )
        result = self._execute(cypher, parameters, operation="邻居查询", read=True)
        edges: dict[str, GraphEdge] = {}
        for record in self._records(result):
            edge = self._edge_from_object(_column(record, "r", 0))
            if edge is not None:
                edges.setdefault(edge.edge_id, edge)
        return list(edges.values())[:limit]

    @staticmethod
    def _validate_hops(hops: Any) -> int:
        if not isinstance(hops, int) or isinstance(hops, bool):
            raise ValidationError("Neo4j subgraph hops 必须是整数")
        if hops < 0:
            return 0
        if hops > MAX_SUBGRAPH_HOPS:
            raise ValidationError(f"Neo4j subgraph hops 不得超过 {MAX_SUBGRAPH_HOPS}")
        return hops

    def subgraph(self, root_id: str, hops: int = 2, *, labels: list[NodeLabel] | None = None) -> SubGraph:
        started = utcnow()
        started_perf = time.perf_counter()
        root_id = _require_id(root_id, "root_id")
        hops = self._validate_hops(hops)
        label_filter = None if labels is None else [_require_node_label(label, "labels") for label in labels]
        self._lazy_ensure()

        nodes: dict[tuple[NodeLabel, str], GraphNode] = {}
        root_result = self._execute(
            "MATCH (root {node_id: $root_id}) RETURN root",
            {"root_id": root_id},
            operation="子图根节点读取",
            read=True,
        )
        for record in self._records(root_result):
            node = self._node_from_object(_column(record, "root", 0))
            if node is not None:
                nodes[(node.label, node.node_id)] = node

        edges: dict[str, GraphEdge] = {}
        if hops > 0:
            cypher = f"MATCH p=(root {{node_id: $root_id}})-[*1..{hops}]-(n) RETURN p"
            result = self._execute(cypher, {"root_id": root_id}, operation="子图查询", read=True)
            for record in self._records(result):
                path = _column(record, "p", 0)
                if path is None:
                    continue
                for raw_node in getattr(path, "nodes", None) or []:
                    node = self._node_from_object(raw_node)
                    if node is not None:
                        nodes[(node.label, node.node_id)] = node
                for raw_rel in getattr(path, "relationships", None) or []:
                    edge = self._edge_from_object(raw_rel)
                    if edge is not None:
                        edges.setdefault(edge.edge_id, edge)

        selected_nodes = [node for node in nodes.values() if label_filter is None or node.label in label_filter]
        selected_ids = {node.node_id for node in selected_nodes}
        selected_edges = [
            edge for edge in edges.values() if edge.src_id in selected_ids and edge.dst_id in selected_ids
        ]
        query_ms = (time.perf_counter() - started_perf) * 1000
        return SubGraph(
            root_id=root_id,
            hops=hops,
            nodes=selected_nodes,
            edges=selected_edges,
            extracted_at=started,
            query_ms=round(query_ms, 3),
        )

    @staticmethod
    def _is_single_statement(cleaned: str) -> bool:
        """清洗后除末尾分号外不得再出现语句分隔符。"""

        body = cleaned.strip()
        # 只允许一个末尾分号；去掉它后仍有分号即视为多语句。
        if body.endswith(";"):
            body = body[:-1].rstrip()
        return ";" not in body

    def query(self, query: GraphQuery) -> list[dict[str, Any]]:
        if not isinstance(query, GraphQuery):
            raise ValidationError("Neo4j query 需要 GraphQuery")
        if query.read_only is not True:
            raise ValidationError("Neo4j 仅允许只读查询（read_only=True）")
        cypher = query.cypher
        if not isinstance(cypher, str) or not cypher.strip():
            raise ValidationError("Neo4j Cypher 查询不能为空")
        if not isinstance(query.timeout_ms, int) or isinstance(query.timeout_ms, bool) or query.timeout_ms <= 0:
            raise ValidationError("Neo4j 查询 timeout_ms 必须是正整数")
        if not isinstance(query.max_rows, int) or isinstance(query.max_rows, bool) or query.max_rows <= 0:
            raise ValidationError("Neo4j 查询 max_rows 必须是正整数")
        cleaned = _clean_query(cypher)
        # 单语句强制：字面量/注释已剥离，内部任何分号都视为多语句。
        if not self._is_single_statement(cleaned):
            raise ValidationError("Neo4j 只读查询只允许单条语句")
        # CALL（含 CALL { 子查询与过程调用）与所有写关键字一律整词拒绝。
        forbidden = _FORBIDDEN_CLAUSE.search(cleaned)
        if forbidden:
            raise ValidationError(
                f"Neo4j 图查询仅允许只读 openCypher；禁止的关键字/子句: "
                f"{forbidden.group(0).upper()}"
            )
        if not _START_CLAUSE.match(cleaned.lstrip()):
            raise ValidationError("Neo4j 只读查询必须以 MATCH 或 OPTIONAL MATCH 起手")
        if _LIMIT_OR_SKIP.search(cleaned):
            raise ValidationError(
                "Neo4j 只读查询不接受调用方 LIMIT/SKIP；后端统一追加 LIMIT max_rows"
            )
        self._lazy_ensure()
        # 后端统一追加 LIMIT max_rows 作为硬上限（换行避免落入行尾注释）。
        text = f"{cypher.strip().rstrip(';').rstrip()}\nLIMIT {query.max_rows}"
        result = self._execute(
            text,
            dict(query.parameters),
            operation="只读查询",
            read=True,
            timeout_s=query.timeout_ms / 1000.0,
        )
        rows: list[dict[str, Any]] = []
        for record in self._records(result):
            data = getattr(record, "data", None)
            if callable(data):
                payload = data()
            elif isinstance(record, Mapping):
                payload = dict(record)
            else:
                logger.warning("Neo4j 查询返回了无法序列化的记录，已跳过")
                continue
            rows.append({str(key): _plain_value(value) for key, value in payload.items()})
        return rows

    # -- 枚举分页（keyset） -----------------------------------------------------------
    @staticmethod
    def _require_batch_size(batch_size: Any) -> int:
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size <= 0:
            raise ValidationError("Neo4j batch_size 必须是正整数")
        return batch_size

    @staticmethod
    def _platform_label_pattern() -> str:
        return " OR ".join(f"n:{label.value}" for label in NodeLabel)

    @staticmethod
    def _raw_node_id(obj: Any) -> str | None:
        value = _object_properties(obj).get("node_id")
        return value if isinstance(value, str) and value else None

    @staticmethod
    def _raw_edge_id(obj: Any) -> str | None:
        value = _object_properties(obj).get("edge_id")
        return value if isinstance(value, str) and value else None

    def iter_nodes(
        self, label: NodeLabel | None = None, *, batch_size: int = 500
    ) -> Iterator[list[GraphNode]]:
        """keyset 分页遍历节点：``node_id > $last ORDER BY node_id LIMIT $batch``。

        ``label=None`` 时只枚举本平台 19 个标签的节点（不会把同一数据库中的外来
        标签当作平台数据）。keyset 分页避免大偏移 ``SKIP`` 的线性扫描成本。

        容错规则（F9）：
        - 整页记录**全部**解码失败 → ``GraphStoreError``，绝不 ``break`` 静默截断；
        - 单行解码失败 → 跳过并累加 ``stats()["decode_skipped"]``；
        - 同一 ``(label, node_id)`` 的重复行去重，保留首次出现的行；
        - keyset 游标无法推进同样报错，避免无限循环/静默截断。
        """

        node_label = _require_node_label(label) if label is not None else None
        size = self._require_batch_size(batch_size)
        self._lazy_ensure()
        if node_label is None:
            match = f"MATCH (n) WHERE ({self._platform_label_pattern()}) AND n.node_id > $last"
        else:
            match = f"MATCH (n:{node_label.value}) WHERE n.node_id > $last"
        # 真实 Cypher 子句顺序：MATCH → WHERE → RETURN → ORDER BY → LIMIT。
        cypher = f"{match} RETURN n ORDER BY n.node_id LIMIT $batch"
        last = ""
        seen: set[tuple[str, str]] = set()
        while True:
            result = self._execute(
                cypher,
                {"last": last, "batch": size},
                operation="节点分页枚举",
                read=True,
            )
            records = self._records(result)
            if not records:
                break
            batch: list[GraphNode] = []
            advance: str | None = None
            decoded = 0
            for record in records:
                raw = _column(record, "n", 0)
                raw_id = self._raw_node_id(raw)
                if raw_id is not None and (advance is None or raw_id > advance):
                    advance = raw_id
                try:
                    node = self._node_from_object(raw)
                except GraphStoreError:
                    logger.warning("Neo4j 节点分页单行解码失败，已跳过", exc_info=True)
                    node = None
                if node is None:
                    with self._lock:
                        self._counts["decode_skipped"] += 1
                    continue
                decoded += 1
                key = (node.label.value, node.node_id)
                if key in seen:
                    continue
                seen.add(key)
                batch.append(node)
            if decoded == 0:
                raise GraphStoreError(
                    "Neo4j 节点分页整页解码失败：本页记录均无法解码，拒绝静默截断",
                    detail={"page_records": len(records), "last": last},
                )
            if batch:
                yield batch
            if advance is None or advance <= last:
                raise GraphStoreError(
                    "Neo4j 节点分页 keyset 游标未推进，拒绝静默截断",
                    detail={"last": last, "advance": advance, "page_records": len(records)},
                )
            last = advance
            if len(records) < size:
                break

    def iter_edges(self, *, batch_size: int = 500) -> Iterator[list[GraphEdge]]:
        """keyset 分页遍历边：``edge_id > $last ORDER BY edge_id LIMIT $batch``。

        容错规则与 :meth:`iter_nodes` 一致：整页失败报错、单行失败跳过并计数、
        同一 ``edge_id`` 去重取首、游标不推进报错。
        """

        size = self._require_batch_size(batch_size)
        self._lazy_ensure()
        cypher = (
            "MATCH ()-[r]->() WHERE r.edge_id > $last "
            "RETURN r ORDER BY r.edge_id LIMIT $batch"
        )
        last = ""
        seen: set[str] = set()
        while True:
            result = self._execute(
                cypher,
                {"last": last, "batch": size},
                operation="边分页枚举",
                read=True,
            )
            records = self._records(result)
            if not records:
                break
            batch: list[GraphEdge] = []
            advance: str | None = None
            decoded = 0
            for record in records:
                raw = _column(record, "r", 0)
                raw_id = self._raw_edge_id(raw)
                if raw_id is not None and (advance is None or raw_id > advance):
                    advance = raw_id
                try:
                    edge = self._edge_from_object(raw)
                except GraphStoreError:
                    logger.warning("Neo4j 边分页单行解码失败，已跳过", exc_info=True)
                    edge = None
                if edge is None:
                    with self._lock:
                        self._counts["decode_skipped"] += 1
                    continue
                decoded += 1
                if edge.edge_id in seen:
                    continue
                seen.add(edge.edge_id)
                batch.append(edge)
            if decoded == 0:
                raise GraphStoreError(
                    "Neo4j 边分页整页解码失败：本页记录均无法解码，拒绝静默截断",
                    detail={"page_records": len(records), "last": last},
                )
            if batch:
                yield batch
            if advance is None or advance <= last:
                raise GraphStoreError(
                    "Neo4j 边分页 keyset 游标未推进，拒绝静默截断",
                    detail={"last": last, "advance": advance, "page_records": len(records)},
                )
            last = advance
            if len(records) < size:
                break

    # -- 统计与快照 ------------------------------------------------------------------
    def node_count(self, label: NodeLabel | None = None) -> int:
        if label is not None:
            label = _require_node_label(label)
        self._lazy_ensure()
        match = f"MATCH (n:{label.value})" if label is not None else "MATCH (n)"
        result = self._execute(f"{match} RETURN count(n) AS total", None, operation="节点计数", read=True)
        return self._count_value(result, "total")

    def edge_count(self, rel_type: RelationType | None = None) -> int:
        if rel_type is not None:
            rel_type = _require_rel_type(rel_type)
        self._lazy_ensure()
        match = f"MATCH ()-[r:{rel_type.value}]->()" if rel_type is not None else "MATCH ()-[r]->()"
        result = self._execute(f"{match} RETURN count(r) AS total", None, operation="边计数", read=True)
        return self._count_value(result, "total")

    def snapshot(self) -> dict[str, Any]:
        """统计式每日快照；**不返回节点/边明细**（同 Nebula：``full=False``）。

        对 19 个平台标签与 26 个关系类型分别发一条 ``count()``，只统计本平台 Schema
        内的数据，避免亿级图全量物化；需要明细导出时使用 :meth:`iter_nodes` /
        :meth:`iter_edges`（keyset 分页）。返回结构与 Nebula 后端一致：
        ``backend/node_count/edge_count/by_label/edge_by_type/full``。
        """

        self._lazy_ensure()
        by_label: dict[str, int] = {}
        node_total = 0
        for label in NodeLabel:
            result = self._execute(
                f"MATCH (n:{label.value}) RETURN count(n) AS total",
                None,
                operation="快照节点统计",
                read=True,
            )
            count = self._count_value(result, "total")
            node_total += count
            if count:
                by_label[label.value] = count

        by_type: dict[str, int] = {}
        edge_total = 0
        for rel_type in RelationType:
            result = self._execute(
                f"MATCH ()-[r:{rel_type.value}]->() RETURN count(r) AS total",
                None,
                operation="快照边统计",
                read=True,
            )
            count = self._count_value(result, "total")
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
