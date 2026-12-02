"""NATS 低延迟指令通道（设计方案 §6.2 消息总线 / §5.8.2 快路径下发）。

定位与边界：
- NATS 仅承载 ``EventBusTopic.COMMAND_LOW_LATENCY``（``aegis.cmd``）及其子主题
  ``aegis.cmd.*``；事件持久化、检查点与最终审计仍由 Kafka 与审计链承担。
- 使用 **Core NATS**（非 JetStream）：publish → flush 服务器确认 → 等待响应者 ack。
  命令的持久记录由 Kafka 事件（RESPONSE_DISPATCHED / RESPONSE_VERIFIED）与审计链承担，
  指令 payload 必须携带幂等键 ``action_id``。JetStream 持久化/回放 **未实现**。
- ``NatsCommandBus.dispatch`` 为请求/应答语义：发布到 ``aegis.cmd.<tool>``（带 reply
  inbox）→ flush → 在 ``nats_request_timeout_s``（或显式 ``timeout_s``）内等待 ack。
  超时无响应者抛 :class:`CommandNoResponderError`；传输失败抛 :class:`EventBusError`。
- ``timeout_s`` 是**端到端截止时间**：inbox 订阅、发布、flush 与 ack 等待都共用同一
  预算（§5.8.2 下发 ≤300ms），flush 只获得剩余预算，耗尽即按传输失败处理而非
  无响应者。
- 断连/重连语义：客户端未连接时 ``publish`` / ``dispatch`` **立即失败**（
  :class:`EventBusError`，投递不确定），指令不会进入 nats-py 重连缓冲造成"报失败
  却执行"或"报成功却丢失"。已获服务器确认之后的断连属于网络固有不确定性，依赖
  指令幂等键（``idempotency_key``）与处置验证闭环兜底。

回调线程与预算：
- handler / responder 同步执行，但真实实现的入站回调被移出 ``aegis-nats`` 事件循环线程
  （默认线程池执行器），否则响应者回写 ack 时会在消息循环线程内同步等待 ``publish`` /
  ``flush`` 而自锁。因此它们必须在指令预算（§5.8.2：下发 ≤300ms、调度 ≤200ms）内完成；
  重活（图谱写入、LLM 调用、外部工单）必须自行卸载到独立线程/队列，禁止长时间占用回调。
  ``drain`` 仍会等待本批消息的入站回调完成后才返回。

测试注入：
- 构造参数 ``session_factory`` 可注入 :class:`NatsSession` 测试替身；缺省时才在 ``start()``
  中惰性构造真实 :class:`NatsSessionImpl`（``nats`` 包按需导入，缺失时抛
  ``ConfigurationError("NATS backend requires the nats extra")``）。
"""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import ssl
import threading
import uuid
from abc import ABC, abstractmethod
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from pathlib import Path

from campus_aegis.core.errors import (
    CampusAegisError,
    CommandNoResponderError,
    ConfigurationError,
    EventBusError,
    ValidationError,
)
from campus_aegis.core.events import Event, EventBusTopic
from campus_aegis.core.logging import get_logger
from campus_aegis.platform.event_bus_base import EventBus, Subscriber

logger = get_logger(__name__)

ACK_SCHEMA = "aegis.nats.ack"
ACK_VERSION = "v1"
COMMAND_NAMESPACE = EventBusTopic.COMMAND_LOW_LATENCY.value
SUBJECT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")
ACK_FIELDS = ("schema", "schema_version", "event_id", "accepted", "responder", "status", "detail")

Responder = Callable[[Event], "dict | None"]
SessionCallback = Callable[[str, "str | None", "dict | None", bytes], None]


class NatsSession(ABC):
    """NATS 会话抽象：真实实现与测试替身共享的固定签名。

    ``publish`` 必须在服务器确认（flush）后才返回；``dispatch`` 负责 reply inbox 的
    创建、发布、等待响应与清理。失败时只抛 ``CampusAegisError`` 子类。
    """

    @abstractmethod
    def connect(self) -> None: ...

    @abstractmethod
    def publish(
        self,
        subject: str,
        data: bytes,
        *,
        reply: str | None,
        headers: dict[str, str] | None,
        timeout: float,
    ) -> None: ...

    @abstractmethod
    def dispatch(self, subject: str, data: bytes, *, headers: dict[str, str] | None, timeout: float) -> bytes: ...

    @abstractmethod
    def subscribe(self, subject: str, callback: SessionCallback) -> None: ...

    @abstractmethod
    def drain(self, timeout: float) -> None: ...

    @abstractmethod
    def close(self) -> None: ...

    @abstractmethod
    def status(self) -> str: ...

    @abstractmethod
    def flush(self, timeout: float) -> None: ...

    @abstractmethod
    def stats(self) -> dict: ...


class NatsCommandBus(EventBus):
    """Core NATS 低延迟指令总线（生产实现，非 JetStream）。

    ``register_responder`` 为主题注册 ack 响应者；``dispatch`` 以请求/应答方式下发指令
    并返回经过校验的 ack 字典。主题必须位于 ``aegis.cmd`` 命名空间内。
    """

    backend = "nats"

    def __init__(self, settings, *, session_factory: Callable[[], NatsSession] | None = None) -> None:
        self.settings = settings
        self.config = settings.bus
        self._validate_configuration()
        self._session_factory = session_factory
        self._session: NatsSession | None = None
        self._handlers: dict[str, dict[str, Subscriber]] = defaultdict(dict)
        self._responders: dict[str, tuple[str, Responder]] = {}
        self._subscribed_subjects: set[str] = set()
        self._lock = threading.RLock()
        self._subscription_lock = threading.Lock()
        self._stopping = threading.Event()
        self._started = False
        self._counts = {
            "published": 0,
            "delivered": 0,
            "failed": 0,
            "dispatched": 0,
            "dispatches_failed": 0,
            "no_responders": 0,
            "acks_sent": 0,
            "acks_failed": 0,
        }

    # -- 配置与主题校验 -------------------------------------------------------------
    @staticmethod
    def _server_url_has_credentials(servers: str) -> str | None:
        """检测 nats_servers 中内嵌凭据的 URL（凭据必须走 nats_user/nats_token/nats_creds_file）。"""

        for item in servers.split(","):
            match = re.search(r"://([^/@\s]+)@", item.strip())
            if match:
                return match.group(1)
        return None

    def _validate_configuration(self) -> None:
        if self.settings.app.runtime_profile == "production":
            if not self.config.nats_tls_enabled:
                raise ConfigurationError("Production NATS requires TLS")
            if not (
                (self.config.nats_user and self.config.nats_password)
                or self.config.nats_token
                or self.config.nats_creds_file
            ):
                raise ConfigurationError("Production NATS requires authentication (user/password、token 或 creds 文件)")
        if self.config.nats_user and not self.config.nats_password:
            raise ConfigurationError("NATS user requires a configured password")
        if self.config.nats_password and not self.config.nats_user:
            raise ConfigurationError("NATS password requires a configured user")
        if self.config.nats_token and self.config.nats_user:
            raise ConfigurationError("NATS token and user credentials are mutually exclusive")
        if self.config.nats_creds_file and (self.config.nats_user or self.config.nats_token):
            raise ConfigurationError("NATS creds file is mutually exclusive with user/token")
        if self.config.nats_creds_file and not Path(self.config.nats_creds_file).is_file():
            raise ConfigurationError(f"NATS creds 文件不存在: {self.config.nats_creds_file}")
        embedded = self._server_url_has_credentials(self.config.nats_servers)
        if embedded:
            raise ConfigurationError(
                "NATS 凭据禁止内嵌于 nats_servers URL；请改用 nats_user/nats_password、nats_token 或 nats_creds_file"
            )
        tls_fields = [
            self.config.nats_ssl_ca_location,
            self.config.nats_ssl_certificate_location,
            self.config.nats_ssl_key_location,
            self.config.nats_ssl_key_password,
        ]
        if any(tls_fields) and not self.config.nats_tls_enabled:
            raise ConfigurationError("NATS TLS 参数已配置但 nats_tls_enabled=False；请显式启用或移除参数")
        if self.config.nats_ssl_key_location and not self.config.nats_ssl_certificate_location:
            raise ConfigurationError("NATS 私钥需要配套 nats_ssl_certificate_location")
        if self.config.nats_ssl_certificate_location and not self.config.nats_ssl_key_location:
            raise ConfigurationError("NATS 客户端证书需要配套 nats_ssl_key_location")
        if self.config.nats_ssl_key_password and not self.config.nats_ssl_key_location:
            raise ConfigurationError("NATS 私钥密码需要配套 nats_ssl_key_location")

    @staticmethod
    def _subject(topic: str) -> None:
        if not isinstance(topic, str) or len(topic) > 255 or not SUBJECT_PATTERN.fullmatch(topic):
            raise ValidationError("NATS 主题非法：不允许通配符，且长度须 ≤255")
        if topic != COMMAND_NAMESPACE and not topic.startswith(COMMAND_NAMESPACE + "."):
            raise ValidationError(f"NATS 仅承载低延迟指令命名空间 {COMMAND_NAMESPACE}（含子主题）")

    def _encode(self, event: Event) -> bytes:
        try:
            value = json.dumps(
                event.model_dump(mode="json"),
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode()
        except (ValueError, TypeError) as exc:
            raise ValidationError("NATS 指令必须包含有限 JSON 值") from exc
        if len(value) > self.config.nats_max_message_bytes:
            raise ValidationError("NATS 指令超过配置的消息大小上限")
        return value

    @staticmethod
    def _headers(event: Event) -> dict[str, str]:
        headers = {"event_id": event.event_id, "schema_version": event.schema_version}
        if event.trace_id:
            headers["trace_id"] = event.trace_id
        return headers

    def _require_session(self) -> NatsSession:
        with self._lock:
            if not self._started or self._stopping.is_set() or self._session is None:
                raise EventBusError("NATS 总线未启动或已停止")
            return self._session

    # -- 发布 / 订阅 / 响应者 --------------------------------------------------------
    def publish(self, event: Event) -> None:
        """发布到 Core NATS，flush 服务器确认后才返回；失败即投递不确定。"""

        self._subject(event.topic)
        data = self._encode(event)
        session = self._require_session()
        try:
            session.publish(
                event.topic,
                data,
                reply=None,
                headers=self._headers(event),
                timeout=self.config.nats_publish_timeout_s,
            )
        except CampusAegisError:
            with self._lock:
                self._counts["failed"] += 1
            raise
        except Exception as exc:
            with self._lock:
                self._counts["failed"] += 1
            raise EventBusError("NATS 发布失败；投递状态不确定") from exc
        with self._lock:
            self._counts["published"] += 1

    def subscribe(self, topic: str, handler: Subscriber) -> None:
        self._subject(topic)
        handler_id = f"{handler.__module__}.{handler.__qualname__}"
        with self._lock:
            previous = self._handlers[topic].get(handler_id)
            if previous is not None and previous != handler:
                raise ConfigurationError("NATS handlers require unique stable qualified names per subject")
            self._handlers[topic][handler_id] = handler
            running = self._started and not self._stopping.is_set()
        if running:
            self._ensure_subscription(topic)

    def register_responder(self, topic: str, responder: Responder) -> None:
        """注册指令响应者；返回 None 时总线自动回 accepted ack。"""

        self._subject(topic)
        responder_id = f"{responder.__module__}.{responder.__qualname__}"
        with self._lock:
            # 每个主题仅一个响应者；后注册者覆盖前者（与 ack.responder 的稳定名称一致）。
            self._responders[topic] = (responder_id, responder)
            running = self._started and not self._stopping.is_set()
        if running:
            self._ensure_subscription(topic)

    def _ensure_subscription(self, subject: str) -> None:
        with self._subscription_lock:
            with self._lock:
                if not self._started or self._stopping.is_set():
                    return
                session = self._session
                if session is None or subject in self._subscribed_subjects:
                    return
            if session is None:  # pragma: no cover - 防御性检查
                raise EventBusError("NATS 总线未启动或已停止")
            try:
                session.subscribe(subject, self._on_message)
            except CampusAegisError:
                raise
            except Exception as exc:
                raise EventBusError("NATS 订阅建立失败") from exc
            with self._lock:
                # subscribe 期间 stop() 可能已关闭该会话并清空集合：过期订阅不得重新登记，
                # 否则下一次 start 的新会话会误以为该主题已订阅而跳过（评审 R4）。
                if self._session is session and self._started and not self._stopping.is_set():
                    self._subscribed_subjects.add(subject)

    # -- 入站消息 ------------------------------------------------------------------
    def _on_message(
        self,
        subject: str,
        reply: str | None,
        headers: dict | None,
        data: bytes,
    ) -> None:
        try:
            self._handle_message(subject, reply, data)
        except Exception:  # 入站解析异常不得破坏连接与消息循环
            with self._lock:
                self._counts["failed"] += 1
            logger.exception("NATS 入站消息处理异常 subject=%s", subject)

    def _handle_message(self, subject: str, reply: str | None, data: bytes) -> None:
        if not isinstance(data, (bytes, bytearray)) or len(data) > self.config.nats_max_message_bytes:
            raise EventBusError("NATS 入站消息非法或超过大小上限")
        try:
            payload = json.loads(bytes(data).decode("utf-8"), parse_constant=self._reject_constant)
        except (ValueError, TypeError, UnicodeDecodeError) as exc:
            raise EventBusError("NATS 入站消息不是合法 JSON 信封") from exc
        event = Event.model_validate(payload)
        if event.topic != subject:
            raise EventBusError("NATS 主题与事件信封不一致")
        event = event.model_copy(deep=True, update={"taint": "untrusted"})
        with self._lock:
            handlers = list(self._handlers.get(subject, {}).values())
            responder = self._responders.get(subject)
        for handler in handlers:
            try:
                handler(event)
                with self._lock:
                    self._counts["delivered"] += 1
            except Exception as exc:  # 订阅方异常隔离，不影响其他订阅方与连接
                with self._lock:
                    self._counts["failed"] += 1
                logger.exception("NATS handler 处理失败 subject=%s err=%s", subject, exc)
        if reply and responder is not None:
            payload = self._respond(responder[0], responder[1], event)
            with self._lock:
                self._counts["delivered"] += 1  # 响应者同样是被成功调用的入站订阅者
            self._send_ack(reply, payload)

    def _respond(self, name: str, responder: Responder, event: Event) -> dict:
        try:
            result = responder(event)
            if result is None:
                base = {"accepted": True, "status": "accepted", "detail": {}, "responder": name}
            elif isinstance(result, dict):
                accepted = result.get("accepted", True)
                status = result.get("status", "accepted" if accepted else "rejected")
                detail = result.get("detail", {})
                responder_name = result.get("responder", name)
                if (
                    not isinstance(accepted, bool)
                    or not isinstance(status, str)
                    or not isinstance(detail, dict)
                    or not isinstance(responder_name, str)
                ):
                    raise ValidationError("NATS responder ack 字段类型非法")
                base = {
                    "accepted": accepted,
                    "status": status,
                    "detail": detail,
                    "responder": responder_name,
                }
            else:
                raise ValidationError("NATS responder ack 必须是 dict 或 None")
        except Exception as exc:  # 响应者异常必须转成 rejected ack 并计数
            with self._lock:
                self._counts["failed"] += 1
            logger.exception("NATS responder 处理失败 subject=%s err=%s", event.topic, exc)
            base = {
                "accepted": False,
                "status": "rejected",
                "detail": {"error": f"{type(exc).__name__}: {exc}"},
                "responder": name,
            }
        return {
            "schema": ACK_SCHEMA,
            "schema_version": ACK_VERSION,
            "event_id": event.event_id,
            **base,
        }

    def _send_ack(self, reply: str, payload: dict) -> None:
        try:
            data = json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode()
        except (ValueError, TypeError) as exc:
            with self._lock:
                self._counts["acks_failed"] += 1
            logger.warning("NATS ack 序列化失败 subject=%s err=%s", reply, exc)
            return
        with self._lock:
            session = self._session
        if session is None:
            with self._lock:
                self._counts["acks_failed"] += 1
            return
        try:
            session.publish(
                reply,
                data,
                reply=None,
                headers=None,
                timeout=self.config.nats_publish_timeout_s,
            )
            with self._lock:
                self._counts["acks_sent"] += 1
        except Exception as exc:  # ack 发送失败不得影响消息循环
            with self._lock:
                self._counts["acks_failed"] += 1
            logger.warning("NATS ack 发送失败 subject=%s err=%s", reply, exc)

    # -- 请求/应答下发 --------------------------------------------------------------
    def dispatch(self, event: Event, timeout_s: float | None = None) -> dict:
        """低延迟指令下发：publish(带 reply inbox) → 等待 ack 至超时。

        超时无响应者抛 :class:`CommandNoResponderError`；传输失败抛
        :class:`EventBusError`；ack 信封非法抛 :class:`ValidationError`。
        """

        self._subject(event.topic)
        if timeout_s is not None and (
            not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or float(timeout_s) <= 0
        ):
            raise ValidationError("NATS dispatch timeout_s 必须是正数")
        data = self._encode(event)
        timeout = float(timeout_s) if timeout_s is not None else self.config.nats_request_timeout_s
        session = self._require_session()
        try:
            raw = session.dispatch(event.topic, data, headers=self._headers(event), timeout=timeout)
        except CommandNoResponderError:
            with self._lock:
                self._counts["dispatches_failed"] += 1
                self._counts["no_responders"] += 1
            raise
        except CampusAegisError:
            with self._lock:
                self._counts["dispatches_failed"] += 1
            raise
        except Exception as exc:
            with self._lock:
                self._counts["dispatches_failed"] += 1
            raise EventBusError("NATS 指令下发失败；响应状态不确定") from exc
        try:
            ack = self._parse_ack(raw, event.event_id)
        except ValidationError:
            with self._lock:
                self._counts["dispatches_failed"] += 1
            raise
        with self._lock:
            self._counts["dispatched"] += 1
        return ack

    @staticmethod
    def _reject_constant(value: str) -> None:
        """拒绝 NaN / Infinity 等非有限 JSON 常量（不允许进入信封或 ack）。"""

        raise ValueError(f"非有限 JSON 值: {value}")

    def _parse_ack(self, raw: bytes, event_id: str) -> dict:
        if not isinstance(raw, (bytes, bytearray)):
            raise ValidationError("NATS ack 必须是字节载荷")
        if len(raw) > self.config.nats_max_message_bytes:
            raise ValidationError("NATS ack 超过配置的消息大小上限")
        try:
            payload = json.loads(bytes(raw).decode("utf-8"), parse_constant=self._reject_constant)
        except (ValueError, TypeError, UnicodeDecodeError) as exc:
            raise ValidationError("NATS ack 不是合法 JSON") from exc
        if not isinstance(payload, dict):
            raise ValidationError("NATS ack 必须是 JSON 对象")
        missing = [field for field in ACK_FIELDS if field not in payload]
        if missing:
            raise ValidationError(f"NATS ack 缺少字段: {', '.join(missing)}")
        if payload["schema"] != ACK_SCHEMA or payload["schema_version"] != ACK_VERSION:
            raise ValidationError("NATS ack schema 非法")
        if payload["event_id"] != event_id:
            raise ValidationError("NATS ack event_id 与指令不一致")
        if not isinstance(payload["accepted"], bool):
            raise ValidationError("NATS ack accepted 必须是布尔值")
        if not isinstance(payload["responder"], str) or not isinstance(payload["status"], str):
            raise ValidationError("NATS ack responder/status 必须是字符串")
        if not isinstance(payload["detail"], dict):
            raise ValidationError("NATS ack detail 必须是对象")
        return payload

    # -- 生命周期 ------------------------------------------------------------------
    def start(self) -> None:
        # 全程持锁：并发 start 必须只有一个会话生效，避免旧会话/线程泄漏（评审 R3）。
        with self._lock:
            if self._started and not self._stopping.is_set():
                return
            self._stopping.clear()
            factory = self._session_factory or (lambda: NatsSessionImpl(self.settings))
            session = factory()
            self._session = session
            try:
                session.connect()
                self._started = True
                subjects = sorted(set(self._handlers) | set(self._responders))
            except Exception as exc:
                self._session = None
                self._started = False
                self._subscribed_subjects.clear()
                try:
                    session.close()
                except Exception:  # 清理失败不得掩盖启动错误
                    logger.warning("NATS 启动失败后的清理未完成", exc_info=True)
                if isinstance(exc, CampusAegisError):
                    raise
                raise EventBusError("NATS 总线启动失败") from exc
        try:
            for subject in subjects:
                self._ensure_subscription(subject)
        except Exception:
            # 订阅绑定失败必须整体回滚，不得留下半启动总线（复核新发现 4：
            # 半启动状态下 ready() 为 True 而部分主题永远无响应者，重试 start 还会被幂等短路）
            try:
                self.stop()
            except Exception:  # 回滚失败不得掩盖原始启动错误
                logger.warning("NATS 启动失败后的回滚未完成", exc_info=True)
            raise

    def stop(self) -> None:
        with self._lock:
            if not self._started and self._session is None:
                return
            self._stopping.set()
            session = self._session
        error: EventBusError | None = None
        if session is not None:
            in_callback = getattr(session, "in_callback_thread", lambda: False)()
            if not in_callback:
                # 响应者/处理器在自己的回调线程内调用 stop() 时，drain 等待的正是当前
                # 回调，会自锁到 drain_timeout；此时跳过 drain 直接关闭（评审 R7）。
                try:
                    session.drain(self.config.nats_drain_timeout_s)
                except EventBusError as exc:
                    error = exc
                except Exception:
                    error = EventBusError("NATS drain 未在期限内完成")
            else:
                logger.warning("NATS 回调线程内触发 stop()，跳过 drain 直接关闭")
            try:
                session.close()
            except EventBusError as exc:
                error = error or exc
            except Exception:
                error = error or EventBusError("NATS 连接关闭失败")
        with self._lock:
            self._session = None
            self._started = False
            self._subscribed_subjects.clear()
        if error is not None:
            raise error

    def ready(self) -> bool:
        with self._lock:
            if not self._started or self._stopping.is_set():
                return False
            session = self._session
        if session is None:
            return False
        try:
            if session.status() != "CONNECTED":
                return False
            session.flush(self.config.nats_readiness_timeout_s)
        except Exception:
            return False
        return True

    def stats(self) -> dict[str, int]:
        with self._lock:
            data = dict(self._counts)
            data["topics"] = len(set(self._handlers) | set(self._responders))
            session = self._session
        session_stats: dict = {}
        if session is not None:
            try:
                session_stats = dict(session.stats() or {})
            except Exception:
                session_stats = {}
        data["reconnects"] = int(session_stats.get("reconnects", 0))
        data["disconnects"] = int(session_stats.get("disconnects", 0))
        try:
            data["connected"] = int(session is not None and session.status() == "CONNECTED")
        except Exception:
            data["connected"] = 0
        return data


class NatsSessionImpl(NatsSession):
    """Core NATS 真实会话（``nats-py``，非 JetStream）。

    后台线程 ``aegis-nats`` 运行独立 asyncio 事件循环；所有阻塞方法通过
    ``run_coroutine_threadsafe`` 回到该循环执行并带截止时间。``nats`` 包为惰性导入，
    未安装时 :meth:`connect` 抛 ``ConfigurationError("NATS backend requires the nats extra")``。
    """

    def __init__(self, settings) -> None:
        self.settings = settings
        self.config = settings.bus
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._loop_ready = threading.Event()
        self._nc = None
        self._subscriptions: dict[str, object] = {}
        self._status = "DISCONNECTED"
        self._connected = False
        self._counts = {"reconnects": 0, "disconnects": 0}
        self._callback_tls = threading.local()
        self._executor: ThreadPoolExecutor | None = None
        self._server_info: dict | None = None

    def server_info(self) -> dict | None:
        """连接后从服务器 INFO 协议捕获的能力信息（版本/TLS/认证/max_payload/headers）。"""

        with self._lock:
            return dict(self._server_info) if self._server_info else None

    def in_callback_thread(self) -> bool:
        """当前线程是否为入站订阅回调线程（供总线 stop() 规避 drain 自锁）。"""

        return bool(getattr(self._callback_tls, "in_callback", False))

    # -- 后台事件循环 --------------------------------------------------------------
    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lock:
            self._loop = loop
        self._loop_ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                # 专用回调执行器不等待在途回调收尾：超预算回调不得拖住事件循环线程退出
                # （评审 R8：Python 3.11 的默认执行器 shutdown 取消后仍会无超时 join，
                # 必须用自己的执行器 + wait=False 才能保证线程按时结束）。
                with self._lock:
                    executor, self._executor = self._executor, None
                if executor is not None:
                    executor.shutdown(wait=False, cancel_futures=True)
                loop.close()

    def _stop_loop(self) -> None:
        with self._lock:
            loop, thread = self._loop, self._thread

        if loop is not None and loop.is_running():
            def _shutdown() -> None:
                pending = [task for task in asyncio.all_tasks(loop) if not task.done()]

                for task in pending:
                    task.cancel()

                async def _wait() -> None:
                    if pending:
                        await asyncio.wait(pending, timeout=1.0)
                    loop.stop()

                loop.create_task(_wait())

            loop.call_soon_threadsafe(_shutdown)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=self.config.nats_drain_timeout_s)
        with self._lock:
            self._loop = None
            self._thread = None

    def connect(self) -> None:
        with self._lock:
            if self._connected:
                return
        try:
            import nats
        except ImportError as exc:
            raise ConfigurationError("NATS backend requires the nats extra") from exc
        self._loop_ready.clear()
        thread = threading.Thread(target=self._run_loop, name="aegis-nats", daemon=True)
        with self._lock:
            self._thread = thread
        thread.start()
        if not self._loop_ready.wait(self.config.nats_connect_timeout_s):
            self._stop_loop()
            raise EventBusError("NATS 事件循环线程启动超时")
        with self._lock:
            self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="aegis-nats-cb")
        try:
            with self._lock:
                loop = self._loop
            if loop is None or not loop.is_running():  # pragma: no cover - 防御性检查
                raise EventBusError("NATS 事件循环不可用")
            future = asyncio.run_coroutine_threadsafe(self._async_connect(nats), loop)
            future.result(timeout=self.config.nats_connect_timeout_s)
        except CampusAegisError:
            self._stop_loop()
            raise
        except Exception as exc:
            self._stop_loop()
            raise EventBusError("NATS 连接失败") from exc
        with self._lock:
            self._connected = True
            self._status = "CONNECTED"

    async def _async_connect(self, nats_module) -> None:
        cfg = self.config
        kwargs: dict = {
            "servers": cfg.nats_servers,
            "name": cfg.nats_connection_name,
            "allow_reconnect": True,
            "max_reconnect_attempts": cfg.nats_max_reconnect_attempts,
            "reconnect_time_wait": cfg.nats_reconnect_delay_s,
            "ping_interval": cfg.nats_ping_interval_s,
            "drain_timeout": cfg.nats_drain_timeout_s,
            "connect_timeout": cfg.nats_connect_timeout_s,
            "error_cb": self._on_error,
            "disconnected_cb": self._on_disconnected,
            "reconnected_cb": self._on_reconnected,
            "closed_cb": self._on_closed,
        }
        if cfg.nats_tls_enabled:
            kwargs["tls"] = self._tls_option(nats_module)
        if cfg.nats_user:
            kwargs["user"] = cfg.nats_user
            kwargs["password"] = cfg.nats_password.get_secret_value() if cfg.nats_password else None
        elif cfg.nats_token:
            kwargs["token"] = cfg.nats_token.get_secret_value()
        elif cfg.nats_creds_file:
            kwargs[self._creds_keyword(nats_module)] = cfg.nats_creds_file
        self._nc = await nats_module.connect(**kwargs)
        # nats-py 2.x 把 INFO 协议存于私有 `_server_info`（公开 `server_info` 兼容旧版）
        info = getattr(self._nc, "server_info", None) or getattr(self._nc, "_server_info", None)
        if isinstance(info, dict):
            with self._lock:
                self._server_info = dict(info)

    @staticmethod
    def _connect_parameters(nats_module) -> dict:
        try:
            return dict(inspect.signature(nats_module.NATS.connect).parameters)
        except (AttributeError, TypeError, ValueError):
            return {}

    def _tls_option(self, nats_module):
        """按配置构造 TLS 参数。

        默认（未声明 ``SSLContext`` 注解的会话实现/测试替身）传
        ``dict(ca_certs/certfile/keyfile/keyfile_password)``；当底层客户端声明
        ``tls: ssl.SSLContext``（如 nats-py 2.16）时构造等价 SSLContext，
        避免把字典误当上下文使用。
        """

        options: dict[str, str] = {}
        if self.config.nats_ssl_ca_location:
            options["ca_certs"] = self.config.nats_ssl_ca_location
        if self.config.nats_ssl_certificate_location:
            options["certfile"] = self.config.nats_ssl_certificate_location
        if self.config.nats_ssl_key_location:
            options["keyfile"] = self.config.nats_ssl_key_location
        if self.config.nats_ssl_key_password:
            options["keyfile_password"] = self.config.nats_ssl_key_password.get_secret_value()
        tls_parameter = self._connect_parameters(nats_module).get("tls")
        if tls_parameter is None or "SSLContext" not in str(tls_parameter.annotation):
            return options
        context = ssl.create_default_context(cafile=self.config.nats_ssl_ca_location or None)
        if self.config.nats_ssl_certificate_location:
            context.load_cert_chain(
                certfile=self.config.nats_ssl_certificate_location,
                keyfile=self.config.nats_ssl_key_location or None,
                password=(
                    self.config.nats_ssl_key_password.get_secret_value()
                    if self.config.nats_ssl_key_password
                    else None
                ),
            )
        return context

    def _creds_keyword(self, nats_module) -> str:
        parameters = self._connect_parameters(nats_module)
        if "creds" in parameters:
            return "creds"
        if "user_credentials" in parameters:
            return "user_credentials"
        return "creds"

    async def _on_error(self, exc: Exception) -> None:
        logger.warning("NATS 连接错误: %s", exc)

    async def _on_disconnected(self) -> None:
        with self._lock:
            self._connected = False
            self._status = "DISCONNECTED"
            self._counts["disconnects"] += 1

    async def _on_reconnected(self) -> None:
        with self._lock:
            self._connected = True
            self._status = "CONNECTED"
            self._counts["reconnects"] += 1

    async def _on_closed(self) -> None:
        with self._lock:
            self._connected = False
            self._status = "CLOSED"

    # -- 同步桥接 ------------------------------------------------------------------
    def _run(self, coro, timeout: float, message: str):
        with self._lock:
            loop = self._loop
        if loop is None or not loop.is_running():
            coro.close()
            raise EventBusError("NATS 事件循环未运行")
        try:
            future = asyncio.run_coroutine_threadsafe(coro, loop)
            return future.result(timeout=timeout)
        except CampusAegisError:
            raise
        except (TimeoutError, FutureTimeoutError):
            future.cancel()
            raise EventBusError(f"{message}（超时）") from None
        except Exception as exc:
            raise EventBusError(message) from exc

    def _client(self):
        with self._lock:
            nc = self._nc
        if nc is None:
            raise EventBusError("NATS 会话尚未连接")
        return nc

    def publish(
        self,
        subject: str,
        data: bytes,
        *,
        reply: str | None,
        headers: dict[str, str] | None,
        timeout: float,
    ) -> None:
        nc = self._client()
        if not nc.is_connected:
            # 未连接时 nc.publish 只进重连缓冲、nc.flush 是空操作，会误报成功（评审 R0）；
            # 必须快速失败，指令不得静默进入可能被丢弃的缓冲。
            raise EventBusError("NATS 未连接；指令未获服务器确认，投递状态不确定")

        async def _go() -> None:
            await nc.publish(subject, data, reply=reply or "", headers=headers)
            try:
                await nc.flush(timeout=timeout)
            except Exception as exc:
                # FlushTimeoutError 继承 TimeoutError，必须在会话层明确归类为传输失败（评审 R1）
                raise EventBusError("NATS 发布未获服务器确认；投递状态不确定") from exc
            if not nc.is_connected:  # flush 之后再度断连：结果同样不确定，不得误报成功
                raise EventBusError("NATS 发布后连接中断；投递状态不确定")

        self._run(_go(), timeout + 1.0, "NATS 发布未获服务器确认")

    def dispatch(self, subject: str, data: bytes, *, headers: dict[str, str] | None, timeout: float) -> bytes:
        nc = self._client()
        if not nc.is_connected:
            # 断连期间指令不得进入重连缓冲（评审 R2：缓冲指令会在重连后被执行而 ack
            # 无人接收，形成"报失败却执行"）；快速失败并明确投递状态不确定。
            raise EventBusError("NATS 未连接；指令未获服务器确认，投递状态不确定")
        prefix = self.config.nats_inbox_prefix.rstrip(".")
        inbox = f"{prefix}.{uuid.uuid4().hex}"

        async def _go() -> bytes:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout  # 端到端截止：订阅/发布/flush/ack 共用同一预算（评审 P5/R5）
            future: asyncio.Future = loop.create_future()

            async def _reply_handler(message) -> None:
                if future.done():
                    return
                status = (message.headers or {}).get("Status", "") if message.headers else ""
                if status.startswith("503") or not message.data:
                    future.set_exception(CommandNoResponderError("NATS 指令无响应者"))
                    return
                future.set_result(message.data)

            subscription = await nc.subscribe(inbox, cb=_reply_handler)
            try:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise EventBusError("NATS 下发预算在 inbox 订阅后已耗尽；投递状态不确定")
                await nc.publish(subject, data, reply=inbox, headers=headers)
                remaining = deadline - loop.time()
                if remaining <= 0:
                    # 响应者可能已在发布瞬间回复：ack 在手即已确认送达，不得误报不确定
                    if future.done():
                        return future.result()
                    raise EventBusError("NATS 下发预算在发布后已耗尽；投递状态不确定")
                try:
                    await nc.flush(timeout=min(remaining, self.config.nats_publish_timeout_s))
                except Exception as exc:
                    # ack 已到 ⇒ 服务器已收到并投递指令（ack 经同一服务器回传），结果有效
                    if future.done():
                        return future.result()
                    raise EventBusError("NATS 指令发布未获服务器确认；投递状态不确定") from exc
                if future.done():
                    # flush 跨过截止时间但 ack 已到手：优先返回有效 ack，不误报不确定
                    return future.result()
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise EventBusError("NATS 下发预算在 flush 后已耗尽；投递状态不确定")
                try:
                    return await asyncio.wait_for(future, timeout=remaining)
                except asyncio.TimeoutError as exc:
                    raise CommandNoResponderError("NATS 指令在期限内无响应者") from exc
            finally:
                try:
                    await subscription.unsubscribe()
                except Exception:  # 清理失败不掩盖真实结果
                    logger.warning("NATS reply inbox 清理失败 subject=%s", inbox)

        try:
            with self._lock:
                loop = self._loop
            if loop is None or not loop.is_running():
                raise EventBusError("NATS 事件循环未运行")
            future = asyncio.run_coroutine_threadsafe(_go(), loop)
            return future.result(timeout=timeout + 1.0)
        except CommandNoResponderError:
            raise
        except EventBusError:
            raise
        except (TimeoutError, FutureTimeoutError):
            # 事件循环停滞导致整条下发未在期限内完成：属于传输不确定，不是无响应者（评审 R13）
            future.cancel()  # 取消协程，_go 的 finally 会退订 inbox，避免订阅泄漏
            raise EventBusError("NATS 指令下发未在期限内完成；响应状态不确定") from None
        except Exception as exc:
            raise EventBusError("NATS 指令下发失败") from exc

    def _run_callback(self, callback: SessionCallback, subject: str, reply: str | None, headers: dict | None, data: bytes) -> None:
        """在专用执行器线程内调用入站回调。

        回调线程标记必须设在这里（实际执行线程），而不是事件循环线程的协程里，
        否则 stop() 的"回调内跳过 drain"检测恒为 False（评审 R7 复核发现）。
        """

        self._callback_tls.in_callback = True
        try:
            callback(subject, reply, headers, data)
        finally:
            self._callback_tls.in_callback = False

    def subscribe(self, subject: str, callback: SessionCallback) -> None:
        nc = self._client()

        async def _go() -> None:
            async def _cb(message) -> None:
                headers = dict(message.headers) if message.headers else None
                with self._lock:
                    executor = self._executor
                if executor is None:
                    logger.warning("NATS 回调执行器已关闭，丢弃入站消息 subject=%s", subject)
                    return
                try:
                    # 回调会同步等待 publish/flush；必须在事件循环之外执行，
                    # 否则响应者在循环线程内回写 ack 时会自锁直到超时。
                    await asyncio.get_running_loop().run_in_executor(
                        executor, self._run_callback, callback, message.subject, message.reply or None, headers, message.data
                    )
                except Exception:  # 回调异常不得破坏订阅循环
                    logger.exception("NATS 订阅回调异常 subject=%s", subject)

            subscription = await nc.subscribe(subject, cb=_cb)
            with self._lock:
                self._subscriptions[subject] = subscription

        self._run(_go(), self.config.nats_connect_timeout_s, "NATS 订阅建立失败")

    def drain(self, timeout: float) -> None:
        nc = self._client()
        if getattr(nc, "is_closed", False) or not nc.is_connected:
            # 连接已关闭（如重连耗尽 CLOSED）或已断连：无可 drain，正常关停不得报错（评审 R6）
            with self._lock:
                self._connected = False
                self._status = "CLOSED"
            return

        async def _go() -> None:
            await nc.drain()

        # 客户端自身的 drain_timeout 与调用方期限相同，外层需留出收尾余量。
        self._run(_go(), timeout + 1.0, "NATS drain 未在期限内完成")
        with self._lock:
            self._connected = False
            self._status = "CLOSED"

    def close(self) -> None:
        with self._lock:
            nc = self._nc
            self._nc = None
            thread = self._thread
        error: EventBusError | None = None
        if nc is not None and not getattr(nc, "is_closed", False):
            try:
                self._run(nc.close(), self.config.nats_drain_timeout_s, "NATS 连接关闭失败")
            except EventBusError as exc:
                error = exc
        self._stop_loop()
        with self._lock:
            self._connected = False
            self._status = "CLOSED"
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            error = error or EventBusError("NATS 事件循环线程未在期限内退出")
        if error is not None:
            raise error

    def status(self) -> str:
        with self._lock:
            return self._status

    def flush(self, timeout: float) -> None:
        nc = self._client()
        if not nc.is_connected:
            # 未连接时 nats-py 的 flush 是空操作，会误报服务器已确认（评审 R9 就绪探测 TOCTOU）
            raise EventBusError("NATS 未连接；flush 无法获得服务器确认")

        async def _go() -> None:
            await nc.flush(timeout=timeout)

        self._run(_go(), timeout + 1.0, "NATS flush 未获服务器确认")

    def stats(self) -> dict:
        with self._lock:
            return dict(self._counts)
