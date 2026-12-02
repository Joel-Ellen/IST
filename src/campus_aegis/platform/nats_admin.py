"""NATS 指令通道预检（设计方案 §4.2 L2 / §6.2 消息总线 / §5.8.2 快路径下发）。

Core NATS 采用请求/响应模型承载低延迟指令：主题无需（也无法）像 Kafka 那样预置。
本工具只做诚实的能力核验：

- 连接真实服务器并读取 ``server_info()``（版本 / TLS / 认证 / max_payload / headers）；
- 校验生产档的 TLS 与 headers 支持（版本 >= 2.2）；
- 校验配置的消息上限与服务器 ``max_payload`` 匹配；
- 逐一校验指令命名空间内的主题（``aegis.cmd`` 及其子主题）符合总线契约。

``provision`` 不创建任何主题，而是明确告知 Core NATS 无需预置——不假装外部系统已变更。
"""

from __future__ import annotations

import argparse
import inspect
import json
import re
import sys

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import CampusAegisError, ConfigurationError, ValidationError
from campus_aegis.core.events import EventBusTopic

#: 服务器信息中必须稳定输出的字段（缺失时补 None，保证 JSON 结构稳定）。
SERVER_FIELDS = ("version", "cluster", "max_payload", "tls_required", "auth_required", "headers")

#: 与总线一致的主题语法（不允许 NATS 通配符 ``*`` / ``>``）。
SUBJECT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")

#: Core NATS headers 自 2.2 起支持（生产档要求）。
MIN_HEADER_VERSION = (2, 2)

#: 集成测试/演练使用的固定子主题。
INTEGRATION_SUBJECT = "aegis.cmd.integration"


def _command_subjects() -> list[str]:
    """返回本平台使用的指令主题清单（去重且保持顺序）。"""

    from campus_aegis.zerotrust.pep.registry import TOOL_TO_PEP

    base = EventBusTopic.COMMAND_LOW_LATENCY.value
    subjects = [base]
    subjects.extend(f"{base}.{tool}" for tool in TOOL_TO_PEP)
    subjects.append(INTEGRATION_SUBJECT)
    return list(dict.fromkeys(subjects))


def _accepts_session_factory(bus_class) -> bool:
    """检测 NatsCommandBus 是否接受 ``session_factory=`` 注入（决定构造方式）。"""

    try:
        parameters = inspect.signature(bus_class).parameters
    except (TypeError, ValueError):
        return True
    if "session_factory" in parameters:
        return True
    return any(item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values())


def _impl_session_factory(settings):
    """用真实 `NatsSessionImpl` 构造会话，以便预检时读取 server_info。"""

    try:
        from campus_aegis.platform.nats_bus import NatsSessionImpl
    except (ImportError, AttributeError):
        return None
    # 构造签名以组件 1 的实现为准；仅对参数个数做保守兼容，不吞掉其它异常。
    try:
        signature = inspect.signature(NatsSessionImpl)
    except (TypeError, ValueError):
        signature = None
    takes_settings = True
    if signature is not None:
        positional = [
            item
            for item in signature.parameters.values()
            if item.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD}
        ]
        takes_settings = bool(positional) or "settings" in signature.parameters

    def factory(*_args, **_kwargs):
        return NatsSessionImpl(settings) if takes_settings else NatsSessionImpl()

    return factory


def _capturing_factory(factory, captured: dict) -> object:
    """包装工厂并记录被总线创建的会话，避免依赖总线私有属性。"""

    def build(*args, **kwargs):
        session = factory(*args, **kwargs)
        captured["session"] = session
        return session

    return build


def _build_bus(settings, session_factory):
    """构造 NatsCommandBus；返回总线与捕获到的会话字典。"""

    try:
        from campus_aegis.platform.nats_bus import NatsCommandBus
    except ImportError as exc:  # pragma: no cover - 组件 1 应提供该模块
        raise ConfigurationError("NATS 指令通道实现缺失：需要 campus_aegis.platform.nats_bus") from exc

    captured: dict = {}
    factory = session_factory if session_factory is not None else _impl_session_factory(settings)
    if factory is not None and _accepts_session_factory(NatsCommandBus):
        return NatsCommandBus(settings, session_factory=_capturing_factory(factory, captured)), captured
    return NatsCommandBus(settings), captured


def _server_info_attr(target):
    """安全读取 ``server_info``（方法或属性；缺失/异常返回 None）。"""

    try:
        return getattr(target, "server_info", None)
    except Exception:
        return None


def _has_server_info(target) -> bool:
    return _server_info_attr(target) is not None


def _resolve_server_source(bus, captured: dict):
    """定位可提供 server_info 的对象：优先捕获的真实会话，其次总线公开/私有属性。"""

    session = captured.get("session")
    if session is not None:
        return session
    for name in ("session", "_session", "_nats_session", "_session_impl"):
        candidate = getattr(bus, name, None)
        if candidate is not None and _has_server_info(candidate):
            return candidate
    if _has_server_info(bus):
        return bus
    return None


def _read_server_info(target) -> dict | None:
    """读取 server_info；返回 dict，缺失/非法时返回 None。"""

    value = _server_info_attr(target)
    if callable(value):
        try:
            value = value()
        except Exception:
            return None
    return value if isinstance(value, dict) else None


def _server_payload(info: dict | None) -> dict:
    """把 server_info 规范化为稳定结构；缺失字段补 None（不丢真实字段）。"""

    server = dict(info) if info is not None else {}
    for field in SERVER_FIELDS:
        server.setdefault(field, None)
    return server


def _as_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _version_tuple(version):
    if not isinstance(version, str):
        return None
    match = re.match(r"\s*(\d+)\.(\d+)", version)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def _validate_server(settings, info: dict | None, notes: list[str]) -> dict:
    """校验服务器能力；返回 checks 片段。生产档不因字段缺失而跳过校验。"""

    production = settings.app.runtime_profile == "production"
    max_message_bytes = settings.bus.nats_max_message_bytes
    server = _server_payload(info)

    max_payload = _as_int(server.get("max_payload"))
    max_payload_ok = None if max_payload is None else max_payload >= max_message_bytes
    if max_payload_ok is False:
        raise ConfigurationError(
            f"NATS 服务器 max_payload={max_payload} 小于 bus.nats_max_message_bytes={max_message_bytes}"
        )

    version = server.get("version")
    parsed_version = _version_tuple(version)
    version_ok = None if parsed_version is None else parsed_version >= MIN_HEADER_VERSION
    headers_value = server.get("headers")
    headers_ok = None if headers_value is None else bool(headers_value)

    if production:
        if info is None:
            raise ConfigurationError(
                "生产档 NATS 预检无法读取 server_info：请确认使用真实 NatsSessionImpl 会话（测试替身仅限单测）"
            )
        if server.get("tls_required") is not True:
            raise ConfigurationError("生产档 NATS 要求服务器 tls_required=True（并配置 bus.nats_tls_enabled=True）")
        if server.get("auth_required") is not True:
            raise ConfigurationError(
                "生产档 NATS 要求服务器 auth_required=True（指令通道必须认证，并配置 bus.nats_user/nats_token/nats_creds_file）"
            )
        if not version_ok:
            raise ConfigurationError(
                f"生产档 NATS 要求服务器版本 >= 2.2（headers 支持），实际为 {version!r}"
            )
        if headers_ok is False:
            raise ConfigurationError("生产档 NATS 要求 headers 支持（服务器 server_info.headers=False）")

    return {
        "runtime_profile": settings.app.runtime_profile,
        "max_payload": max_payload,
        "max_message_bytes": max_message_bytes,
        "max_payload_ok": max_payload_ok,
        "tls_required": server.get("tls_required"),
        "auth_required": server.get("auth_required"),
        "headers": headers_value,
        "headers_supported": headers_ok,
        "server_version": version,
        "server_version_ok": version_ok,
    }


def _fallback_validate_subject(subject: str) -> None:
    """总线未暴露校验方法时的本地兜底（与总线契约一致）。"""

    base = EventBusTopic.COMMAND_LOW_LATENCY.value
    if not isinstance(subject, str) or not subject or len(subject) > 255 or SUBJECT_PATTERN.fullmatch(subject) is None:
        raise ValidationError(f"NATS 主题非法（不支持通配符且长度须 <=255）: {subject!r}")
    if subject != base and not subject.startswith(f"{base}."):
        raise ValidationError(f"NATS 指令主题必须位于 {base} 命名空间: {subject}")


def _validate_subject(bus, subject: str, notes: list[str]) -> None:
    """优先调用总线自身的主题校验；缺失时使用本地兜底并记录补充需求。"""

    for name in ("validate_subject", "_validate_subject", "_subject", "_topic", "_validate_topic"):
        validator = getattr(bus, name, None)
        if callable(validator):
            validator(subject)
            return
    note = "NatsCommandBus 未暴露主题校验方法，已使用本地命名空间校验；建议组件 1 提供 validate_subject()"
    if note not in notes:
        notes.append(note)
    _fallback_validate_subject(subject)


def manage_check(settings, session_factory=None, subjects: list[str] | None = None) -> dict:
    """连接 NATS 服务器并执行预检。

    Args:
        settings: 平台配置（读取 ``settings.bus.nats_*`` 与运行时档位）。
        session_factory: 测试注入的会话工厂；为空时使用真实 `NatsSessionImpl`。
        subjects: 待校验的指令主题；为空时使用平台标准清单（测试可注入非法主题）。

    Returns:
        ``{"server": {...}, "subjects": [...], "checks": {...}}``；仅在信息缺失时附加 ``notes``。

    Raises:
        ConfigurationError: 生产档 TLS/版本/max_payload 不满足，或无法完成预检。
        ValidationError: 指令主题不符合总线契约。
        EventBusError: 连接、启动或关闭失败。
    """

    subjects = _command_subjects() if subjects is None else list(subjects)
    notes: list[str] = []
    bus, captured = _build_bus(settings, session_factory)
    started = False
    try:
        bus.start()
        started = True
        source = _resolve_server_source(bus, captured)
        info = _read_server_info(source) if source is not None else None
        if info is None:
            notes.append("未获取到 NATS server_info（真实 NatsSessionImpl 连接后应提供服务器能力信息）")
        checks = _validate_server(settings, info, notes)
        for subject in subjects:
            _validate_subject(bus, subject, notes)
        checks["subject_count"] = len(subjects)
        checks["subjects_validated"] = len(subjects)
        result = {"server": _server_payload(info), "subjects": subjects, "checks": checks}
        if notes:
            result["notes"] = notes
        return result
    except CampusAegisError:
        raise
    except Exception as exc:
        raise ConfigurationError("NATS 预检失败：请检查服务器可达性、TLS 与凭据配置") from exc
    finally:
        if started:
            # 保留主异常：仅在没有异常在途时，stop() 的失败才成为预检失败。
            primary_error = sys.exc_info()[0]
            try:
                bus.stop()
            except Exception:
                if primary_error is None:
                    raise


def provision(settings, session_factory=None) -> None:
    """Core NATS 无需预置主题；明确拒绝假装创建。"""

    raise ConfigurationError(
        "NATS Core 指令通道无需预置主题（请求/响应模型）；请使用 check 验证服务器与配置"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "provision"])
    args = parser.parse_args()
    try:
        if args.action == "check":
            print(json.dumps(manage_check(load_settings())))
        else:
            provision(load_settings())
    except CampusAegisError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
