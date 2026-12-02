"""NATS 指令通道预检：服务器能力、生产档门槛与主题契约（§4.2 / §6.2 / §5.8.2）。

全部使用注入的 FakeSession，不依赖真实 NATS 服务器，也不假装外部系统已接入。
"""

from __future__ import annotations

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import CommandNoResponderError, ConfigurationError, ValidationError
from campus_aegis.platform.nats_admin import manage_check, provision
from campus_aegis.platform.nats_bus import NatsSession

BASE = "aegis.cmd"


class FakeSession(NatsSession):
    """满足 ``NatsSession`` 固定签名的测试替身；``server_info`` 可编程。"""

    def __init__(self, server_info: dict | None = None) -> None:
        self._server_info = server_info
        self.connected = False
        self.drained = False
        self.closed = False
        self.subscriptions: dict[str, object] = {}

    def connect(self) -> None:
        self.connected = True

    def publish(self, subject, data, *, reply, headers, timeout) -> None:
        return None

    def dispatch(self, subject, data, *, timeout) -> bytes:
        raise CommandNoResponderError("test fake has no responder")

    def subscribe(self, subject, callback) -> None:
        self.subscriptions[subject] = callback

    def drain(self, timeout) -> None:
        self.drained = True

    def close(self) -> None:
        self.closed = True

    def status(self) -> str:
        return "CONNECTED" if self.connected and not self.closed else "CLOSED"

    def flush(self, timeout) -> None:
        return None

    def stats(self) -> dict:
        return {"reconnects": 0, "disconnects": 0}

    def server_info(self) -> dict | None:
        return self._server_info


def local_settings():
    settings = load_settings()
    settings.app.runtime_profile = "local"
    settings.bus.nats_tls_enabled = False
    return settings


def production_settings():
    settings = load_settings()
    settings.app.runtime_profile = "production"
    settings.bus.nats_tls_enabled = True
    settings.bus.nats_token = "test-token"
    return settings


def healthy_info(**overrides) -> dict:
    info = {
        "version": "2.10.0",
        "max_payload": 1048576,
        "tls_required": False,
        "auth_required": False,
        "headers": True,
    }
    info.update(overrides)
    return info


def factory_for(info: dict | None, sessions: list[FakeSession]):
    def build() -> FakeSession:
        session = FakeSession(info)
        sessions.append(session)
        return session

    return build


def test_check_reports_server_capabilities_and_command_subjects():
    settings = local_settings()
    sessions: list[FakeSession] = []
    info = healthy_info(version="2.10.3", max_payload=1048576, tls_required=False)

    result = manage_check(settings, session_factory=factory_for(info, sessions))

    server = result["server"]
    assert server["version"] == "2.10.3"
    assert server["max_payload"] == 1048576
    assert server["tls_required"] is False
    assert server["headers"] is True
    assert server["auth_required"] is False

    subjects = result["subjects"]
    assert BASE in subjects
    assert f"{BASE}.packetfence.coa" in subjects
    assert f"{BASE}.cilium.ebpf_policy" in subjects
    assert all(subject == BASE or subject.startswith(f"{BASE}.") for subject in subjects)
    assert result["checks"]["subject_count"] == len(subjects)
    assert result["checks"]["subjects_validated"] == len(subjects)
    assert result["checks"]["max_payload_ok"] is True

    assert sessions[0].connected and sessions[0].drained and sessions[0].closed


def test_check_rejects_server_max_payload_below_configuration():
    settings = local_settings()
    settings.bus.nats_max_message_bytes = 4096
    info = healthy_info(max_payload=1024)

    with pytest.raises(ConfigurationError, match="max_payload"):
        manage_check(settings, session_factory=factory_for(info, []))


def test_production_requires_tls_on_server():
    settings = production_settings()
    info = healthy_info(version="2.10.0", tls_required=False, auth_required=True, headers=True)

    with pytest.raises(ConfigurationError, match="tls_required"):
        manage_check(settings, session_factory=factory_for(info, []))


def test_production_requires_authentication_on_server():
    settings = production_settings()
    info = healthy_info(version="2.10.0", tls_required=True, auth_required=False, headers=True)

    with pytest.raises(ConfigurationError, match="auth_required"):
        manage_check(settings, session_factory=factory_for(info, []))


def test_production_rejects_server_without_header_support_version():
    settings = production_settings()
    info = healthy_info(version="2.1.9", tls_required=True, auth_required=True, headers=True)

    with pytest.raises(ConfigurationError, match=r"2\.2"):
        manage_check(settings, session_factory=factory_for(info, []))


def test_production_accepts_compliant_server():
    settings = production_settings()
    info = healthy_info(version="2.10.0", tls_required=True, auth_required=True, headers=True)

    result = manage_check(settings, session_factory=factory_for(info, []))

    assert result["checks"]["server_version_ok"] is True
    assert result["checks"]["headers_supported"] is True


def test_provision_refuses_to_pretend_topics_were_created():
    settings = local_settings()

    with pytest.raises(ConfigurationError, match="无需预置"):
        provision(settings)


@pytest.mark.parametrize(
    "subject",
    ["aegis.events", f"{BASE}.*", f"{BASE}.bad subject", ""],
    ids=["outside-namespace", "wildcard", "invalid-syntax", "empty"],
)
def test_check_rejects_injected_invalid_subjects(subject):
    settings = local_settings()
    info = healthy_info()

    with pytest.raises(ValidationError):
        manage_check(
            settings,
            session_factory=factory_for(info, []),
            subjects=[BASE, subject],
        )


def test_check_rejects_injected_subject_outside_namespace_via_bus_validator():
    settings = local_settings()
    info = healthy_info()

    with pytest.raises(ValidationError, match="命名空间"):
        manage_check(
            settings,
            session_factory=factory_for(info, []),
            subjects=["aegis.cmd", "aegis.events.raw"],
        )
