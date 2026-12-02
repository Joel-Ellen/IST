"""标识符与 Device_UUID 复合实体锚定（设计方案 §5.2.2）。

摒弃"IP 即资产"主键：
    Device_UUID = Hash( MAC || 802.1X_Account || Switch_Port_Fingerprint || TLS_Client_Cert )
多键缺失时按可用键子集降阶锚定并降低置信度（见 `AnchorResult.confidence`）。
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import date

from campus_aegis.core.timeutils import utcnow

# 各锚定键的基础权重（和为 1.0）；缺失键按比例降阶并折算置信度（§5.2.2）
ANCHOR_KEY_WEIGHTS: dict[str, float] = {
    "mac": 0.40,
    "account_8021x": 0.25,
    "switch_port_fingerprint": 0.20,
    "tls_client_cert": 0.15,
}

DEVICE_UUID_PREFIX = "u-"


def _norm(value: str | None) -> str:
    if value is None:
        return ""
    return value.strip().lower().replace("-", ":") if ":" in value or "-" in value else value.strip().lower()


def build_device_uuid(
    mac: str | None = None,
    account_8021x: str | None = None,
    switch_port_fingerprint: str | None = None,
    tls_client_cert: str | None = None,
) -> str:
    """计算 Device_UUID（稳定、可复算）。

    Args:
        mac: 设备 MAC（多网卡时取管理口/首个稳定 MAC）。
        account_8021x: 802.1X 实名账号（学工号）。
        switch_port_fingerprint: 接入交换机端口指纹，形如 `switch_id/port`。
        tls_client_cert: TLS 客户端证书指纹（SHA-256）。

    Returns:
        形如 `u-<16 hex>` 的稳定标识。全部键缺失时抛出 ValueError。
    """

    keys = {
        "mac": _norm(mac),
        "account_8021x": _norm(account_8021x),
        "switch_port_fingerprint": _norm(switch_port_fingerprint),
        "tls_client_cert": _norm(tls_client_cert),
    }
    material = "|".join(f"{k}={keys[k]}" for k in sorted(keys))
    if not any(keys.values()):
        raise ValueError("Device_UUID 至少需要一个锚定键（MAC / 802.1X 账号 / 交换机端口指纹 / TLS 客户端证书）")
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return f"{DEVICE_UUID_PREFIX}{digest}"


@dataclass(slots=True)
class AnchorResult:
    """降阶锚定结果。"""

    device_uuid: str
    used_keys: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    confidence: float = 1.0
    degraded: bool = False


def anchor_entity(
    mac: str | None = None,
    account_8021x: str | None = None,
    switch_port_fingerprint: str | None = None,
    tls_client_cert: str | None = None,
) -> AnchorResult:
    """按可用键子集降阶锚定并折算置信度（§5.2.2）。"""

    candidates = {
        "mac": mac,
        "account_8021x": account_8021x,
        "switch_port_fingerprint": switch_port_fingerprint,
        "tls_client_cert": tls_client_cert,
    }
    used = [k for k, v in candidates.items() if v]
    missing = [k for k in candidates if k not in used]
    if not used:
        raise ValueError("无任何可用锚定键")
    coverage = sum(ANCHOR_KEY_WEIGHTS[k] for k in used)
    # MAC 是最低要求键：缺失 MAC 时进一步降权（IP/租约漂移场景易产生重复实体）
    confidence = coverage if "mac" in used else coverage * 0.7
    return AnchorResult(
        device_uuid=build_device_uuid(**candidates),  # type: ignore[arg-type]
        used_keys=used,
        missing_keys=missing,
        confidence=round(min(confidence, 1.0), 4),
        degraded=len(missing) > 0,
    )


def new_trace_id() -> str:
    """全链路 trace_id（§7.3）。"""

    return f"tr-{uuid.uuid4().hex}"


def new_task_id(day: date | None = None, seq: int | None = None) -> str:
    """任务契约 ID，形如 `T-20261015-0001`（附录 B）。"""

    d = day or utcnow().date()
    s = seq if seq is not None else uuid.uuid4().int % 10000
    return f"T-{d.strftime('%Y%m%d')}-{s:04d}"


def new_event_id(prefix: str = "ev") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def idempotency_key(task_id: str, step_index: int, tool: str | None = None) -> str:
    """工具幂等键 = task_id + step（§6.2 可靠性工程）。"""

    base = f"{task_id}:{step_index}"
    return f"{base}:{tool}" if tool else base


def fingerprint_text(text: str, length: int = 16) -> str:
    """通用文本指纹（banner/DOM/响应体去重与哈希留痕）。"""

    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:length]