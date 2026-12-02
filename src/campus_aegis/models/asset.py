"""资产与设备实体（附录 A：Asset / Interface / Service / Software / IPAddress）。

资产类别覆盖测试集 10 类（§7.1），并保留 `other` 以支持长尾设备。
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from campus_aegis.core.constants import AssetStatus
from campus_aegis.core.types import Confidence, Criticality
from campus_aegis.models.base import AegisModel, EvidenceMixin, TemporalMixin


class AssetType(str, Enum):
    """10 类资产（§7.1 测试集资产类别）。"""

    WIRED_SWITCH_ROUTER = "wired_switch_router"  # 有线交换/路由
    WIRELESS_AP_CONTROLLER = "wireless_ap_controller"  # 无线 AP/控制器
    DC_SERVER = "dc_server"  # 数据中心服务器
    OFFICE_MOBILE_TERMINAL = "office_mobile_terminal"  # 办公与移动终端
    GENERIC_IOT_SENSOR = "generic_iot_sensor"  # 通用 IoT 传感器
    SECURITY_CAMERA = "security_camera"  # 安防摄像头
    ACCESS_CONTROLLER = "access_controller"  # 门禁控制器
    LAB_INSTRUMENT = "lab_instrument"  # 实验室科研仪器
    BUILDING_HVAC_METER = "building_hvac_meter"  # 智能楼宇空调/电表
    SELF_SERVICE_KIOSK = "self_service_kiosk"  # 自助打印/教务一体机
    OTHER = "other"


class DeviceIdentity(AegisModel):
    """设备标识集合（Device_UUID 锚定输入，§5.2.2）。"""

    device_uuid: str
    macs: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    serial: str | None = None
    account_8021x: str | None = None
    switch_port_fingerprint: str | None = None
    tls_client_cert_fingerprint: str | None = None
    oui_vendor_hint: str | None = None
    hostname: str | None = None
    anchor_confidence: Confidence = 1.0
    anchor_degraded: bool = False


class Interface(AegisModel):
    """网络接口（附录 A：port, proto, banner_hash）。"""

    interface_id: str
    name: str | None = None
    mac: str | None = None
    mtu: int | None = None
    speed_mbps: int | None = None
    admin_up: bool | None = None
    oper_up: bool | None = None
    poe_watt: float | None = None  # PoE 供电功率特征（§4.4 #2）


class Service(AegisModel):
    """服务（端口/协议/横幅/版本）。"""

    service_id: str
    port: int
    protocol: str = "tcp"
    banner_hash: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None
    tls: dict[str, Any] = Field(default_factory=dict)  # 证书链 / JA4 / SNI


class Software(AegisModel):
    """软件/固件（用于被动 CVE 匹配，§5.4.1）。"""

    software_id: str
    name: str
    version: str | None = None
    vendor: str | None = None
    cpe: str | None = None
    sbom_source: str | None = None  # trivy / osquery / wazuh


class Asset(EvidenceMixin, TemporalMixin):
    """资产台账实体（NetBox 为 SSOT，§4.2 L3）。

    Attributes:
        criticality: 1–5 重要度（NetBox 重要度 × 图中心度参与 Rctx，§5.4.3）。
        status: 纳管/影子/隔离/候选/退役。
        profile: 五维全息画像（§5.3），键见 `profiling.five_dimensions.ProfileDimension`。
    """

    asset_id: str
    device_uuid: str
    name: str | None = None
    type: AssetType = AssetType.OTHER
    vendor: str | None = None
    model: str | None = None
    os: str | None = None
    firmware: str | None = None
    serial: str | None = None
    criticality: Criticality = 3
    status: AssetStatus = AssetStatus.CANDIDATE
    identity: DeviceIdentity | None = None
    interfaces: list[Interface] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    software: list[Software] = Field(default_factory=list)
    zone_id: str | None = None
    space_id: str | None = None
    owner_org_id: str | None = None
    responsible_person_id: str | None = None
    profile: dict[str, Any] = Field(default_factory=dict)
    modality_evidence: dict[str, Any] = Field(default_factory=dict)  # xstat/xfreq/xprobe/gcorr 命中详情
    managed_since: str | None = None
    ledger_source: str | None = None  # netbox / itsm / discovered

    @property
    def is_shadow(self) -> bool:
        return self.status == AssetStatus.SHADOW