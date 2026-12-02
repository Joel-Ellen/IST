"""网络与物理空间实体（附录 A：IPAddress / NetworkSession / SecurityZone / Space / SwitchPort）。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import Field

from campus_aegis.core.types import Json
from campus_aegis.models.base import AegisModel, TemporalMixin


class IPAddress(AegisModel):
    """IP 地址实体（时序边 ASSIGNED_IP 的载体，§5.2.2）。"""

    ip: str
    version: Literal["v4", "v6"] = "v4"
    slaac_bool: bool = False  # IPv6 SLAAC 映射（§4.4 #4）
    vlan: int | None = None
    subnet: str | None = None


class NetworkSession(TemporalMixin):
    """网络会话（V1.1 新增实体，附录 A）。"""

    session_id: str
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str = "tcp"
    ja4: str | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    bytes_up: int = 0
    bytes_down: int = 0
    packets_up: int = 0
    packets_down: int = 0
    periodicity: dict[str, Any] = Field(default_factory=dict)  # 主周期/谐波能量比/抖动率（§5.1.1 模态二）
    device_uuid: str | None = None


class ZoneType(str, Enum):
    """安全域类型（§5.8.1 默认策略）。"""

    TEACHING = "teaching"
    RESEARCH = "research"
    IOT = "iot"
    MANAGEMENT = "management"
    DMZ = "dmz"
    DC = "datacenter"


class SecurityZone(AegisModel):
    """安全域（V1.1 新增实体，附录 A）。"""

    zone_id: str
    name: str
    zone_type: ZoneType = ZoneType.TEACHING
    cidr_list: list[str] = Field(default_factory=list)
    zerotrust_policy_group: str | None = None
    microsegmentation: bool = True
    default_policy: str = "deny_in_allow_out"  # IoT 专网默认白名单只出不进


class Space(AegisModel):
    """物理空间（楼宇/楼层/房间，§5.3 物理空间维）。"""

    space_id: str
    campus: str | None = None
    building: str | None = None
    floor: str | None = None
    room: str | None = None
    lab_name: str | None = None
    geo: Json = Field(default_factory=dict)


class SwitchPort(AegisModel):
    """接入交换机端口（物理定位与影子比对，§4.4 #2 / §5.3）。"""

    port_id: str
    switch_id: str
    port: str
    vlan: int | None = None
    patch_panel: str | None = None  # 配线架映射（HAN 元路径一跳）
    poe_watt: float | None = None
    mac_table: list[str] = Field(default_factory=list)
    lldp_neighbor: str | None = None


class AccessPoint(AegisModel):
    """无线 AP（RSSI 三边测量定位，§5.3）。"""

    ap_id: str
    building: str | None = None
    floor: str | None = None
    mac: str | None = None
    channel: int | None = None
    rogue: bool = False  # 未注册 AP（§5.1.3 第 4 路差分）