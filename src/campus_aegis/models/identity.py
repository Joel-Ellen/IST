"""身份与组织实体（附录 A：Account / Person / Organization；§4.4 #5 NAC/RADIUS）。"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from campus_aegis.models.base import AegisModel, TemporalMixin


class AccountType(str, Enum):
    STAFF = "staff"  # 教职工
    STUDENT = "student"  # 学生
    GUEST = "guest"  # 访客
    SERVICE = "service"  # 服务账号
    DEVICE = "device"  # 设备证书账号


class Person(AegisModel):
    person_id: str
    name_pseudo: str | None = None  # 经 Presidio 假名化后的姓名（§5.9）
    org_id: str | None = None
    title: str | None = None
    role: str | None = None
    research_group: str | None = None
    contact_pseudo: dict[str, Any] = Field(default_factory=dict)


class Account(TemporalMixin):
    """802.1X / 统一身份账号（设备-身份强绑定）。"""

    account_id: str
    sid: str | None = None
    principal: str | None = None  # 学工号（脱敏后）
    account_type: AccountType = AccountType.STAFF
    person_id: str | None = None
    role: str | None = None
    vlan: int | None = None
    mfa_enabled: bool = False
    status: str = "active"


class Organization(AegisModel):
    """组织树（学院/部门/课题组，§4.4 #12）。"""

    org_id: str
    name: str
    parent_id: str | None = None
    org_type: str = "department"
    responsible_person_id: str | None = None
    spaces: list[str] = Field(default_factory=list)