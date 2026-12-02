"""策略决策点 PDP（设计方案 §5.8.1：Keycloak 身份源 + Apache Casbin ABAC）。

框架阶段：`MemoryPdp` 读取 `config/policies/casbin_policy.csv` 做前缀/通配匹配（默认拒绝）；
生产：`CasbinPdp` 加载 `casbin_model.conf` 由 Casbin Enforcer 决策。
"""

from __future__ import annotations

import csv
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from pydantic import Field

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)


class PolicyDecision(AegisModel):
    """PDP 决策结果。"""

    subject: str
    domain: str
    object: str
    action: str
    effect: str = "deny"  # allow / deny
    reason: str = "default_deny"
    matched_policy: str | None = None
    obligations: dict[str, Any] = Field(default_factory=dict)  # 附加义务：MFA/审批/限流

    @property
    def allowed(self) -> bool:
        return self.effect == "allow"


class Pdp(ABC):
    """PDP 接口。"""

    backend: str = "abstract"

    @abstractmethod
    def decide(self, *, subject: str, domain: str, object: str, action: str) -> PolicyDecision: ...

    @abstractmethod
    def policies(self) -> list[dict[str, Any]]: ...


def _match_object(pattern: str, value: str) -> bool:
    """keyMatch2 风格匹配：`/api/v1/playbooks/*` 匹配 `/api/v1/playbooks/pb1/run`。"""

    if pattern == value:
        return True
    if pattern.endswith("/*"):
        return value.startswith(pattern[:-1])
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return False


class MemoryPdp(Pdp):
    """内存 PDP（读取 casbin_policy.csv，默认拒绝 + deny 优先）。"""

    backend = "memory"

    def __init__(self, settings: Settings | None = None, *, policy_path: str | Path | None = None) -> None:
        self.settings = settings
        path = Path(policy_path or (settings.zerotrust.casbin_policy_path if settings else "config/policies/casbin_policy.csv"))
        self._policies: list[dict[str, str]] = []
        self._roles: dict[str, list[str]] = {}
        if path.exists():
            self._load(path)
        else:
            logger.warning("策略文件不存在，PDP 将默认拒绝所有请求: %s", path)

    def _load(self, path: Path) -> None:
        with path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.reader(fh):
                if not row or row[0].strip().startswith("#") or not row[0].strip():
                    continue
                kind = row[0].strip()
                values = [v.strip() for v in row[1:]]
                if kind == "p" and len(values) >= 5:
                    self._policies.append(
                        {"sub": values[0], "dom": values[1], "obj": values[2], "act": values[3], "eft": values[4]}
                    )
                elif kind == "g" and len(values) >= 2:
                    self._roles.setdefault(values[0], []).append(values[1])
        logger.info("PDP 策略加载完成: %d 条 p 规则，%d 个角色映射", len(self._policies), len(self._roles))

    def _subjects(self, subject: str) -> list[str]:
        return [subject, *self._roles.get(subject, [])]

    def decide(self, *, subject: str, domain: str, object: str, action: str) -> PolicyDecision:
        subjects = self._subjects(subject)
        matched_allow: dict[str, str] | None = None
        for policy in self._policies:
            if policy["sub"] not in subjects or policy["dom"] != domain:
                continue
            if not _match_object(policy["obj"], object):
                continue
            if not _match_action(policy["act"], action):
                continue
            if policy["eft"] == "deny":
                return PolicyDecision(
                    subject=subject, domain=domain, object=object, action=action, effect="deny",
                    reason="explicit_deny", matched_policy=str(policy),
                )
            matched_allow = policy
        if matched_allow:
            return PolicyDecision(
                subject=subject, domain=domain, object=object, action=action, effect="allow",
                reason="policy_allow", matched_policy=str(matched_allow),
                obligations=self._obligations(subject, action, object),
            )
        return PolicyDecision(subject=subject, domain=domain, object=object, action=action, effect="deny", reason="default_deny")

    @staticmethod
    def _obligations(subject: str, action: str, object: str) -> dict[str, Any]:
        obligations: dict[str, Any] = {}
        if action == "execute" and "playbook" in object:
            obligations["approval_required"] = True
            obligations["dual_machine_sign"] = subject in {"responder", "orchestrator"}
        if "pii" in object:
            obligations["purpose_tag_required"] = True
        return obligations

    def policies(self) -> list[dict[str, Any]]:
        return [{"type": "p", **p} for p in self._policies] + [{"type": "g", "sub": k, "role": v} for k, v in self._roles.items()]


def _match_action(pattern: str, action: str) -> bool:
    import re

    if pattern == action:
        return True
    if "(" in pattern and ")" in pattern:
        try:
            return re.fullmatch(pattern, action) is not None
        except re.error:
            return False
    return False


class CasbinPdp(Pdp):
    """Casbin Enforcer PDP（§5.8.1 / §9；模型与策略文件见 config/policies/）。"""

    backend = "casbin"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.model_path = self._resolve(settings.zerotrust.casbin_model_path, settings)
        self.policy_path = self._resolve(settings.zerotrust.casbin_policy_path, settings)
        self._enforcer = self._build_enforcer()

    @staticmethod
    def _resolve(configured: str, settings: Settings) -> Path:
        path = Path(configured).expanduser()
        return path if path.is_absolute() else settings.config_dir.parent / path

    def _build_enforcer(self):
        try:
            import casbin
        except ImportError as exc:
            raise ConfigurationError("Casbin PDP requires the policy extra（pip install casbin）") from exc
        for path in (self.model_path, self.policy_path):
            if not path.exists():
                raise ConfigurationError(f"Casbin PDP 策略文件缺失: {path}")
        try:
            enforcer = casbin.Enforcer(str(self.model_path), str(self.policy_path))
        except Exception as exc:  # 模型/策略语法错误必须在启动期暴露
            raise ConfigurationError(f"Casbin PDP 初始化失败: {exc}") from exc
        logger.info("Casbin PDP 已加载: model=%s policy=%s", self.model_path.name, self.policy_path.name)
        return enforcer

    def decide(self, *, subject: str, domain: str, object: str, action: str) -> PolicyDecision:
        """Enforcer 决策（deny 优先、默认拒绝由模型 policy_effect 保证）。"""

        try:
            allowed = bool(self._enforcer.enforce(subject, domain, object, action))
        except Exception as exc:  # 决策异常按默认拒绝处理并记录（不放大权限）
            logger.error("Casbin 决策异常 subject=%s obj=%s act=%s err=%s", subject, object, action, exc)
            return PolicyDecision(subject=subject, domain=domain, object=object, action=action,
                                  effect="deny", reason="casbin_error")
        return PolicyDecision(
            subject=subject, domain=domain, object=object, action=action,
            effect="allow" if allowed else "deny",
            reason="casbin_allow" if allowed else "casbin_default_deny",
            obligations=self._obligations(subject, action, object) if allowed else {},
        )

    @staticmethod
    def _obligations(subject: str, action: str, object: str) -> dict[str, Any]:
        obligations: dict[str, Any] = {}
        if action == "execute" and "playbook" in object:
            obligations["approval_required"] = True
            obligations["dual_machine_sign"] = subject in {"responder", "orchestrator"}
        if "pii" in object:
            obligations["purpose_tag_required"] = True
        return obligations

    def policies(self) -> list[dict[str, Any]]:
        rows = [{"type": "p", "sub": rule[0], "dom": rule[1], "obj": rule[2],
                 "act": rule[3], "eft": rule[4]} for rule in self._enforcer.get_policy() if len(rule) >= 5]
        rows += [{"type": "g", "sub": pair[0], "role": pair[1]}
                 for pair in self._enforcer.get_grouping_policy() if len(pair) >= 2]
        return rows

    def enforcer(self):
        """返回底层 casbin.Enforcer（运维脚本/热更新使用）。"""

        return self._enforcer

    def reload(self) -> None:
        """重新加载策略文件（策略更新后热生效）。"""

        self._enforcer.load_policy()


def build_pdp(settings: Settings) -> Pdp:
    if settings.zerotrust.pdp_backend == "casbin":
        return CasbinPdp(settings)
    return MemoryPdp(settings)