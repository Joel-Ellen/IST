"""第一阶段（无 Agent 设备）：指纹定向 Nuclei 检测（设计方案 §5.4.1）。

按 §5.1 精确设备指纹 **定向抽取** 对应产品标签的 YAML 模板与弱口令/未授权检查脚本，
避免盲目全量发包（保护老旧科研仪器与工控门禁）。所有 PoC 在受限 Docker 沙箱内执行，
严格禁止破坏性 Payload，超时自动熔断（§6.3）。
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.asset import Asset

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: 破坏性 Payload 黑名单（§6.3 沙箱约束）
DESTRUCTIVE_PATTERNS: tuple[str, ...] = ("DROP ", "DELETE FROM", "rm -rf", "mkfs", "shutdown", "reboot", "format ", ":(){")


class TargetedNucleiRunner:
    """指纹定向 nuclei 执行器（沙箱内）。"""

    def __init__(self, container: ServiceContainer | None = None, *, sandbox: bool = True) -> None:
        self.container = container
        self.sandbox = sandbox
        self.settings = container.settings if container else None

    # -- 模板选择 ---------------------------------------------------------------------
    def select_templates(self, asset: Asset) -> list[str]:
        """按资产指纹抽取模板标签（可运行的规则：类型/厂商/服务端口 → 标签）。"""

        tags: set[str] = set()
        if asset.type.value:
            tags.add(asset.type.value)
        if asset.vendor:
            tags.add(asset.vendor.lower().replace(" ", "-"))
        for service in asset.services:
            if service.product:
                tags.add(service.product.lower())
            tags.add(f"port-{service.port}")
        tags.update({"default-login", "unauth", "misconfig"})
        return sorted(tags)

    def build_command(self, asset: Asset, target: str) -> list[str]:
        tags = self.select_templates(asset)
        cmd = ["nuclei", "-u", target, "-jsonl", "-silent", "-rl", "20", "-timeout", "10"]
        if tags:
            cmd += ["-tags", ",".join(tags[:20])]
        if self.sandbox:
            cmd = ["docker", "run", "--rm", "--network", "aegis-sandbox", "campusaegis/tool-sandbox:latest", *cmd]
        return cmd

    # -- 安全检查 ---------------------------------------------------------------------
    @staticmethod
    def assert_non_destructive(payload: str) -> None:
        """破坏性 Payload 拦截（§6.3）。"""

        upper = payload.upper()
        for pattern in DESTRUCTIVE_PATTERNS:
            if pattern.upper() in upper:
                raise NotImplementedCapabilityError(
                    f"阻断破坏性 Payload（命中 {pattern.strip()}）", "§6.3 工具沙箱与出口受控"
                )

    def run(self, assets: Iterable[Asset]) -> list[dict[str, Any]]:
        """执行定向扫描（占位）。

        TODO(§5.4.1): 沙箱内执行 → 解析 JSONL → 生成 `Vulnerability` + 证据 →
                      高危项自动进入 `harmless_verify` 二次验证（压 M5）。
        """

        raise NotImplementedCapabilityError("TargetedNucleiRunner.run", "§5.4.1 / §9 nuclei")