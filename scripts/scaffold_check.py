"""框架结构一致性检查（不依赖 pytest，可用于 CI 快速门禁）。

检查项：
  1) 目录与包结构完整；
  2) 全部模块可导入；
  3) 12 类适配器 / 6 角色 / 26 关系 / 19 指标 / 3+1 部署模式数量正确；
  4) config 中引用的 MCP 工具均已注册；
  5) 任务契约与剧本可解析。
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

REQUIRED_DIRS = ["config", "deploy", "docs", "frontend", "scripts", "src/campus_aegis", "tests"]
REQUIRED_PACKAGES = [
    "core", "models", "ingestion", "fingerprint", "mapping", "graph", "profiling",
    "risk", "detection", "agents", "llm", "zerotrust", "compliance", "api",
    "observability", "platform",
]


def main() -> int:
    failures: list[str] = []

    for directory in REQUIRED_DIRS:
        if not (ROOT / directory).is_dir():
            failures.append(f"缺少目录: {directory}")
    for package in REQUIRED_PACKAGES:
        if not (ROOT / "src" / "campus_aegis" / package / "__init__.py").exists():
            failures.append(f"缺少包: campus_aegis.{package}")

    src = ROOT / "src" / "campus_aegis"
    modules = 0
    for path in sorted(src.rglob("*.py")):
        name = ".".join(path.relative_to(src.parent).with_suffix("").parts)
        if name.endswith(".__init__"):
            name = name[: -len(".__init__")]
        modules += 1
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"导入失败 {name}: {type(exc).__name__}: {exc}")

    from campus_aegis.core.constants import (
        AGENT_ROLE_COUNT,
        DATA_SOURCE_TYPE_COUNT,
        DEPLOYMENT_MODE_COUNT,
        GRAPH_RELATION_COUNT,
        METRIC_COUNT,
    )
    from campus_aegis.graph.schema import GraphSchema
    from campus_aegis.platform.container import build_container

    counts = GraphSchema.validate_counts()
    if not counts["relation_ok"]:
        failures.append(f"图谱关系数量不符: {counts}")
    if counts["relation_count"] != GRAPH_RELATION_COUNT:
        failures.append("关系数量常量与 Schema 不一致")

    container = build_container()
    broken = {k: v for k, v in container.eager_load().items() if v != "ok"}
    failures.extend(f"服务装配失败 {k}: {v}" for k, v in broken.items())

    checks = {
        "adapters": (container.get("adapter_registry").count(), DATA_SOURCE_TYPE_COUNT),
        "agents": (container.get("agent_registry").count(), AGENT_ROLE_COUNT),
        "metrics": (container.get("metric_catalog").count(), METRIC_COUNT),
    }
    for name, (actual, expected) in checks.items():
        if actual != expected:
            failures.append(f"{name} 数量 {actual} != {expected}")

    modes = {p.stem for p in (ROOT / "config" / "deployment").glob("*.yaml")}
    if len(modes) != DEPLOYMENT_MODE_COUNT:
        failures.append(f"部署模式配置数量 {len(modes)} != {DEPLOYMENT_MODE_COUNT}")

    from campus_aegis.agents.mcp.tools.catalog import tool_names_referenced_in_configs

    tools = container.get("tool_registry")
    missing = sorted(n for n in tool_names_referenced_in_configs(ROOT / "config") if not tools.has(n))
    if missing:
        failures.append(f"配置引用了未注册工具: {missing}")

    from campus_aegis.models.response import Playbook
    from campus_aegis.models.task import AgentTaskContract

    for path in sorted((ROOT / "config" / "tasks").glob("*.yaml")):
        try:
            AgentTaskContract.from_yaml(path)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"任务契约解析失败 {path.name}: {exc}")
    for path in sorted((ROOT / "config" / "playbooks").glob("*.yaml")):
        try:
            Playbook.from_yaml(path)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"剧本解析失败 {path.name}: {exc}")

    print(f"模块数: {modules}，注册工具: {tools.count()}，服务: {len(container.service_names())}")
    if failures:
        print(f"结构检查未通过（{len(failures)} 项）：")
        for item in failures:
            print(f"  - {item}")
        return 1
    print("结构检查通过：目录/包/模块/注册表数量/配置契约一致性全部 OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())