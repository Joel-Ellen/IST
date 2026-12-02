"""框架结构完整性：包结构、模块可导入、py.typed、配置齐备。"""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src" / "campus_aegis"

EXPECTED_PACKAGES = (
    "core",
    "models",
    "ingestion",
    "fingerprint",
    "mapping",
    "graph",
    "profiling",
    "risk",
    "detection",
    "agents",
    "llm",
    "zerotrust",
    "compliance",
    "api",
    "observability",
    "platform",
)

EXPECTED_DIRS = ("config", "docs", "deploy", "frontend", "scripts", "tests")


@pytest.mark.parametrize("package", EXPECTED_PACKAGES)
def test_package_present(package: str) -> None:
    assert (SRC / package / "__init__.py").exists(), f"缺少包 campus_aegis.{package}"


@pytest.mark.parametrize("directory", EXPECTED_DIRS)
def test_top_level_dirs(directory: str) -> None:
    assert (REPO_ROOT / directory).is_dir(), f"缺少目录 {directory}"


def test_py_typed_marker() -> None:
    assert (SRC / "py.typed").exists()


def test_cli_module_present() -> None:
    assert (SRC / "cli.py").exists()


def test_all_modules_importable() -> None:
    """遍历 src 下全部模块并导入，确保无语法/循环导入问题。"""

    failures: list[str] = []
    modules = 0
    for path in sorted(SRC.rglob("*.py")):
        relative = path.relative_to(SRC.parent).with_suffix("")
        name = ".".join(relative.parts)
        if name.endswith(".__init__"):
            name = name[: -len(".__init__")]
        modules += 1
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
    assert modules > 80, f"模块数量异常偏少: {modules}"
    assert not failures, "存在无法导入的模块:\n" + "\n".join(failures)


def test_config_files_complete() -> None:
    assert (REPO_ROOT / "config" / "settings.yaml").exists()
    modes = {p.stem for p in (REPO_ROOT / "config" / "deployment").glob("*.yaml")}
    assert modes == {"d1_center_private_cloud", "d2_center_with_edge", "d3_hybrid_cloud", "d4_airgap"}
    assert len(list((REPO_ROOT / "config" / "tasks").glob("*.yaml"))) >= 3
    assert len(list((REPO_ROOT / "config" / "playbooks").glob("*.yaml"))) >= 3


def test_docs_present() -> None:
    for name in ("architecture.md", "module_map.md", "roadmap.md"):
        assert (REPO_ROOT / "docs" / name).exists(), f"缺少文档 docs/{name}"