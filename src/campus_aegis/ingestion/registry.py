"""适配器注册表（§4.4：12 类数据源，满足 M14 ≥10）。"""

from __future__ import annotations

from campus_aegis.core.constants import DATA_SOURCE_TYPE_COUNT
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.plugin import Registry
from campus_aegis.ingestion.base import SourceAdapter

ADAPTERS: Registry[type[SourceAdapter]] = Registry("source_adapter")


def register_builtin_adapters() -> Registry[type[SourceAdapter]]:
    """注册全部内置适配器（导入即注册，见 `ingestion.adapters`）。"""

    from campus_aegis import ingestion  # noqa: F401
    from campus_aegis.ingestion import adapters  # noqa: F401

    if ADAPTERS.count() == 0:
        raise ConfigurationError("适配器注册表为空：请检查 campus_aegis.ingestion.adapters 导入")
    return ADAPTERS


def build_adapter_registry() -> Registry[type[SourceAdapter]]:
    """容器入口：返回已注册 12 类适配器的注册表。"""

    registry = register_builtin_adapters()
    if registry.count() != DATA_SOURCE_TYPE_COUNT:
        raise ConfigurationError(
            f"数据源适配器数量应为 {DATA_SOURCE_TYPE_COUNT}（§4.4 / M14），实际 {registry.count()}"
        )
    return registry