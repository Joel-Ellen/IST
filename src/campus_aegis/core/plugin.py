"""通用注册表：适配器 / 智能体 / MCP 工具 / 引擎 / 剧本统一注册与发现（§4.1 智能体原生）。"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Generic, TypeVar

from campus_aegis.core.errors import CampusAegisError

T = TypeVar("T")


class DuplicateRegistrationError(CampusAegisError):
    code = "duplicate_registration"
    http_status = 500


class Registry(Generic[T]):
    """按名称注册对象的轻量注册表。

    - `register()` 支持装饰器用法；
    - `all()` 返回只读快照，便于 CLI / API / 测试核查数量（如 12 类适配器、6 角色）。
    """

    __slots__ = ("_items", "kind")

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._items: dict[str, T] = {}

    def register(self, name: str, item: T, *, override: bool = False) -> T:
        if name in self._items and not override:
            raise DuplicateRegistrationError(f"{self.kind} 重复注册: {name}")
        self._items[name] = item
        return item

    def decorator(self, name: str, *, override: bool = False):
        def _wrap(item: T) -> T:
            self.register(name, item, override=override)
            return item

        return _wrap

    def get(self, name: str) -> T:
        try:
            return self._items[name]
        except KeyError as exc:  # pragma: no cover - 由调用方处理
            raise KeyError(f"{self.kind} 未注册: {name}（现有: {sorted(self._items)}）") from exc

    def has(self, name: str) -> bool:
        return name in self._items

    def names(self) -> list[str]:
        return sorted(self._items)

    def all(self) -> dict[str, T]:
        return dict(self._items)

    def items(self) -> list[tuple[str, T]]:
        """按名称排序的 (name, item) 列表。"""

        return sorted(self._items.items())

    def values(self) -> list[T]:
        return [item for _, item in self.items()]

    def count(self) -> int:
        return len(self._items)

    def unregister(self, name: str) -> None:
        self._items.pop(name, None)

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._items

    def __iter__(self) -> Iterator[tuple[str, T]]:
        return iter(sorted(self._items.items()))

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Registry {self.kind} count={len(self._items)}>"