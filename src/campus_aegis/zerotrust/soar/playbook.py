"""剧本注册表（设计方案 附录 C：快路径预编译原子剧本）。"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import PlaybookError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.plugin import Registry
from campus_aegis.models.response import Playbook

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class PlaybookRegistry:
    """剧本加载与检索。"""

    def __init__(self, container: ServiceContainer | None = None, *, playbook_dir: str | Path | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.dir = Path(playbook_dir or ((settings.config_dir / "playbooks") if settings else Path("config/playbooks")))
        self._registry: Registry[Playbook] = Registry("playbook")
        if self.dir.exists():
            self.load_dir(self.dir)

    def load_dir(self, directory: str | Path) -> int:
        path = Path(directory)
        loaded = 0
        for file in sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml"))):
            try:
                playbook = Playbook.from_yaml(file)
            except PlaybookError as exc:
                logger.error("剧本加载失败 %s: %s", file.name, exc)
                continue
            self._registry.register(playbook.name, playbook, override=True)
            loaded += 1
        logger.info("剧本加载完成: %d 个（目录 %s）", loaded, path)
        return loaded

    def register(self, playbook: Playbook) -> Playbook:
        return self._registry.register(playbook.name, playbook, override=True)

    def get(self, name: str) -> Playbook:
        return self._registry.get(name)

    def has(self, name: str) -> bool:
        return self._registry.has(name)

    def names(self) -> list[str]:
        return self._registry.names()

    def count(self) -> int:
        return self._registry.count()

    def all(self) -> dict[str, Playbook]:
        return self._registry.all()

    def select(self, *, tscore: float | None = None, confidence: float | None = None, level: str | None = None) -> Playbook | None:
        """按触发条件选择剧本（快路径优先）。"""

        candidates = [p for p in self._registry.all().values() if p.trigger.matches(tscore=tscore, confidence=confidence)]
        if level:
            candidates = [p for p in candidates if p.approval.level.value == level] or candidates
        fast = [p for p in candidates if p.is_fastpath]
        pool = fast or candidates
        if not pool:
            return None
        return sorted(pool, key=lambda p: (-p.version, p.name))[0]

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "name": p.name,
                "version": p.version,
                "mode": p.mode,
                "level": p.approval.level.value,
                "actions": [a.id for a in p.parallel_actions],
                "slowpath": [s.tool for s in p.slowpath_async],
                "metrics_hook": p.metrics_hook,
            }
            for p in sorted(self._registry.all().values(), key=lambda x: x.name)
        ]


def build_playbook_registry(container: ServiceContainer | None = None) -> PlaybookRegistry:
    registry = PlaybookRegistry(container)
    if registry.count() == 0:
        logger.warning("未发现任何剧本（目录 %s）；快慢双路径将无法执行", registry.dir)
    return registry