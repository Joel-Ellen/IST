"""快慢双路径 SOAR（设计方案 §5.8.2；Shuffle 内核 + 自研预编译原子剧本动作库）。"""

from campus_aegis.zerotrust.soar.engine import SoarEngine
from campus_aegis.zerotrust.soar.fast_path import FastPathExecutor
from campus_aegis.zerotrust.soar.playbook import PlaybookRegistry, build_playbook_registry
from campus_aegis.zerotrust.soar.shuffle import ShuffleClient
from campus_aegis.zerotrust.soar.slow_path import SlowPathWorker

__all__ = ["SoarEngine", "FastPathExecutor", "SlowPathWorker", "PlaybookRegistry", "build_playbook_registry", "ShuffleClient"]