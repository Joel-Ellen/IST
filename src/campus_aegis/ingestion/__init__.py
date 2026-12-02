"""L1 感知采集层 + L2 数据治理入口（设计方案 §4.2 / §4.4 12 类数据源）。"""

from campus_aegis.ingestion.base import AdapterStatus, CircuitBreaker, RawRecord, SourceAdapter
from campus_aegis.ingestion.pipeline import IngestPipeline
from campus_aegis.ingestion.registry import ADAPTERS, build_adapter_registry

__all__ = [
    "SourceAdapter",
    "RawRecord",
    "AdapterStatus",
    "CircuitBreaker",
    "IngestPipeline",
    "ADAPTERS",
    "build_adapter_registry",
]