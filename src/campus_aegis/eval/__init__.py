"""离线评测体系（设计方案 §7.1 综合测试集 / §7.2 阈值与设计目标 / §7.3 CI 门禁）。

职责：
  - `dataset`   数据集契约（manifest + samples.jsonl + ground_truth.csv + 台账/扫描/工单）
  - `loaders`   真实数据加载与字段映射（UNSW IoT / 通用流记录 CSV）
  - `synthetic` 合成数据集生成器（无外部数据即可验证 harness 与拿基线）
  - `metrics`   混淆矩阵、准确率/召回/误报、Top-K 归属准确率
  - `predictors`可插拔预测器（规则库基线 / 四模态分层融合 / oracle / majority）
  - `runner`    评测编排（M1 识别、M2 归属、M3 影子；可扩展 M4–M9）
  - `gate`      阈值门禁（不达标退出码非 0，入 CI）
  - `report`    JSON + Markdown 报告落盘

对应 CLI：`aegis eval synth|run|gate|datasets`。
"""

from campus_aegis.eval.dataset import (
    Dataset,
    DatasetManifest,
    GroundTruth,
    SampleRecord,
    load_dataset,
    save_dataset,
)
from campus_aegis.eval.gate import GateResult, evaluate_gate
from campus_aegis.eval.metrics import (
    BinaryReport,
    ClassificationReport,
    ShadowReport,
    attribution_report,
    binary_report,
    confusion_matrix,
    multiclass_report,
    shadow_report,
)
from campus_aegis.eval.predictors import (
    AssetPredictor,
    LayeredFusionPredictor,
    MajorityPredictor,
    OraclePredictor,
    Prediction,
    RuleLibraryPredictor,
    build_predictors,
)
from campus_aegis.eval.report import EvaluationReport, MetricOutcome, write_report
from campus_aegis.eval.runner import EvaluationRunner
from campus_aegis.eval.synthetic import generate_synthetic_dataset

__all__ = [
    "Dataset",
    "DatasetManifest",
    "GroundTruth",
    "SampleRecord",
    "load_dataset",
    "save_dataset",
    "generate_synthetic_dataset",
    "confusion_matrix",
    "multiclass_report",
    "binary_report",
    "shadow_report",
    "attribution_report",
    "ClassificationReport",
    "BinaryReport",
    "ShadowReport",
    "AssetPredictor",
    "Prediction",
    "RuleLibraryPredictor",
    "LayeredFusionPredictor",
    "OraclePredictor",
    "MajorityPredictor",
    "build_predictors",
    "EvaluationRunner",
    "EvaluationReport",
    "MetricOutcome",
    "write_report",
    "GateResult",
    "evaluate_gate",
]