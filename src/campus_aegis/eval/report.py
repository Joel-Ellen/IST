"""评测报告模型与落盘（设计方案 §7.3：打点与看板 / 月度验收报告）。"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)


class MetricOutcome(AegisModel):
    """单个指标在某个预测器下的评测结论。"""

    metric_id: str
    name: str = ""
    predictor: str = ""
    threshold: str = ""
    design_target: str = ""
    primary_value: float | None = None
    secondary_value: float | None = None
    passed: bool | None = None
    margin: float | None = None  # 实测 − 阈值（正数=有余量）
    status: str = "evaluated"  # evaluated / not_evaluated / error
    samples: int = 0
    detail: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class EvaluationReport(AegisModel):
    """一次评测运行的完整报告。"""

    report_id: str = Field(default_factory=lambda: new_event_id("eval"))
    dataset: str = ""
    dataset_version: int = 1
    split: str = "test"
    generated_at: datetime = Field(default_factory=utcnow)
    duration_ms: float = 0.0
    predictors: list[str] = Field(default_factory=list)
    outcomes: list[MetricOutcome] = Field(default_factory=list)
    layer_distribution: dict[str, dict[str, int]] = Field(default_factory=dict)
    dataset_summary: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)

    def outcome(self, metric_id: str, predictor: str | None = None) -> MetricOutcome | None:
        matches = [o for o in self.outcomes if o.metric_id == metric_id and (predictor is None or o.predictor == predictor)]
        return matches[0] if matches else None

    def outcomes_for(self, metric_id: str) -> list[MetricOutcome]:
        return [o for o in self.outcomes if o.metric_id == metric_id]

    def to_markdown(self) -> str:
        """Markdown 报告（可直接贴入月度验收报告，M18）。"""

        lines = [
            f"# CampusAegis 离线评测报告 {self.report_id}",
            "",
            f"- 数据集：{self.dataset} v{self.dataset_version}",
            f"- 数据划分：{self.split}（全数据集样本 {self.dataset_summary.get('devices', 'n/a')} 条，当前划分 {self.dataset_summary.get('splits', {}).get(self.split, 'n/a')} 条，全数据集类别 {self.dataset_summary.get('classes', 'n/a')}）",
            f"- 生成时间：{self.generated_at.isoformat()}",
            f"- 耗时：{self.duration_ms:.0f} ms",
            f"- 预测器：{', '.join(self.predictors) or '（无）'}",
            "",
            "## 指标结论",
            "",
            "| 指标 | 名称 | 预测器 | 实测 | 阈值 | 设计目标 | 余量 | 达标 | 样本 |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for outcome in self.outcomes:
            primary = "n/a" if outcome.primary_value is None else f"{outcome.primary_value}"
            if outcome.metric_id == "M2":
                location = outcome.detail.get("location_top1_accuracy")
                location_text = "n/a" if location is None else f"{location:.2%}"
                primary = f"归属 Top-1 {primary}% / 位置 Top-1 {location_text}"
            elif outcome.secondary_value is not None:
                primary += f" / {outcome.secondary_value}"
            margin = "n/a" if outcome.margin is None else f"{outcome.margin:+.2f}"
            passed = {True: "✅", False: "❌", None: "—"}[outcome.passed]
            lines.append(
                f"| {outcome.metric_id} | {outcome.name} | {outcome.predictor or '-'} | {primary} | {outcome.threshold} | "
                f"{outcome.design_target} | {margin} | {passed} | {outcome.samples} |"
            )
        if self.layer_distribution:
            lines += ["", "## 决策层级分布（§5.1.2 四级结构）", "", "| 预测器 | 层级 | 数量 |", "|---|---|---|"]
            for predictor, distribution in self.layer_distribution.items():
                for layer, count in sorted(distribution.items()):
                    lines.append(f"| {predictor} | {layer} | {count} |")
        for outcome in self.outcomes:
            per_class = outcome.detail.get("per_class")
            if per_class:
                lines += ["", f"## {outcome.metric_id} 分类别指标（{outcome.predictor}）", "", "| 类别 | 支持度 | 精确率 | 召回率 | F1 |", "|---|---|---|---|---|"]
                for row in per_class:
                    lines.append(f"| {row['label']} | {row['support']} | {row['precision']} | {row['recall']} | {row['f1']} |")
            if outcome.detail.get("missed"):
                lines += ["", f"### {outcome.metric_id} 漏报（前 10）", "", ", ".join(outcome.detail["missed"][:10])]
            if outcome.detail.get("false_alarms"):
                lines += ["", f"### {outcome.metric_id} 误报（前 10）", "", ", ".join(outcome.detail["false_alarms"][:10])]
        if self.notes:
            lines += ["", "## 备注", "", *[f"- {n}" for n in self.notes]]
        lines += ["", "---", "> 口径与门禁规则见 docs/evaluation.md；验收判定以任务书阈值为准（§7.2）。"]
        return "\n".join(lines)


def write_report(report: EvaluationReport, directory: str | Path, *, also_latest: bool = True) -> dict[str, str]:
    """写出 JSON + Markdown 报告，并维护 `latest.json` 软链接式副本。"""

    root = Path(directory).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    stamp = report.generated_at.strftime("%Y%m%d-%H%M%S")
    base = f"{report.dataset}-{report.split}-{stamp}-{report.report_id[-8:]}"
    json_path = root / f"{base}.json"
    md_path = root / f"{base}.md"
    json_path.write_text(json.dumps(report.to_json_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(report.to_markdown(), encoding="utf-8")
    paths = {"json": json_path.as_posix(), "markdown": md_path.as_posix()}
    if also_latest:
        (root / "latest.json").write_text(json.dumps(report.to_json_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        (root / "latest.md").write_text(report.to_markdown(), encoding="utf-8")
        paths["latest_json"] = (root / "latest.json").as_posix()
        paths["latest_markdown"] = (root / "latest.md").as_posix()
    logger.info("评测报告已写出: %s", json_path)
    return paths


def load_report(path: str | Path) -> EvaluationReport:
    """读取 JSON 报告（供 `aegis eval gate --report`）。"""

    file = Path(path).expanduser().resolve()
    if not file.exists():
        raise FileNotFoundError(f"报告不存在: {file}")
    return EvaluationReport.model_validate(json.loads(file.read_text(encoding="utf-8")))