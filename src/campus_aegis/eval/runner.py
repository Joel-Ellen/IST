"""评测编排（设计方案 §7.1 测试集 / §7.2 指标口径 / §7.3 CI 门禁）。

当前实现的评测器：
  - **M1** 资产类型识别准确率：多分类严格 Top-1（未识别计错），附混淆矩阵与层级分布；
  - **M2** 资产归属与位置识别准确率：以数据集中的**可观测事实**播种图谱（接入端口/配线架房间/
           802.1X 账号/同房间已备案对端），再用 HAN 三元路径推理，与 ground truth 比对（Top-1/Top-3）；
  - **M3** 未知/影子资产发现召回率与误报率：五路差分 + 可选"观察窗二次确认"。

扩展方式：新增 evaluate_m* 方法，并在 run 的指标分派中接入。
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.eval.dataset import Dataset, SampleRecord
from campus_aegis.eval.metrics import (
    attribution_report,
    binary_report,
    chain_correlation_report,
    multiclass_report,
    pair_detection_report,
    risk_grading_report,
    shadow_report,
)
from campus_aegis.eval.predictors import AssetPredictor, Prediction, build_predictors, layer_distribution
from campus_aegis.eval.report import EvaluationReport, MetricOutcome
from campus_aegis.fingerprint.shadow import CandidateStatus, FiveWayDiffEngine, NatSignals
from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType
from campus_aegis.observability.metrics_registry import MetricCatalog
from campus_aegis.profiling.han_metapaths import HanMetapathReasoner

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class EvaluationRunner:
    """离线评测执行器。"""

    def __init__(self, container: ServiceContainer | None = None, *, catalog: MetricCatalog | None = None) -> None:
        self.container = container
        self.catalog = catalog if catalog is not None else self._catalog_from(container)

    @staticmethod
    def _catalog_from(container: ServiceContainer | None) -> MetricCatalog:
        """指标台账解析：显式注入 > 容器（带持久化，§7.3 跨进程共享）> 纯内存兜底。"""

        if container is not None:
            try:
                catalog = container.get("metric_catalog")
                if isinstance(catalog, MetricCatalog):
                    return catalog
                logger.warning("容器 metric_catalog 类型异常（%s），回退内存台账", type(catalog).__name__)
            except Exception:  # noqa: BLE001 - 台账不可用不应阻断评测主流程
                logger.warning("无法从容器获取 metric_catalog，回退内存台账")
        return MetricCatalog()

    # -- 主入口 -----------------------------------------------------------------------
    def run(
        self,
        dataset: Dataset,
        *,
        predictors: Sequence[str] = ("rule", "fusion"),
        metrics: Sequence[str] = ("M1", "M2", "M3"),
        split: str | None = "test",
        confirm_days: int | None = None,
        notes: Iterable[str] = (),
        platform_predictor: str = "fusion",
        record: bool = True,
    ) -> EvaluationReport:
        """执行评测并产出报告。

        Args:
            platform_predictor: 代表平台口径的 M1 预测器名（其准确率入台账，§7.3）；
                **不在 predictors 列表时不登记 M1**（不回退，防止非平台口径污染台账）。
            record: 是否把平台口径实测值写回指标台账（M1=准确率、M3=召回率/误报率，均附溯源）。
        """

        started = time.perf_counter()
        instances = build_predictors(list(predictors), self.container)
        for predictor in instances.values():
            predictor.warmup(dataset)

        report = EvaluationReport(
            dataset=dataset.manifest.name,
            dataset_version=dataset.manifest.version,
            split=split or "all",
            predictors=list(predictors),
            dataset_summary=dataset.summary(),
            notes=list(notes),
        )
        samples = self._samples(dataset, split)
        asset_metrics = {"M4", "M5", "M6", "M8"}
        if not samples and not any(m.upper() in asset_metrics for m in metrics):
            report.notes.append(f"split={split} 无样本，评测跳过")
            report.duration_ms = round((time.perf_counter() - started) * 1000, 3)
            return report
        if not samples:
            # M4/M5/M6/M8 评测的是资产/SBOM/漏洞/攻击链附件，不依赖 SampleRecord；
            # split 无样本时仍应评测这些指标（如 CISA KEV 300 CVE 混合基准），其余照旧跳过。
            report.notes.append(f"split={split} 无样本记录，跳过 M1–M3 类样本指标；继续评测资产/安全附件指标")

        for metric in metrics:
            metric = metric.upper()
            if metric == "M1":
                for name, predictor in instances.items():
                    if name in {"oracle", "majority"} and "M1" in metrics:
                        pass  # 基线预测器同样产出结果，便于对照
                    report.outcomes.append(self.evaluate_m1(dataset, predictor, split=split))
            elif metric == "M2":
                report.outcomes.append(self.evaluate_m2(dataset, split=split))
            elif metric == "M3":
                report.outcomes.append(self.evaluate_m3(dataset, split=None, confirm_days=confirm_days))
                report.notes.append("M3 按 §7.1 影子预埋域盲测口径在全量数据集上评测（台账/扫描/工单为全网口径）")
            elif metric == "M4":
                report.outcomes.append(self.evaluate_m4(dataset))
            elif metric == "M5":
                report.outcomes.append(self.evaluate_m5(dataset))
            elif metric == "M6":
                report.outcomes.append(self.evaluate_m6(dataset))
            elif metric == "M8":
                report.outcomes.append(self.evaluate_m8(dataset))
            else:
                definition = self._definition(metric)
                report.outcomes.append(
                    MetricOutcome(
                        metric_id=metric,
                        name=definition.name if definition else metric,
                        status="not_evaluated",
                        threshold=definition.threshold if definition else "",
                        design_target=definition.design_target if definition else "",
                        error="评测器尚未实现（见 docs/roadmap.md）",
                    )
                )

        report.duration_ms = round((time.perf_counter() - started) * 1000, 3)
        report.layer_distribution = {
            name: layer_distribution(self._predict_all(dataset, predictor, split)) for name, predictor in instances.items()
        }
        if record:
            self._record_actuals(report, predictor_names=list(instances), platform_predictor=platform_predictor)
        report.generated_at = utcnow()
        logger.info("评测完成 dataset=%s split=%s metrics=%s 耗时=%.0fms", dataset.manifest.name, split, list(metrics), report.duration_ms)
        return report

    # -- 实测值入台账（§7.3：评测数字跨进程可见）-------------------------------------------
    def _record_actuals(self, report: EvaluationReport, *, predictor_names: Sequence[str], platform_predictor: str) -> None:
        """把平台口径实测值写回指标台账：M1=platform_predictor 准确率、M3=影子召回率/FPR。

        台账防污染（§7.3 验收数字跨进程共享，门禁/看板直接消费）：
          - `platform_predictor` 不在本次 predictors 列表时**不登记 M1**（仅 notes 说明），
            杜绝任意非平台口径跑分（如玩具集上的 trained 实验）静默覆盖验收值；
          - 登记项附带溯源（predictor/dataset/split/report_id），M3 同时登记次口径 FPR
            （台账双阈值判定与 `eval gate` 一致）。
        """

        if platform_predictor in predictor_names:
            m1 = report.outcome("M1", platform_predictor)
            if self._recordable(m1):
                self.catalog.record_actual("M1", m1.primary_value, provenance=self._provenance(report, m1))
                logger.info("M1 实测值入台账: predictor=%s accuracy=%s", platform_predictor, m1.primary_value)
        else:
            report.notes.append(
                f"platform_predictor={platform_predictor} 不在本次 predictors 列表 {list(predictor_names)}，"
                "M1 实测值未登记（防止非平台口径跑分污染台账；如需登记请把平台口径预测器加入 --predictors，"
                "或用 --platform-predictor 显式指定）"
            )
        m2 = report.outcome("M2")
        if self._recordable(m2):
            self.catalog.record_actual(
                "M2", m2.primary_value, secondary=m2.secondary_value,
                provenance=self._provenance(report, m2),
            )
        m3 = report.outcome("M3")
        if self._recordable(m3):
            self.catalog.record_actual("M3", m3.primary_value, secondary=m3.secondary_value, provenance=self._provenance(report, m3))
            logger.info("M3 实测值入台账: recall=%s fpr=%s", m3.primary_value, m3.secondary_value)
        for metric_id in ("M4", "M5", "M6", "M8"):
            outcome = report.outcome(metric_id)
            if self._recordable(outcome):
                self.catalog.record_actual(
                    metric_id, outcome.primary_value, secondary=outcome.secondary_value,
                    provenance=self._provenance(report, outcome),
                )
                logger.info("%s 实测值入台账: primary=%s secondary=%s",
                            metric_id, outcome.primary_value, outcome.secondary_value)

    @staticmethod
    def _provenance(report: EvaluationReport, outcome: MetricOutcome) -> dict[str, Any]:
        """台账溯源信息：实测值来自哪次评测（预测器/数据集/划分/报告 ID）。"""

        return {
            "predictor": outcome.predictor,
            "dataset": report.dataset,
            "dataset_version": report.dataset_version,
            "split": "all" if outcome.metric_id == "M3" else report.split,
            "report_id": report.report_id,
            "acceptance_eligible": bool(report.dataset_summary.get("acceptance_eligible", False)),
            "evaluation_basis": outcome.detail.get("evaluation_basis") or "offline_dataset",
            "model": {k: v for k, v in (outcome.detail.get("predictor", {}).get("artifact") or {}).items()
                      if k in {"model_version", "model_sha256", "train_sha256", "rules_sha256"}},
        }

    @staticmethod
    def _recordable(outcome: MetricOutcome | None) -> bool:
        return outcome is not None and outcome.status not in {"error", "not_evaluated"} and outcome.primary_value is not None

    # -- M1 识别准确率 -----------------------------------------------------------------
    def evaluate_m1(self, dataset: Dataset, predictor: AssetPredictor, *, split: str | None = "test") -> MetricOutcome:
        definition = self._definition("M1")
        samples = self._samples(dataset, split)
        predictions = predictor.predict_batch(samples)
        y_true = [s.truth.true_type for s in samples]
        y_pred = [p.label for p in predictions]
        errors = [
            {"device_uuid": s.device_uuid, "true": s.truth.true_type, "pred": p.label, "confidence": p.confidence, "layer": p.layer}
            for s, p in zip(samples, predictions, strict=False)
            if p.label != s.truth.true_type
        ]
        report = multiclass_report(y_true, y_pred, metric_id="M1", errors=errors, top_errors=15)
        # Count each physical asset once when all windows have a stable group.
        device_detail = {}
        if samples and all(s.observation.meta.get("physical_group") for s in samples):
            votes = defaultdict(Counter)
            truths = defaultdict(set)
            for sample, prediction in zip(samples, predictions, strict=True):
                group = sample.observation.meta["physical_group"]
                votes[group][prediction.label] += 1
                truths[group].add(sample.truth.true_type)
            correct = 0
            devices = []
            for group, counts in sorted(votes.items()):
                leaders = [label for label, n in counts.items() if n == max(counts.values())]
                voted = leaders[0] if len(leaders) == 1 else None
                matches = len(truths[group]) == 1 and voted in truths[group]
                correct += int(matches)
                devices.append({"group": group, "truth": sorted(truths[group]), "prediction": voted,
                                "windows": sum(counts.values()), "correct": matches})
            device_detail["physical_device_vote"] = {
                "correct": correct, "total": len(devices), "accuracy": correct / len(devices),
                "devices": devices,
            }
        return MetricOutcome(
            metric_id="M1",
            name=definition.name if definition else "资产类型识别准确率",
            predictor=predictor.name,
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            passed=None,
            samples=report.samples,
            status="evaluated",
            detail={
                **device_detail,
                "accuracy": report.accuracy,
                "macro_f1": report.macro_f1,
                "weighted_f1": report.weighted_f1,
                "unresolved_rate": report.unresolved_rate,
                "layer_distribution": layer_distribution(predictions),
                "per_class": [c.to_json_dict() for c in report.per_class],
                "confusion": report.confusion,
                "top_errors": report.top_errors,
                "predictor": predictor.describe(),
            },
        )

    # -- M2 归属与位置 -----------------------------------------------------------------
    def evaluate_m2(self, dataset: Dataset, *, split: str | None = "test", top_k: int = 3) -> MetricOutcome:
        definition = self._definition("M2")
        samples = self._samples(dataset, split)
        eval_ids = {s.device_uuid for s in samples}
        seed_stats = self.seed_graph(dataset, hide_owner_for=eval_ids)
        store = seed_stats["store"]
        reasoner = HanMetapathReasoner(store=store)

        predictions: list[dict[str, Any]] = []
        truths: list[dict[str, Any]] = []
        unresolved = 0
        ambiguous = 0
        margins: list[float] = []
        supports: list[int] = []
        for sample in samples:
            inference = reasoner.infer(sample.device_uuid, top_k=top_k)
            owners = [c.target_id for c in inference.owner_candidates]
            spaces = [c.target_id for c in inference.location_candidates]
            if not owners and not spaces:
                unresolved += 1
            ambiguous += int(inference.ambiguous)
            if inference.owner_margin is not None:
                margins.append(inference.owner_margin)
            supports.append(sum(c.support for c in inference.owner_candidates + inference.location_candidates))
            predictions.append({
                "owner_candidates": owners, "space_candidates": spaces,
                "confidence": inference.confidence,
                "ambiguous": inference.ambiguous,
                "owner_margin": inference.owner_margin,
                "location_margin": inference.location_margin,
            })
            truths.append({"owner_org_id": sample.truth.owner_org_id, "space_id": sample.truth.space_id})

        owner_errors = [
            {"device_uuid": sample.device_uuid, "expected": truth["owner_org_id"],
             "candidates": pred["owner_candidates"], "has_account": bool(sample.truth.account_8021x)}
            for sample, pred, truth in zip(samples, predictions, truths, strict=True)
            if not pred["owner_candidates"] or pred["owner_candidates"][0] != truth["owner_org_id"]
        ]
        report = attribution_report(predictions, truths, metric_id="M2")
        strata: dict[str, dict[str, Any]] = {"identity_covered": {"samples": 0, "owner_top1": 0},
                                             "business_only": {"samples": 0, "owner_top1": 0}}
        for sample, prediction, truth in zip(samples, predictions, truths, strict=True):
            key = "identity_covered" if sample.truth.account_8021x else "business_only"
            strata[key]["samples"] += 1
            if prediction["owner_candidates"] and prediction["owner_candidates"][0] == truth["owner_org_id"]:
                strata[key]["owner_top1"] += 1
        for values in strata.values():
            values["owner_top1_accuracy"] = (round(values["owner_top1"] / values["samples"], 4)
                                             if values["samples"] else 0.0)
        if seed_stats.get("source") == "observed_evidence":
            evaluation_basis = ("observed_evidence_real_labels" if dataset.manifest.acceptance_eligible
                                else "observed_evidence_synthetic_labels")
        else:
            evaluation_basis = "truth_derived_synthetic_graph"
        return MetricOutcome(
            metric_id="M2",
            name=definition.name if definition else "资产归属与位置识别准确率",
            predictor="han_metapath",
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            secondary_value=report.location_accuracy * 100,
            samples=report.samples,
            status="evaluated",
            detail={
                "owner_top1_accuracy": report.owner_accuracy,
                "owner_errors": owner_errors,
                "owner_top3_accuracy": report.owner_top3_accuracy,
                "location_top1_accuracy": report.location_accuracy,
                "mean_confidence": report.mean_confidence,
                "needs_confirmation": report.needs_confirmation,
                "ambiguous": ambiguous,
                "mean_owner_margin": round(sum(margins) / len(margins), 4) if margins else None,
                "mean_path_support": round(sum(supports) / len(supports), 2) if supports else 0.0,
                "strata": strata,
                "identity_coverage": round(sum(1 for s in samples if s.truth.account_8021x) / len(samples), 4) if samples else 0.0,
                "evaluation_basis": evaluation_basis,
                "acceptance_eligible": dataset.manifest.acceptance_eligible,
                "unresolved": unresolved,
                "graph_seed": {k: v for k, v in seed_stats.items() if k != "store"},
                "method": "HAN 三元路径 v2（可靠性×跳数×边置信度 + noisy-OR，模型化见 §5.3 TODO）",
            },
        )

    # -- M3 影子资产 -------------------------------------------------------------------
    def evaluate_m3(self, dataset: Dataset, *, split: str | None = None, confirm_days: int | None = None) -> MetricOutcome:
        """M3 评测。

        口径说明：影子发现是**全网差分**行为（台账/扫描/工单都是全网口径），
        因此默认在全量数据集上评测（对应 §7.1"影子预埋域盲测"），`split` 传入时仅缩小 observed 集合。
        """

        definition = self._definition("M3")
        samples = self._samples(dataset, split)
        observed = [s.device_uuid for s in samples]
        engine = FiveWayDiffEngine(self.container)
        candidates = engine.detect(
            observed=observed,
            ledger=dataset.ledger,
            current_scan=dataset.scan_current or observed,
            previous_scan=dataset.scan_previous,
            change_tickets=dataset.change_tickets,
            nat_signals={k: NatSignals(**v) for k, v in dataset.nat_signals.items()},
        )
        detected = {c.candidate_id for c in candidates}
        reasons = {c.candidate_id: [r.value for r in c.reasons] for c in candidates}

        if confirm_days is not None:
            from datetime import timedelta

            future = utcnow() + timedelta(days=confirm_days)
            confirmed: set[str] = set()
            for candidate in candidates:
                updated = engine.confirm_after_observation(candidate.candidate_id, still_active=True, now=future)
                if updated.status == CandidateStatus.CONFIRMED:
                    confirmed.add(updated.candidate_id)
            detected = confirmed

        truth_shadow = {s.device_uuid for s in samples if s.truth.is_shadow}
        report = shadow_report(truth_shadow, detected, all_devices=observed, reasons=reasons, metric_id="M3")
        return MetricOutcome(
            metric_id="M3",
            name=definition.name if definition else "未知/影子资产发现召回率 / 误报率",
            predictor="five_way_diff" + (f"+confirm{confirm_days}d" if confirm_days else ""),
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            secondary_value=report.secondary_value(),
            samples=report.devices,
            status="evaluated",
            detail={
                "recall": report.recall,
                "false_positive_rate": report.false_positive_rate,
                "false_discovery_rate": report.false_discovery_rate,
                "precision": report.precision,
                "tp": report.tp,
                "fp": report.fp,
                "fn": report.fn,
                "tn": report.tn,
                "true_shadow": report.true_shadow,
                "detected": report.detected,
                "missed": report.missed,
                "false_alarms": report.false_alarms,
                "by_reason": report.by_reason,
                "confirm_days": confirm_days,
                "notes": "误报主口径为 FPR=FP/(FP+TN)；FDR=FP/(FP+TP) 作为参考",
            },
        )

    # -- M4 漏洞检出（端到端：RiskAssessmentPipeline 阶段一）----------------------------
    def _detect_vulnerability_pairs(self, dataset: Dataset) -> set[tuple[str, str]]:
        """运行阶段一并返回实际发现的资产-漏洞对。"""

        from campus_aegis.risk.pipeline import RiskAssessmentPipeline

        pipeline = RiskAssessmentPipeline(self.container)
        predicted: set[tuple[str, str]] = set()
        try:
            for vulnerability in dataset.vulnerabilities:
                pipeline.passive.register(vulnerability)
            for eval_asset in dataset.assets:
                asset = eval_asset.to_asset()
                for finding in pipeline.stage1_detect(asset):
                    vulnerability = finding.get("vuln")
                    if vulnerability is not None:
                        predicted.add((asset.device_uuid, vulnerability.vuln_id))
        finally:
            pipeline.close()
        return predicted

    def evaluate_m4(self, dataset: Dataset) -> MetricOutcome:
        definition = self._definition("M4")
        if not dataset.assets or not dataset.vulnerabilities:
            return MetricOutcome(
                metric_id="M4", name=definition.name if definition else "已知漏洞检出率",
                threshold=definition.threshold if definition else "", design_target=definition.design_target if definition else "",
                status="not_evaluated", error="M4 需要 assets.jsonl + vulnerabilities.jsonl + vuln_truth.csv",
            )
        truth = {(device, vuln_id) for device, vuln_ids in dataset.vuln_truth.items() for vuln_id in vuln_ids}
        if not truth:
            return MetricOutcome(
                metric_id="M4", name=definition.name if definition else "已知漏洞检出率",
                threshold=definition.threshold if definition else "", design_target=definition.design_target if definition else "",
                status="not_evaluated", error="M4 需要 vuln_truth.csv（或带 expected_level 的 risk_truth.csv）",
            )

        predicted = self._detect_vulnerability_pairs(dataset)
        report = pair_detection_report(truth, predicted)
        return MetricOutcome(
            metric_id="M4",
            name=definition.name if definition else "已知漏洞检出率",
            predictor="risk_pipeline_passive",
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            secondary_value=report.secondary_value(),
            samples=len(truth),
            status="evaluated",
            detail={
                "recall": report.recall,
                "precision": report.precision,
                "f1": report.f1,
                "tp": report.tp,
                "fp": report.fp,
                "fn": report.fn,
                "missed": report.missed,
                "false_alarms": report.false_alarms,
                "assets": len(dataset.assets),
                "catalog_size": len(dataset.vulnerabilities),
                "dataset_acceptance_eligible": dataset.manifest.acceptance_eligible,
                "notes": "端到端经过 RiskAssessmentPipeline 阶段一（被动 CPE/产品匹配）；Wazuh 未配置时仅本地目录",
            },
        )

    # -- M5 高危漏洞误报率（阶段一输出对独立金标准）--------------------------------------
    def evaluate_m5(self, dataset: Dataset) -> MetricOutcome:
        definition = self._definition("M5")
        if not dataset.assets or not dataset.vulnerabilities or not dataset.vuln_truth:
            return MetricOutcome(
                metric_id="M5", name=definition.name if definition else "高危漏洞误报率",
                threshold=definition.threshold if definition else "", design_target=definition.design_target if definition else "",
                status="not_evaluated", error="M5 需要资产、漏洞目录和包含阴性样本的 vuln_truth.csv",
            )
        high_risk = {item.vuln_id for item in dataset.vulnerabilities if item.cvss_base >= 7.0}
        universe = sorted((asset.device_uuid, vuln_id) for asset in dataset.assets for vuln_id in high_risk)
        truth = {(device, vuln_id) for device, vuln_ids in dataset.vuln_truth.items()
                 for vuln_id in vuln_ids if vuln_id in high_risk}
        predicted = {pair for pair in self._detect_vulnerability_pairs(dataset) if pair[1] in high_risk}
        report = binary_report(
            [pair in truth for pair in universe],
            [pair in predicted for pair in universe],
            metric_id="M5",
        )
        return MetricOutcome(
            metric_id="M5",
            name=definition.name if definition else "高危漏洞误报率",
            predictor="risk_pipeline_passive",
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=round(report.false_positive_rate * 100, 3),
            secondary_value=round(report.precision * 100, 3),
            samples=report.samples,
            status="evaluated",
            detail={
                "false_positive_rate": report.false_positive_rate,
                "precision": report.precision,
                "recall": report.recall,
                "tp": report.tp,
                "fp": report.fp,
                "tn": report.tn,
                "fn": report.fn,
                "high_risk_cvss_min": 7.0,
                "universe": "全部资产 × 目录内 CVSS>=7 漏洞",
                "dataset_acceptance_eligible": dataset.manifest.acceptance_eligible,
            },
        )

    # -- M6 风险定级（端到端：RiskAssessmentPipeline 阶段三）----------------------------
    def evaluate_m6(self, dataset: Dataset) -> MetricOutcome:
        definition = self._definition("M6")
        if not dataset.risk_truth or not dataset.vulnerabilities or not dataset.assets:
            return MetricOutcome(
                metric_id="M6", name=definition.name if definition else "风险等级评估准确率",
                threshold=definition.threshold if definition else "", design_target=definition.design_target if definition else "",
                status="not_evaluated", error="M6 需要 assets.jsonl + vulnerabilities.jsonl + risk_truth.csv",
            )
        from campus_aegis.risk.pipeline import RiskAssessmentPipeline

        assets = {item.device_uuid: item.to_asset() for item in dataset.assets}
        vulnerabilities = {item.vuln_id: item for item in dataset.vulnerabilities}
        pipeline = RiskAssessmentPipeline(self.container)
        raw_rows: list[dict[str, Any]] = []
        try:
            for truth_item in dataset.risk_truth:
                asset = assets.get(truth_item.device_uuid)
                vulnerability = vulnerabilities.get(truth_item.vuln_id)
                row: dict[str, Any] = {
                    "device_uuid": truth_item.device_uuid,
                    "vuln_id": truth_item.vuln_id,
                    "expected": truth_item.expected_level,
                    "expert": truth_item.expert,
                }
                if asset is None or vulnerability is None:
                    row.update({"predicted": None, "reason": "missing_asset_or_vulnerability"})
                    raw_rows.append(row)
                    continue
                assessment = pipeline.stage3_grade(asset, vulnerability, zone=asset.zone_id or "unknown")
                row.update({"predicted": assessment.level.value, "rctx": assessment.rctx,
                            "contributions": assessment.factors.contributions})
                raw_rows.append(row)
        finally:
            pipeline.close()

        # 分层留出。每个专家等级约 1/3 用于阈值校准，其余只用于最终计分，避免用同一标签
        # 同时调参和报准确率。真实验收应提供冻结的 calibration/test 文件。
        by_level: dict[str, list[dict[str, Any]]] = {}
        for row in raw_rows:
            if row.get("rctx") is not None:
                by_level.setdefault(str(row["expected"]), []).append(row)
        calibration_ids: set[tuple[str, str]] = set()
        for level_rows in by_level.values():
            ordered = sorted(level_rows, key=lambda item: (item["device_uuid"], item["vuln_id"]))
            if len(ordered) < 2:
                continue
            count = min(max(1, len(ordered) // 3), len(ordered) - 1)
            calibration_ids.update((item["device_uuid"], item["vuln_id"]) for item in ordered[:count])
        calibration_rows = [
            row for row in raw_rows if (row["device_uuid"], row["vuln_id"]) in calibration_ids
        ]
        calibration = None
        if len(calibration_rows) >= 2:
            calibration = pipeline.scorer.recalibrate(calibration_rows)
        rows = [
            row for row in raw_rows if (row["device_uuid"], row["vuln_id"]) not in calibration_ids
        ]
        for row in rows:
            if row.get("rctx") is not None:
                row["predicted"] = pipeline.scorer.to_level(float(row["rctx"])).value
        report = risk_grading_report(rows)
        return MetricOutcome(
            metric_id="M6",
            name=definition.name if definition else "风险等级评估准确率",
            predictor="risk_pipeline_rctx",
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            secondary_value=report.secondary_value(),
            samples=report.samples,
            status="evaluated",
            detail={
                "accuracy": report.accuracy,
                "within_one_accuracy": report.within_one_accuracy,
                "correct": report.correct,
                "within_one": report.within_one,
                "confusion": report.confusion,
                "errors": report.errors,
                "calibration": calibration,
                "calibration_samples": len(calibration_rows),
                "holdout_samples": len(rows),
                "dataset_acceptance_eligible": dataset.manifest.acceptance_eligible,
                "notes": "专家等级为独立标注；阈值只在分层 calibration 子集拟合，准确率来自留出子集",
            },
        )

    # -- M8 攻击链关联（端到端：AttackChainCorrelator）---------------------------------
    def evaluate_m8(self, dataset: Dataset, *, jaccard_threshold: float = 0.5) -> MetricOutcome:
        definition = self._definition("M8")
        if not dataset.attack_scenarios:
            return MetricOutcome(
                metric_id="M8", name=definition.name if definition else "攻击链关联分析召回率",
                threshold=definition.threshold if definition else "", design_target=definition.design_target if definition else "",
                status="not_evaluated", error="M8 需要 attack_scenarios.jsonl（带金标准链的告警序列）",
            )
        from campus_aegis.detection.attack_chain import AttackChainCorrelator

        correlator = AttackChainCorrelator(self.container)
        details: list[dict[str, Any]] = []
        for scenario in dataset.attack_scenarios:
            alerts = [item.to_alert() for item in scenario.alerts]
            chains = correlator.correlate(alerts)
            truth_ids = set(scenario.truth.alert_ids) or {item.alert_id for item in scenario.alerts}
            best = None
            best_jaccard = 0.0
            for chain in chains:
                predicted_ids = set(chain.alert_ids)
                union = predicted_ids | truth_ids
                jaccard = len(predicted_ids & truth_ids) / len(union) if union else 0.0
                if jaccard > best_jaccard:
                    best, best_jaccard = chain, jaccard
            matched = best is not None and best_jaccard >= jaccard_threshold
            details.append({
                "scenario_id": scenario.scenario_id,
                "truth_alert_ids": sorted(truth_ids),
                "predicted_alert_ids": sorted(set(best.alert_ids)) if best is not None else [],
                "matched": matched,
                "jaccard": round(best_jaccard, 4),
                "predicted_chains": len(chains),
                "apt_agreement": (best.qualifies_as_apt == scenario.truth.qualifies_as_apt) if matched and best is not None else None,
                "missing_alert_ids": sorted(truth_ids - set(best.alert_ids)) if best is not None else sorted(truth_ids),
                "extra_alert_ids": sorted(set(best.alert_ids) - truth_ids) if best is not None else [],
            })
        report = chain_correlation_report(details)
        return MetricOutcome(
            metric_id="M8",
            name=definition.name if definition else "攻击链关联分析召回率",
            predictor="attack_chain_correlator",
            threshold=definition.threshold if definition else "",
            design_target=definition.design_target if definition else "",
            primary_value=report.primary_value(),
            secondary_value=report.secondary_value(),
            samples=report.scenarios,
            status="evaluated",
            detail={
                "scenarios": report.scenarios,
                "truth_chains": report.truth_chains,
                "predicted_chains": report.predicted_chains,
                "matched": report.matched,
                "recall": report.recall,
                "precision": report.precision,
                "apt_agreement": report.apt_agreement,
                "jaccard_threshold": jaccard_threshold,
                "details": report.details,
                "dataset_acceptance_eligible": dataset.manifest.acceptance_eligible,
                "notes": "端到端经过 AttackChainCorrelator（实体连通性 + 战术阶段 + Θapt）",
            },
        )

    # -- 图谱播种（M2）-----------------------------------------------------------------
    def seed_graph(self, dataset: Dataset, *, hide_owner_for: set[str] | None = None) -> dict[str, Any]:
        """用数据集中的**可观测事实**播种内存图谱（不写入待预测的归属/位置结论）。"""

        hide = hide_owner_for or set()
        store = InMemoryGraphStore()
        if dataset.attribution_evidence is not None:
            for fact in dataset.attribution_evidence.nodes:
                store.upsert_node(fact)
            skipped = 0
            for fact in dataset.attribution_evidence.edges:
                if fact.src_id in hide and fact.rel_type in {RelationType.OWNED_BY, RelationType.LOCATED_AT}:
                    skipped += 1
                    continue
                store.upsert_edge(fact)
            return {"store": store, "nodes": store.node_count(), "edges": store.edge_count(),
                    "source": "observed_evidence", "hidden_owner_for": len(hide), "hidden_conclusions": skipped}
        counters: dict[str, int] = defaultdict(int)
        by_room: dict[str, list[SampleRecord]] = defaultdict(list)
        for sample in dataset.samples:
            by_room[sample.truth.space_id or "unknown"].append(sample)

        def node(node_id: str, label: NodeLabel, props: dict[str, Any] | None = None, *, source: str = "eval") -> None:
            store.upsert_node(GraphNode(node_id=node_id, label=label, props=props or {}, source=source))
            counters[f"node:{label.value}"] += 1

        def edge(edge_id: str, rel: RelationType, src_label: NodeLabel, src_id: str, dst_label: NodeLabel, dst_id: str, *, confidence: float = 1.0, props: dict[str, Any] | None = None) -> None:
            store.upsert_edge(
                GraphEdge(
                    edge_id=edge_id,
                    rel_type=rel,
                    src_label=src_label,
                    src_id=src_id,
                    dst_label=dst_label,
                    dst_id=dst_id,
                    props=props or {"method": "eval_seed"},
                    confidence=confidence,
                    source="eval",
                )
            )
            counters[f"edge:{rel.value}"] += 1

        ledger_set = set(dataset.ledger)
        for sample in dataset.samples:
            truth = sample.truth
            uuid = sample.device_uuid
            node(uuid, NodeLabel.ASSET, {"device_uuid": uuid, "criticality": truth.criticality, "status": "shadow" if truth.is_shadow else "managed", "mac": truth.mac})

            # 物理拓扑：接入端口 + 配线架房间映射（可观测）
            if truth.switch_port:
                switch_id, _, port = truth.switch_port.partition("/")
                port_id = truth.switch_port
                node(port_id, NodeLabel.SWITCH_PORT, {"switch": switch_id, "port": port or truth.switch_port})
                edge(f"e-via-{uuid}", RelationType.CONNECTS_VIA, NodeLabel.ASSET, uuid, NodeLabel.SWITCH_PORT, port_id)
                edge(f"e-belong-{port_id}", RelationType.BELONGS_TO, NodeLabel.SWITCH_PORT, port_id, NodeLabel.ASSET, f"switch-{switch_id}")
                node(f"switch-{switch_id}", NodeLabel.ASSET, {"device_uuid": f"switch-{switch_id}", "role": "access_switch"})
                if truth.space_id:
                    node(truth.space_id, NodeLabel.SPACE, {"room": truth.room, "building": truth.building})
                    edge(f"e-port-loc-{port_id}", RelationType.LOCATED_AT, NodeLabel.SWITCH_PORT, port_id, NodeLabel.SPACE, truth.space_id)
                    if truth.building:
                        building_id = f"building-{truth.building}"
                        node(building_id, NodeLabel.SPACE, {"building": truth.building})
                        edge(f"e-part-{truth.space_id}", RelationType.PART_OF, NodeLabel.SPACE, truth.space_id, NodeLabel.SPACE, building_id)
                        edge(f"e-sw-loc-{switch_id}", RelationType.LOCATED_AT, NodeLabel.ASSET, f"switch-{switch_id}", NodeLabel.SPACE, building_id)

            # 身份共现：802.1X 实名账号 → 人 → 组织（账号为可观测事实）
            if truth.account_8021x:
                account_id = f"acct-{truth.account_8021x}"
                person_id = truth.responsible_person_id or f"person-{truth.account_8021x}"
                node(account_id, NodeLabel.ACCOUNT, {"principal": truth.account_8021x})
                edge(f"e-bound-{uuid}", RelationType.BOUND_TO, NodeLabel.ASSET, uuid, NodeLabel.ACCOUNT, account_id)
                node(person_id, NodeLabel.PERSON, {"person_id": person_id})
                edge(f"e-auth-{account_id}", RelationType.AUTHENTICATED_BY, NodeLabel.ACCOUNT, account_id, NodeLabel.PERSON, person_id)
                if truth.owner_org_id:
                    node(truth.owner_org_id, NodeLabel.ORGANIZATION, {"name": truth.owner_org_id})
                    edge(f"e-member-{person_id}-{truth.owner_org_id}", RelationType.MEMBER_OF, NodeLabel.PERSON, person_id, NodeLabel.ORGANIZATION, truth.owner_org_id)

            # 台账已知归属：仅对**已备案且非评测目标**的设备写入（评测目标的归属需被推理）
            if truth.owner_org_id and uuid not in hide and (truth.ledger_registered or uuid in ledger_set):
                node(truth.owner_org_id, NodeLabel.ORGANIZATION, {"name": truth.owner_org_id})
                edge(f"e-owned-{uuid}", RelationType.OWNED_BY, NodeLabel.ASSET, uuid, NodeLabel.ORGANIZATION, truth.owner_org_id, confidence=0.99)

        # 业务访问：同房间已备案对端（来自流量观测），用于 BUSINESS_ACCESS 元路径
        for room, members in by_room.items():
            if not room or room == "unknown":
                continue  # 无房间标签时不构造"同房间"证据（否则退化为全量两两连边）
            registered = [m for m in members if m.truth.ledger_registered and m.device_uuid not in hide]
            for member in members:
                for peer in registered:
                    if peer.device_uuid == member.device_uuid:
                        continue
                    edge(
                        f"e-comm-{member.device_uuid}-{peer.device_uuid}",
                        RelationType.COMMUNICATES_WITH,
                        NodeLabel.ASSET,
                        member.device_uuid,
                        NodeLabel.ASSET,
                        peer.device_uuid,
                        confidence=0.8,
                        props={"window": "24h", "bytes": 1024, "room": room},
                    )

        return {"store": store, "nodes": store.node_count(), "edges": store.edge_count(), "counters": dict(sorted(counters.items())), "hidden_owner_for": len(hide), "source": "legacy_synthetic_truth_derived"}

    # -- 内部 -------------------------------------------------------------------------
    def _definition(self, metric_id: str) -> Any:
        try:
            return self.catalog.get(metric_id)
        except Exception:  # noqa: BLE001
            return None

    def _predict_all(self, dataset: Dataset, predictor: AssetPredictor, split: str | None) -> list[Prediction]:
        return predictor.predict_batch(self._samples(dataset, split))

    @staticmethod
    def _samples(dataset: Dataset, split: str | None) -> list[SampleRecord]:
        """split=None 表示全量数据集（§7.1 盲测口径）。"""

        return dataset.samples if split is None else dataset.split(split)  # type: ignore[arg-type]

