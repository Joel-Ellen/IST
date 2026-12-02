"""19 项验收指标台账（设计方案 §1.3 / §7.2 / §7.3）。

每项包含：任务书阈值、设计目标值（带余量承诺）、责任子系统、关键技术手段、验证方法、
打点点位（instrumentation）与达成状态评估。CLI `aegis metrics list` 与看板均以此为准。
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from campus_aegis.core.constants import METRIC_COUNT, MetricId, TechDirection
from campus_aegis.core.errors import NotFoundError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)


@contextmanager
def _ledger_lock(path: Path) -> Iterator[None]:
    """Serialize the entire read/merge/replace across processes and threads."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(path.suffix + ".lock").open("a+b") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class MetricDef(AegisModel):
    """指标定义。"""

    id: MetricId
    name: str
    threshold: str  # 任务书阈值（验收判定依据）
    design_target: str  # 设计目标值（工程承诺余量，§7.2）
    direction: Literal["max", "min"] = "max"  # max=越大越好，min=越小越好
    unit: str = "percent"
    subsystems: list[TechDirection] = Field(default_factory=list)
    key_tech: str = ""
    verification: str = ""
    instrumentation: list[str] = Field(default_factory=list)  # 打点点位名（core.metrics）
    milestone: str = "P1"  # §8 里程碑
    notes: str = ""


def _m(
    mid: MetricId,
    name: str,
    threshold: str,
    design_target: str,
    subsystems: list[TechDirection],
    key_tech: str,
    verification: str,
    instrumentation: list[str],
    *,
    direction: Literal["max", "min"] = "max",
    unit: str = "percent",
    milestone: str = "P1",
    notes: str = "",
) -> MetricDef:
    return MetricDef(
        id=mid,
        name=name,
        threshold=threshold,
        design_target=design_target,
        direction=direction,
        unit=unit,
        subsystems=subsystems,
        key_tech=key_tech,
        verification=verification,
        instrumentation=instrumentation,
        milestone=milestone,
        notes=notes,
    )


T1, T2, T3, T4, T5, T6, T7, T8, T9 = (
    TechDirection.T1,
    TechDirection.T2,
    TechDirection.T3,
    TechDirection.T4,
    TechDirection.T5,
    TechDirection.T6,
    TechDirection.T7,
    TechDirection.T8,
    TechDirection.T9,
)

METRIC_DEFINITIONS: dict[MetricId, MetricDef] = {
    d.id: d
    for d in [
        _m(MetricId.M1, "资产类型识别准确率", "≥95%", "97.2%", [T1], "四模态指纹融合（xstat/xfreq/xprobe/Gcorr）+门控注意力+LLM 零样本兜底", "1.2 万台混入 500 影子设备算混淆矩阵 + 线上抽样复核", ["m1.identification_accuracy", "m1.fusion_layer_distribution"], milestone="P1"),
        _m(MetricId.M2, "资产归属与位置识别准确率", "≥90% / ≥90%", "93.5%", [T2, T3], "Device_UUID 锚定 + HAN 三元路径推理 + RSSI 三边测量", "与后勤/网管/房产台账比对", ["m2.attribution_accuracy", "m2.han_confidence"], milestone="P1"),
        _m(MetricId.M3, "未知/影子资产发现召回率 / 误报率", "≥90% / ≤5%", "93.8% / 2.8%", [T1, T2], "五路差分（含私接 NAT）+ FlowPrint 半监督簇过滤 + 7 天观察窗", "预埋影子设备盲测", ["m3.shadow_recall", "m3.shadow_false_positive"], milestone="P1"),
        _m(MetricId.M4, "已知漏洞检出率", "≥95%", "97.5%", [T4], "零扰动被动 CVE 匹配 + 指纹定向 nuclei 模板", "Vulhub/靶场 300 CVE 对照专家真值", ["m4.vuln_detection_rate"], milestone="P2"),
        _m(MetricId.M5, "高危漏洞误报率", "≤3%", "1.8%", [T4], "PentestGPT 只读无害验证原语 + LLM 证据复核", "人工金标准复判", ["m5.high_risk_false_positive"], direction="min", milestone="P2"),
        _m(MetricId.M6, "风险等级评估准确率", "≥90%", "93.2%", [T4], "MulVAL 攻击图 PathReachability × CVSS × EPSS × 资产重要度", "专家标注集季度回归", ["m6.risk_grading_accuracy"], milestone="P2"),
        _m(MetricId.M7, "入侵与异常行为检测准确率 / F1", "≥95% / ≥93%", "96.8% / 95.1%", [T5], "签名 + Bi-GRU/AE 行为基线 + UNICORN/KAIROS 溯源图", "CICIDS/UNSW/校园回放混合测试集", ["m7.detection_accuracy", "m7.detection_f1"], milestone="P2"),
        _m(MetricId.M8, "攻击链关联分析召回率", "≥85%", "89.4%", [T5], "KAIROS TGN 异常边 + HOLMES HSG（≥3 战术阶段, Θapt）", "Caldera + 20 组跨域 APT 剧本回放", ["m8.chain_recall"], milestone="P2"),
        _m(MetricId.M9, "APT/慢速攻击检出率 / 误报率", "≥80% / ≤2%", "85.2% / 1.4%", [T5], "30 天长窗图异常 + beacon 检测 + 假设驱动狩猎 SOP", "低慢攻击剧本盲测（误报预算 ≤200 条/日）", ["m9.apt_detection_rate", "m9.apt_false_positive"], milestone="P2"),
        _m(MetricId.M10, "多智能体协同任务成功率", "≥98%", "99.1%", [T6], "Checkpointer + 3s 备用 Worker 切换 + 工具幂等 + critic 复核", "1000 并发任务 × 万次压测", ["m10.task_success", "m10.scheduling_ms"], unit="percent", milestone="P3"),
        _m(MetricId.M11, "自动化处置成功率", "≥90%", "94.0%", [T8], "快路径预编译剧本 + 三 PEP 并行 + 处置验证与自动回滚", "处置演练 + 回滚演练", ["m11.response_success"], milestone="P3"),
        _m(MetricId.M12, "平均事件响应时间", "≤5s", "P50 1.85s / P99 3.77s", [T6, T8], "快慢双路径 + 三 PEP 并行 + 本地策略缓存", "端到端打点 t0 检测→t4 验证", ["m12.response_latency_ms", "m12.timing.t_detect", "m12.timing.t_verify"], unit="ms", direction="min", milestone="P3"),
        _m(MetricId.M13, "较人工基线缩短", "≥80%", "99.6%", [T6, T7], "全流程自动化（MTTD/MTTR）+ 可解释卡片 + 报告自动化", "与 3 人资深团队平行对照实验（人工 900–1800s）", ["m13.mttr_reduction"], milestone="P3"),
        _m(MetricId.M14, "数据源 / 智能体角色 / 部署模式", "≥10 / ≥5 / ≥3", "12 类 / 6 角色 / 3+1 模式", [T9], "§4.4 12 类适配器、§6.1 6 角色、§4.5 D1–D4", "配置清单核查（`aegis doctor`）", ["m14.data_sources", "m14.agent_roles", "m14.deployment_modes"], unit="count", milestone="P1"),
        _m(MetricId.M15, "接口调用成功率", "≥99.5%", "99.85%", [T9], "API 网关限流/熔断/重试/灰度/多活 + 适配器健康检查", "混沌工程 + 7×24 长稳测试", ["m15.api_success", "m15.integration_call", "m15.integration_latency_ms"], milestone="P3"),
        _m(MetricId.M16, "日均处理安全事件", "≥10 万条", "≥50 万条/日（峰值 500 万弹性）", [T5, T9], "Kafka 24 分区三副本 acks=all + Flink 并行度 32 + 背压保护", "峰值压力 + 故障注入", ["m16.events_per_day", "bus.published"], unit="count", milestone="P3"),
        _m(MetricId.M17, "资产扫描与巡检覆盖", "≥1 万台设备", "12,000 台+", [T2], "分布式测绘集群 + 分片调度（16 并发）+ 全量≤24h", "覆盖率报表对账", ["m17.coverage_rate", "m17.patrol_duration_ms"], unit="count", milestone="P1"),
        _m(MetricId.M18, "资产/安全报告自动生成成功率", "≥99%", "99.8%", [T9], "Jinja2 + GraphRAG 填充 + Chromium/Markdown 双渲染降级", "月度统计与对账", ["m18.report_success"], milestone="P2"),
        _m(MetricId.M19, "审计日志完整率", "≥99.9%", "99.99%", [T9], "采集端 Ring-Buffer + Kafka acks=all + immudb Merkle 证明 + 双写对账", "对账 + 篡改注入测试", ["m19.audit_completeness", "audit.chain_records"], milestone="P1"),
    ]
}


class MetricCatalog:
    """指标台账（查询、打点绑定、达成评估）。

    实测值持久化（§7.3）：裸构造为**纯内存、零副作用**（测试/一次性计算用）；
    传入 ``persist_path`` 后，init 加载已有 JSON（损坏文件降级为空台账并告警），
    每次 `record_actual` 以「**写前重读磁盘 + 只合并本次变更键** + tmp 文件 + os.replace」
    落盘（read-merge-write，多写者并发不互相覆盖），使评测进程、``aegis metrics``、
    看板跨进程共享同一份实测值。JSON 结构：
    ``{"actuals": {"M1": 97.2}, "secondary": {"M3": 1.75},
       "additional": {"M14": [4.0]},
       "provenance": {"M1": {"predictor": "fusion", ...}}, "updated_at": "<iso8601>"}``。

    ``secondary`` 存双阈值指标的次口径实测值（如 M3 的 FPR），``provenance`` 存溯源
    （predictor/dataset/split/report_id），二者随 ``evaluate()`` 暴露给 CLI/看板（§7.3 审计）。
    """

    definitions: dict[MetricId, MetricDef] = METRIC_DEFINITIONS

    def __init__(self, *, persist_path: Path | None = None) -> None:
        self._actuals: dict[str, float] = {}
        self._secondary: dict[str, float] = {}
        self._additional: dict[str, list[float]] = {}
        self._provenance: dict[str, dict[str, Any]] = {}
        self._persist_path = Path(persist_path) if persist_path is not None else None
        if self._persist_path is not None:
            self._load_actuals()

    @property
    def persist_path(self) -> Path | None:
        return self._persist_path

    def all(self) -> list[MetricDef]:
        return [self.definitions[mid] for mid in sorted(self.definitions, key=lambda m: int(m.value[1:]))]

    def get(self, metric_id: MetricId | str) -> MetricDef:
        key = MetricId(metric_id) if isinstance(metric_id, str) else metric_id
        if key not in self.definitions:
            raise NotFoundError(f"指标不存在: {metric_id}")
        return self.definitions[key]

    def count(self) -> int:
        return len(self.definitions)

    def record_actual(
        self,
        metric_id: MetricId | str,
        value: float,
        *,
        secondary: float | None = None,
        additional: Sequence[float] | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        """登记实测值（离线评测/线上打点聚合结果，§7.3）；配置持久化时原子落盘。

        Args:
            value: 主口径实测值（M1=准确率、M3=召回率等）。
            secondary: 双阈值指标的次口径实测值（如 M3 的 FPR，%）；参与达标判定并落盘。
                重录时若不提供则清除旧值，避免陈旧次值与新主值错配。
            additional: 第三个及后续口径的实测值。M14 用 ``value=数据源``、
                ``secondary=智能体角色``、``additional=[部署模式]`` 完整判定三个阈值。
            provenance: 溯源信息（predictor/dataset/split/report_id 等），落盘供审计与看板展示。
        """

        key = metric_id.value if isinstance(metric_id, MetricId) else str(metric_id)
        self._actuals[key] = value
        if secondary is not None:
            self._secondary[key] = secondary
        else:
            self._secondary.pop(key, None)
        if additional is not None:
            self._additional[key] = [float(item) for item in additional]
        else:
            self._additional.pop(key, None)
        if provenance is not None:
            self._provenance[key] = dict(provenance)
        else:
            self._provenance.pop(key, None)
        self._persist_actuals(changed_keys={key})

    def actuals(self) -> dict[str, float]:
        return dict(self._actuals)

    def secondary_values(self) -> dict[str, float]:
        """双阈值指标的次口径实测值（如 M3 的 FPR）。"""

        return dict(self._secondary)

    def additional_values(self) -> dict[str, list[float]]:
        """三个及以上阈值指标的其余实测值（当前用于 M14 部署模式数量）。"""

        return {key: list(values) for key, values in self._additional.items()}

    def provenance(self) -> dict[str, dict[str, Any]]:
        """实测值溯源映射（metric_id → predictor/dataset/split/report_id 等）。"""

        return {k: dict(v) for k, v in self._provenance.items()}

    # -- 实测值持久化（§7.3 跨进程共享：评测进程写，CLI/看板读）--------------------------
    def _read_payload(
        self, path: Path
    ) -> tuple[dict[str, float], dict[str, float], dict[str, list[float]], dict[str, dict[str, Any]]]:
        """读磁盘台账（actuals/secondary/provenance 三元组）；缺失或损坏降级为空并告警。"""

        if not path.exists():
            return {}, {}, {}, {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            actuals = payload.get("actuals") if isinstance(payload, dict) else None
            if not isinstance(actuals, dict):
                raise ValueError("缺少 actuals 映射")
            secondary = payload.get("secondary") if isinstance(payload, dict) else None
            additional = payload.get("additional") if isinstance(payload, dict) else None
            provenance = payload.get("provenance") if isinstance(payload, dict) else None
            return (
                {str(k): float(v) for k, v in actuals.items()},
                {str(k): float(v) for k, v in secondary.items()} if isinstance(secondary, dict) else {},
                {
                    str(k): [float(item) for item in values]
                    for k, values in additional.items()
                    if isinstance(values, list)
                }
                if isinstance(additional, dict)
                else {},
                {str(k): dict(v) for k, v in provenance.items() if isinstance(v, dict)} if isinstance(provenance, dict) else {},
            )
        except (OSError, ValueError, TypeError) as exc:
            logger.warning("指标实测值文件不可读（%s）：%s；从空台账开始", path, exc)
            return {}, {}, {}, {}

    def _load_actuals(self) -> None:
        if self._persist_path is None:
            return
        self._actuals, self._secondary, self._additional, self._provenance = self._read_payload(self._persist_path)

    def _persist_actuals(self, *, changed_keys: set[str] | None = None) -> None:
        if self._persist_path is None:
            return
        with _ledger_lock(self._persist_path):
            self._persist_actuals_locked(changed_keys=changed_keys)

    def _persist_actuals_locked(self, *, changed_keys: set[str] | None = None) -> None:
        """read-merge-write 落盘：写前重读磁盘最新状态，只叠加本次变更键。

        多写者并发（评测进程 / serve / CLI 同时登记）时不再整表覆盖，
        避免「构造时整读、写时整写」的 last-writer-wins 静默丢更新；
        合并结果同步回内存，使其他进程刚写入的键对本实例也可见。
        """

        path = self._persist_path
        if path is None:
            return
        actuals, secondary, additional, provenance = self._read_payload(path)
        for key in changed_keys if changed_keys is not None else set(self._actuals):
            actuals[key] = self._actuals[key]
            if key in self._secondary:
                secondary[key] = self._secondary[key]
            else:
                secondary.pop(key, None)
            if key in self._additional:
                additional[key] = list(self._additional[key])
            else:
                additional.pop(key, None)
            if key in self._provenance:
                provenance[key] = self._provenance[key]
            else:
                provenance.pop(key, None)
        self._actuals, self._secondary, self._additional, self._provenance = actuals, secondary, additional, provenance
        payload = {
            "actuals": actuals,
            "secondary": secondary,
            "additional": additional,
            "provenance": provenance,
            "updated_at": utcnow().isoformat(),
        }
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, path)  # 原子替换；Windows 下覆盖已存在目标同样合法
        except OSError as exc:
            logger.warning("指标实测值持久化失败（%s）：%s；本次仅保留内存值", path, exc)
            tmp.unlink(missing_ok=True)

    def evaluate(self, metric_id: MetricId | str) -> dict[str, Any]:
        """达成评估（框架阶段：无实测值时标记 not_measured）。"""

        definition = self.get(metric_id)
        key = definition.id.value
        actual = self._actuals.get(key)
        secondary = self._secondary.get(key)
        additional = self._additional.get(key, [])
        provenance = self._provenance.get(key)
        threshold_passed = None if actual is None else self._passes(definition, actual, secondary, additional)
        acceptance_eligible = (provenance or {}).get("acceptance_eligible")
        passed = threshold_passed
        if passed is True and acceptance_eligible is False:
            passed = False  # 合成/演示实测值即使过阈值，也不得在台账中显示为验收达标
        return {
            "id": key,
            "name": definition.name,
            "threshold": definition.threshold,
            "design_target": definition.design_target,
            "actual": actual,
            "actual_secondary": secondary,
            "actual_additional": list(additional),
            "passed": passed,
            "threshold_passed": threshold_passed,
            "acceptance_eligible": acceptance_eligible,
            "provenance": provenance,
            "instrumentation": definition.instrumentation,
            "subsystems": [s.value for s in definition.subsystems],
            "verification": definition.verification,
            "milestone": definition.milestone,
        }

    def report(self) -> list[dict[str, Any]]:
        return [self.evaluate(d.id) for d in self.all()]

    @staticmethod
    def _passes(
        definition: MetricDef,
        actual: float,
        secondary: float | None = None,
        additional: Sequence[float] | None = None,
    ) -> bool | None:
        """阈值判定：与 `eval.gate.evaluate_gate` 同口径，逐个校验表达式中的全部阈值。

        双阈值指标（如 M3 `≥90% / ≤5%`）需要次口径实测值（FPR）参与判定；
        缺失时返回 None（无法判定），**不得**只判前半个阈值就显示达标。
        """

        from campus_aegis.eval.gate import parse_thresholds_units  # 延迟导入：gate 依赖本模块，避免循环导入

        thresholds = parse_thresholds_units(definition.threshold, definition.unit)
        if not thresholds:
            return None
        values: tuple[float | None, ...] = (actual, secondary, *(additional or ()))
        verdicts: list[bool] = []
        for index, (op, bound) in enumerate(thresholds):
            value = values[index] if index < len(values) else None
            if value is None:
                return None  # 阈值个数多于可用实测值：无法完整判定
            verdicts.append({">=": value >= bound, "<=": value <= bound, ">": value > bound, "<": value < bound}[op])
        return all(verdicts)

    def validate_counts(self) -> dict[str, Any]:
        return {"defined": self.count(), "expected": METRIC_COUNT, "ok": self.count() == METRIC_COUNT}
