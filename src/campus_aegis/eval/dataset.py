"""数据集契约与读写（设计方案 §7.1 综合测试集）。

目录约定：

    datasets/<name>/
      manifest.yaml          数据集元信息（规模、类别数、影子预埋数、文件清单、schema 提示）
      samples.jsonl          每行一个设备样本：四模态观测（Observation）+ 标签 + 影子标记 + split
      ground_truth.csv       ground-truth 台账（§7.1：双人标注 + 仲裁，来源优先级）
      ledger.csv             已备案台账（NetBox 替身），用于 M3 台账差分
      scan_current.csv       本期扫描结果（device_uuid 或 IP）
      scan_previous.csv      上期扫描结果
      change_tickets.csv     ITSM 变更工单覆盖的实体（计划内上线，M3 需排除）
      nat_signals.csv        可选：私接 NAT 信号（ip_id_violation / ts_slope_dev / ttl_dec）

真实数据接入：用 `loaders.UnswIotAdapter` 或自写适配器把原始流量转成 `samples.jsonl`，
字段映射见 `docs/evaluation.md`。
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from campus_aegis.core.constants import AssetStatus, RiskLevel
from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import Asset, AssetType, Service, Software
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import Alert, DetectionLayer, TacticPhase
from campus_aegis.models.graph import GraphEdge, GraphNode
from campus_aegis.models.risk import Vulnerability

logger = get_logger(__name__)

Split = Literal["train", "dev", "test", "blind"]

DEFAULT_FILES = {
    "samples": "samples.jsonl",
    "ground_truth": "ground_truth.csv",
    "ledger": "ledger.csv",
    "scan_current": "scan_current.csv",
    "scan_previous": "scan_previous.csv",
    "change_tickets": "change_tickets.csv",
    "nat_signals": "nat_signals.csv",
    # M4/M6/M8 端到端评测输入（可选；缺失时对应指标 not_evaluated）
    "assets": "assets.jsonl",
    "vulnerabilities": "vulnerabilities.jsonl",
    "vuln_truth": "vuln_truth.csv",
    "risk_truth": "risk_truth.csv",
    "attack_scenarios": "attack_scenarios.jsonl",
}


class GroundTruth(AegisModel):
    """单设备的 ground truth（§7.1 标注规范：双人独立标注 + 仲裁）。"""

    device_uuid: str
    true_type: str  # AssetType 值或自定义长尾类型
    owner_org_id: str | None = None
    responsible_person_id: str | None = None
    space_id: str | None = None
    building: str | None = None
    room: str | None = None
    is_shadow: bool = False
    ledger_registered: bool = True
    criticality: int = 3
    mac: str | None = None
    ip: str | None = None
    switch_port: str | None = None
    account_8021x: str | None = None
    truth_source: str = "procurement_ledger"  # agent_inventory / procurement_ledger / pre_planted / manual
    annotators: list[str] = Field(default_factory=list)
    notes: str | None = None

    def asset_type(self) -> AssetType | None:
        try:
            return AssetType(self.true_type)
        except ValueError:
            return None


class SampleRecord(AegisModel):
    """一个评测样本：四模态观测 + 标签 + 数据划分。"""

    device_uuid: str
    observation: Observation
    truth: GroundTruth
    split: Split = "test"

    @property
    def label(self) -> str:
        return self.truth.true_type


class DatasetManifest(AegisModel):
    """数据集元信息。"""

    name: str
    version: int = 1
    description: str = ""
    license: str = "internal"
    schema_hint: str = "campus_aegis.v1"  # campus_aegis.v1 / unsw_iot / custom
    asset_classes: int = 0
    device_count: int = 0
    shadow_devices: int = 0
    files: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_FILES))
    splits: dict[str, int] = Field(default_factory=dict)
    class_distribution: dict[str, int] = Field(default_factory=dict)
    created_at: str = Field(default_factory=lambda: utcnow().isoformat())
    acceptance_eligible: bool = False  # 仅真实校园数据可为 true；合成/演示数据必须为 false
    notes: str | None = None


class AttributionEvidence(AegisModel):
    """Observed topology/identity/business facts, kept separate from evaluation labels."""

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class EvalAsset(AegisModel):
    """M4/M6 评测资产（软件清单 + 重要度 + 暴露面；与识别样本解耦）。"""

    device_uuid: str
    type: str = "other"
    vendor: str | None = None
    model: str | None = None
    os: str | None = None
    criticality: int = Field(default=3, ge=1, le=5)
    zone_id: str | None = None
    space_id: str | None = None
    owner_org_id: str | None = None
    software: list[Software] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)

    def to_asset(self) -> Asset:
        try:
            asset_type = AssetType(self.type)
        except ValueError:
            asset_type = AssetType.OTHER
        return Asset(
            asset_id=self.device_uuid,
            device_uuid=self.device_uuid,
            type=asset_type,
            vendor=self.vendor,
            model=self.model,
            os=self.os,
            criticality=self.criticality,
            status=AssetStatus.MANAGED,
            zone_id=self.zone_id,
            space_id=self.space_id,
            owner_org_id=self.owner_org_id,
            software=list(self.software),
            services=list(self.services),
        )


class RiskTruth(AegisModel):
    """M6 专家定级真值（与平台评分公式独立；按设备-漏洞对）。"""

    device_uuid: str
    vuln_id: str
    expected_level: str
    expert: str | None = None
    notes: str | None = None

    def level(self) -> RiskLevel:
        return RiskLevel(self.expected_level)


class AttackScenarioAlert(AegisModel):
    """M8 剧本告警（带金标准战术标签，作为"已标注攻击数据"输入）。"""

    alert_id: str
    rule_id: str | None = None
    title: str = "scenario alert"
    device_uuid: str | None = None
    attck_ids: list[str] = Field(default_factory=list)
    tactic_phases: list[TacticPhase] = Field(default_factory=list)
    confidence: float = 0.9
    evidence_ids: list[str] = Field(default_factory=list)
    trace_id: str | None = None

    def to_alert(self) -> Alert:
        return Alert(
            alert_id=self.alert_id,
            rule_id=self.rule_id,
            engine="scenario",
            layer=DetectionLayer.L1_SIGNATURE,
            title=self.title,
            device_uuid=self.device_uuid,
            attck_ids=list(self.attck_ids),
            tactic_phases=list(self.tactic_phases),
            label_source="scenario",
            label_confidence=1.0,
            confidence=self.confidence,
            evidence_ids=list(self.evidence_ids),
            trace_id=self.trace_id,
        )


class AttackScenarioTruth(AegisModel):
    """M8 攻击链金标准（同一战役的告警集合 + 是否判定为 APT）。"""

    chain_id: str
    alert_ids: list[str] = Field(default_factory=list)
    tactic_phases: list[TacticPhase] = Field(default_factory=list)
    qualifies_as_apt: bool = True


class AttackScenario(AegisModel):
    """单个攻击剧本：告警序列 + 金标准链。"""

    scenario_id: str
    alerts: list[AttackScenarioAlert] = Field(default_factory=list)
    truth: AttackScenarioTruth


class AttackScenarioEvaluation(AegisModel):
    """M8 单剧本评测结果（保留未匹配告警，供复核）。"""

    scenario_id: str
    truth_alert_ids: list[str] = Field(default_factory=list)
    predicted_alert_ids: list[str] = Field(default_factory=list)
    matched: bool = False
    jaccard: float = 0.0
    predicted_chains: int = 0
    apt_agreement: bool | None = None
    missing_alert_ids: list[str] = Field(default_factory=list)
    extra_alert_ids: list[str] = Field(default_factory=list)


class Dataset(AegisModel):
    """加载后的数据集对象。"""

    manifest: DatasetManifest
    samples: list[SampleRecord] = Field(default_factory=list)
    ledger: list[str] = Field(default_factory=list)
    scan_current: list[str] = Field(default_factory=list)
    scan_previous: list[str] = Field(default_factory=list)
    change_tickets: list[str] = Field(default_factory=list)
    nat_signals: dict[str, dict[str, float]] = Field(default_factory=dict)
    attribution_evidence: AttributionEvidence | None = None
    # M4/M6/M8 端到端评测输入（可选）
    assets: list[EvalAsset] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    vuln_truth: dict[str, list[str]] = Field(default_factory=dict)
    risk_truth: list[RiskTruth] = Field(default_factory=list)
    attack_scenarios: list[AttackScenario] = Field(default_factory=list)
    root: Path | None = None

    # -- 视图 -------------------------------------------------------------------------
    def split(self, name: Split) -> list[SampleRecord]:
        return [s for s in self.samples if s.split == name]

    def labels(self) -> list[str]:
        return sorted({s.label for s in self.samples})

    def class_distribution(self) -> dict[str, int]:
        return dict(sorted(Counter(s.label for s in self.samples).items()))

    def shadow_ids(self) -> set[str]:
        return {s.device_uuid for s in self.samples if s.truth.is_shadow}

    def observed_ids(self, split: Split | None = None) -> list[str]:
        pool = self.samples if split is None else self.split(split)
        return [s.device_uuid for s in pool]

    def truth_map(self) -> dict[str, GroundTruth]:
        return {s.device_uuid: s.truth for s in self.samples}

    def sample(self, device_uuid: str) -> SampleRecord:
        for record in self.samples:
            if record.device_uuid == device_uuid:
                return record
        raise NotFoundError(f"样本不存在: {device_uuid}")

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.manifest.name,
            "version": self.manifest.version,
            "devices": len(self.samples),
            "classes": len(self.labels()),
            "distribution": self.class_distribution(),
            "shadow_devices": len(self.shadow_ids()),
            "ledger": len(self.ledger),
            "scan_current": len(self.scan_current),
            "scan_previous": len(self.scan_previous),
            "change_tickets": len(self.change_tickets),
            "nat_signals": len(self.nat_signals),
            "splits": dict(Counter(s.split for s in self.samples)),
            "schema_hint": self.manifest.schema_hint,
            "acceptance_eligible": self.manifest.acceptance_eligible,
            "eval_assets": len(self.assets),
            "vulnerabilities": len(self.vulnerabilities),
            "vuln_truth_pairs": sum(len(v) for v in self.vuln_truth.values()),
            "risk_truth": len(self.risk_truth),
            "attack_scenarios": len(self.attack_scenarios),
        }


# --- 读写 ------------------------------------------------------------------------------
def _read_id_column(path: Path, column: str = "id") -> list[str]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return []
        key = column if column in reader.fieldnames else (reader.fieldnames[0] if reader.fieldnames else "id")
        return [str(row[key]).strip() for row in reader if row.get(key)]


def _read_nat_signals(path: Path) -> dict[str, dict[str, float]]:
    if not path.exists():
        return {}
    out: dict[str, dict[str, float]] = {}
    with path.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            device = str(row.get("device_uuid") or row.get("id") or "").strip()
            if not device:
                continue
            out[device] = {k: float(v) for k, v in row.items() if k not in {"device_uuid", "id"} and v not in (None, "")}
    return out


def _read_jsonl_models(path: Path, model: Any) -> list[Any]:
    if not path.exists():
        return []
    items: list[Any] = []
    with path.open("r", encoding="utf-8-sig") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(model.model_validate(json.loads(line)))
            except Exception as exc:  # noqa: BLE001
                raise ValidationError(f"{path.name}:{line_no}: 记录校验失败: {exc}") from exc
    return items


def _read_pair_truth(path: Path, *, require_level: bool = False) -> tuple[dict[str, list[str]], list[RiskTruth]]:
    vuln_truth: dict[str, list[str]] = {}
    risk_truth: list[RiskTruth] = []
    if not path.exists():
        return vuln_truth, risk_truth
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        required = {"device_uuid", "vuln_id"}
        if require_level:
            required.add("expected_level")
        if not required.issubset(reader.fieldnames or []):
            raise ValidationError(f"{path.name}: required columns: {sorted(required)}")
        for row in reader:
            device = str(row.get("device_uuid") or "").strip()
            vuln_id = str(row.get("vuln_id") or "").strip()
            if not device or not vuln_id:
                raise ValidationError(f"{path.name}: device_uuid/vuln_id 不得为空")
            vuln_truth.setdefault(device, []).append(vuln_id)
            if require_level:
                try:
                    level = RiskLevel(str(row.get("expected_level") or "").strip())
                except ValueError as exc:
                    raise ValidationError(f"{path.name}: 非法 expected_level: {row.get('expected_level')}") from exc
                risk_truth.append(RiskTruth(
                    device_uuid=device, vuln_id=vuln_id, expected_level=level.value,
                    expert=(row.get("expert") or None), notes=(row.get("notes") or None),
                ))
    return vuln_truth, risk_truth


def load_dataset(directory: str | Path, *, splits: Iterable[Split] | None = None) -> Dataset:
    """从目录加载数据集。"""

    root = Path(directory).expanduser().resolve()
    manifest_path = root / "manifest.yaml"
    if not manifest_path.exists():
        raise NotFoundError(f"数据集缺少 manifest.yaml: {root}")

    import yaml

    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = DatasetManifest.model_validate(yaml.safe_load(fh) or {})

    files = {**DEFAULT_FILES, **manifest.files}
    samples_path = root / files["samples"]
    if not samples_path.exists():
        raise NotFoundError(f"样本文件不存在: {samples_path}")

    samples: list[SampleRecord] = []
    wanted = set(splits) if splits else None
    with samples_path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"样本 JSON 解析失败（{samples_path.name}:{line_no}）: {exc}") from exc
            record = SampleRecord.model_validate(payload)
            if wanted is None or record.split in wanted:
                samples.append(record)
    if not samples:
        raise ValidationError(f"数据集为空或未匹配到指定 split: {root}（splits={sorted(wanted) if wanted else 'all'}）")

    truth_path = root / files["ground_truth"]
    truth_rows: dict[str, GroundTruth] = {}
    if truth_path.exists():
        with truth_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                device = str(row.get("device_uuid") or "").strip()
                if device:
                    truth_rows[device] = GroundTruth.model_validate(_coerce_truth_row(row))

    for record in samples:
        external = truth_rows.get(record.device_uuid)
        if external is not None:
            record.truth = external  # ground_truth.csv 优先（§7.1 标注规范）

    evidence_path = root / files.get("attribution_evidence", "attribution_evidence.json")
    evidence = AttributionEvidence.model_validate_json(evidence_path.read_text(encoding="utf-8-sig")) if evidence_path.exists() else None
    vuln_truth, _ = _read_pair_truth(root / files["vuln_truth"])
    _, risk_truth = _read_pair_truth(root / files["risk_truth"], require_level=True)
    if not vuln_truth and risk_truth:
        vuln_truth = {}
        for item in risk_truth:
            vuln_truth.setdefault(item.device_uuid, []).append(item.vuln_id)
    dataset = Dataset(
        attribution_evidence=evidence,
        manifest=manifest,
        samples=samples,
        ledger=_read_id_column(root / files["ledger"]),
        scan_current=_read_id_column(root / files["scan_current"]),
        scan_previous=_read_id_column(root / files["scan_previous"]),
        change_tickets=_read_id_column(root / files["change_tickets"]),
        nat_signals=_read_nat_signals(root / files["nat_signals"]),
        assets=_read_jsonl_models(root / files["assets"], EvalAsset),
        vulnerabilities=_read_jsonl_models(root / files["vulnerabilities"], Vulnerability),
        vuln_truth=vuln_truth,
        risk_truth=risk_truth,
        attack_scenarios=_read_jsonl_models(root / files["attack_scenarios"], AttackScenario),
        root=root,
    )
    logger.info(
        "数据集加载完成: %s v%d 样本=%d 类别=%d 影子=%d",
        manifest.name,
        manifest.version,
        len(samples),
        len(dataset.labels()),
        len(dataset.shadow_ids()),
    )
    return dataset


def _coerce_truth_row(row: dict[str, Any]) -> dict[str, Any]:
    """CSV 字符串 → 强类型字段。"""

    out: dict[str, Any] = {k: v for k, v in row.items() if v not in (None, "")}
    for key in ("is_shadow", "ledger_registered"):
        if key in out:
            out[key] = str(out[key]).strip().lower() in {"1", "true", "yes", "y"}
    for key in ("criticality",):
        if key in out:
            out[key] = int(float(out[key]))
    if "annotators" in out and isinstance(out["annotators"], str):
        out["annotators"] = [a.strip() for a in out["annotators"].split("|") if a.strip()]
    out.setdefault("device_uuid", row.get("device_uuid"))
    return out


def save_dataset(dataset: Dataset, directory: str | Path) -> Path:
    """落盘数据集（供 `aegis eval synth` 生成可复现测试集）。"""

    root = Path(directory).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    files = {**DEFAULT_FILES, **dataset.manifest.files}

    with (root / files["samples"]).open("w", encoding="utf-8", newline="\n") as fh:
        for record in dataset.samples:
            fh.write(record.model_dump_json(exclude_none=True) + "\n")

    evidence_path = root / files.get("attribution_evidence", "attribution_evidence.json")
    if dataset.attribution_evidence is not None:
        evidence_path.write_text(dataset.attribution_evidence.model_dump_json(indent=2), encoding="utf-8")
    elif evidence_path.exists():
        evidence_path.unlink()

    truth_fields = list(GroundTruth.model_fields)
    with (root / files["ground_truth"]).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=truth_fields)
        writer.writeheader()
        for record in dataset.samples:
            row = record.truth.model_dump(mode="json")
            row["annotators"] = "|".join(record.truth.annotators)
            writer.writerow({k: row.get(k, "") for k in truth_fields})

    for key in ("ledger", "scan_current", "scan_previous", "change_tickets"):
        values = getattr(dataset, key)
        with (root / files[key]).open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["id"])
            for value in values:
                writer.writerow([value])

    with (root / files["nat_signals"]).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["device_uuid", "ip_id_monotonic_violation", "tcp_timestamp_slope_dev", "ttl_hop_anomaly_decrement", "distinct_ttl_values"])
        for device, signals in sorted(dataset.nat_signals.items()):
            writer.writerow(
                [
                    device,
                    signals.get("ip_id_monotonic_violation", 0.0),
                    signals.get("tcp_timestamp_slope_dev", 0.0),
                    int(signals.get("ttl_hop_anomaly_decrement", 0)),
                    int(signals.get("distinct_ttl_values", 0)),
                ]
            )

    for key, models in (("assets", dataset.assets), ("vulnerabilities", dataset.vulnerabilities),
                        ("attack_scenarios", dataset.attack_scenarios)):
        path = root / files[key]
        if models:
            with path.open("w", encoding="utf-8", newline="\n") as fh:
                for model in models:
                    fh.write(model.model_dump_json(exclude_none=True) + "\n")
        elif path.exists():
            path.unlink()

    with (root / files["vuln_truth"]).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["device_uuid", "vuln_id"])
        for device, vuln_ids in sorted(dataset.vuln_truth.items()):
            for vuln_id in vuln_ids:
                writer.writerow([device, vuln_id])

    with (root / files["risk_truth"]).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["device_uuid", "vuln_id", "expected_level", "expert", "notes"])
        for item in dataset.risk_truth:
            writer.writerow([item.device_uuid, item.vuln_id, item.expected_level, item.expert or "", item.notes or ""])

    import yaml

    manifest = dataset.manifest.model_copy(deep=True)
    manifest.device_count = len(dataset.samples)
    manifest.asset_classes = len(dataset.labels())
    manifest.shadow_devices = len(dataset.shadow_ids())
    manifest.class_distribution = dataset.class_distribution()
    manifest.splits = dict(Counter(s.split for s in dataset.samples))
    dataset.manifest = manifest
    with (root / "manifest.yaml").open("w", encoding="utf-8", newline="\n") as fh:
        yaml.safe_dump(manifest.model_dump(mode="json"), fh, allow_unicode=True, sort_keys=False)

    logger.info("数据集已写入: %s（样本 %d）", root, len(dataset.samples))
    return root
