"""跨来源特征契约检查（§7.1 数据契约 / §7.3 模型门禁）。

在把任何新来源数据（如 HomeMole）送入已训练模型前，自动检查：

1. **特征契约**：目标数据是否包含模型全部特征（缺失即不可用）、多余特征（忽略但报告）、
   数值是否有限；
2. **域偏移**：以参考训练集（UNSW）的均值/标准差计算目标数据每特征 |z|；
3. **方向一致性**：同名特征在不同来源的**类间方向**是否一致。方向反转意味着同一特征在
   两套数据中语义不同（例如 ``up_down_byte_ratio`` 取决于采集点与设备角色），模型学到的
   相关会直接失效——这是 HomeMole 摄像头全部误判的根因。

检查结论用于**门控**：缺失特征/非有限值/方向反转 → ``ok=false``，禁止直接推理，
必须人工复核或重新训练。CLI：``aegis model contract-check``。
"""

from __future__ import annotations

import json
import math
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import NotFoundError, ValidationError


@dataclass
class FeatureSet:
    """一组带标签的特征矩阵。"""

    names: list[str]
    rows: list[list[float]]
    labels: list[str]
    source: str = ""
    notes: dict[str, Any] = field(default_factory=dict)


def load_features(path: str | Path) -> FeatureSet:
    """加载特征集：数据集目录（features.npz）或 HomeMole 窗口 JSON。"""

    target = Path(path).expanduser().resolve()
    if target.is_dir():
        npz = target / "features.npz"
        if not npz.exists():
            raise NotFoundError(f"数据集缺少 features.npz: {target}")
        import numpy as np

        data = np.load(npz)
        names = [str(name) for name in data["feature_names"]]
        matrix = data["X"]
        labels = [str(label) for label in data["y"]]
        return FeatureSet(names=names, rows=[[float(v) for v in row] for row in matrix],
                          labels=labels, source=str(target))
    if target.suffix.lower() == ".json":
        payload = json.loads(target.read_text(encoding="utf-8"))
        windows = payload.get("windows")
        if not isinstance(windows, list) or not windows:
            raise ValidationError(f"JSON 特征文件缺少 windows: {target}")
        names = list(windows[0]["features"].keys())
        rows, labels = [], []
        for window in windows:
            features = window.get("features") or {}
            rows.append([float(features.get(name, 0.0)) for name in names])
            labels.append(str(window.get("function_mapping") or window.get("label") or "unknown"))
        notes = {key: payload.get(key) for key in ("source_sha256", "window_seconds", "scope") if key in payload}
        return FeatureSet(names=names, rows=rows, labels=labels, source=str(target), notes=notes)
    raise ValidationError(f"不支持的特征路径（需数据集目录或 HomeMole JSON）: {target}")


def load_model_features(model_dir: str | Path) -> list[str]:
    manifest_path = Path(model_dir).expanduser().resolve() / "manifest.json"
    if not manifest_path.exists():
        raise NotFoundError(f"模型目录缺少 manifest.json: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    names = manifest.get("feature_names")
    if not isinstance(names, list) or not names:
        raise ValidationError("模型 manifest 缺少 feature_names")
    return [str(name) for name in names]


def check_contract(model_features: list[str], target: FeatureSet) -> dict[str, Any]:
    """特征名称/有限性检查。"""

    model_set, target_set = set(model_features), set(target.names)
    missing = [name for name in model_features if name not in target_set]
    extra = [name for name in target.names if name not in model_set]
    nonfinite = []
    for row_index, row in enumerate(target.rows):
        for column, value in enumerate(row):
            if not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                nonfinite.append({"row": row_index, "feature": target.names[column]})
    return {
        "model_features": len(model_features),
        "target_features": len(target.names),
        "missing": missing,
        "extra": extra,
        "nonfinite": nonfinite[:20],
        "nonfinite_count": len(nonfinite),
        "contract_ok": not missing and not nonfinite,
    }


def domain_shift(reference: FeatureSet, target: FeatureSet, features: list[str]) -> dict[str, Any]:
    """以参考集均值/标准差计算目标集每特征 |z|（中位/最大）。"""

    ref_index = {name: index for index, name in enumerate(reference.names)}
    tgt_index = {name: index for index, name in enumerate(target.names)}
    per_feature: dict[str, dict[str, float]] = {}
    for name in features:
        if name not in ref_index or name not in tgt_index:
            continue
        ref_values = [row[ref_index[name]] for row in reference.rows]
        mean = statistics.fmean(ref_values)
        std = statistics.pstdev(ref_values) or 1.0
        zs = [abs(row[tgt_index[name]] - mean) / std for row in target.rows]
        per_feature[name] = {"median_abs_z": round(statistics.median(zs), 3),
                             "max_abs_z": round(max(zs), 3)}
    ranked = sorted(per_feature.items(), key=lambda item: item[1]["median_abs_z"], reverse=True)
    return {"top": [{"feature": name, **stats} for name, stats in ranked[:10]],
            "features_over_5": [name for name, stats in ranked if stats["median_abs_z"] > 5]}


def direction_consistency(reference: FeatureSet, target: FeatureSet, features: list[str],
                          *, min_effect: float = 0.5) -> dict[str, Any]:
    """检测同名特征的类间方向是否翻转（跨来源语义不一致）。

    仅在参考集中具有判别力（类均值差 / 总体标准差 ≥ ``min_effect``）的特征参与判定；
    目标集中方向相反 → ``flipped``。返回逐特征明细与汇总。
    """

    ref_idx = {name: index for index, name in enumerate(reference.names)}
    tgt_idx = {name: index for index, name in enumerate(target.names)}
    ref_classes = sorted(set(reference.labels))
    tgt_classes = sorted(set(target.labels))
    common = [label for label in ref_classes if label in tgt_classes]

    def class_means(feature_set: FeatureSet, index: int, classes: list[str]) -> dict[str, float]:
        means = {}
        for label in classes:
            values = [row[index] for row, row_label in zip(feature_set.rows, feature_set.labels, strict=True)
                      if row_label == label]
            means[label] = statistics.fmean(values) if values else 0.0
        return means

    details: list[dict[str, Any]] = []
    for name in features:
        if name not in ref_idx or name not in tgt_idx or len(common) < 2:
            continue
        ref_values = [row[ref_idx[name]] for row in reference.rows]
        overall_std = statistics.pstdev(ref_values) or 1.0
        ref_means = class_means(reference, ref_idx[name], common)
        tgt_means = class_means(target, tgt_idx[name], common)
        pairs = []
        for i, first in enumerate(common):
            for second in common[i + 1:]:
                ref_diff = ref_means[first] - ref_means[second]
                tgt_diff = tgt_means[first] - tgt_means[second]
                effect = abs(ref_diff) / overall_std
                if effect < min_effect:
                    continue  # 参考集中无判别力，方向无意义
                pairs.append({
                    "pair": [first, second],
                    "reference_diff": round(ref_diff, 3),
                    "target_diff": round(tgt_diff, 3),
                    "flipped": ref_diff * tgt_diff < 0,
                    "reference_effect": round(effect, 3),
                })
        if pairs:
            details.append({"feature": name, "pairs": pairs,
                            "flipped": any(pair["flipped"] for pair in pairs)})
    flipped = [item["feature"] for item in details if item["flipped"]]
    return {"classes_compared": common, "features_checked": len(details),
            "flipped": flipped, "details": details}


def evaluate(model_dir: str | Path, target_path: str | Path, reference_path: str | Path | None = None) -> dict[str, Any]:
    """完整检查并给出门控结论（ok 才允许直接推理）。"""

    model_features = load_model_features(model_dir)
    target = load_features(target_path)
    contract = check_contract(model_features, target)
    report: dict[str, Any] = {
        "model": str(Path(model_dir)),
        "target": target.source,
        "target_notes": target.notes,
        "classes": sorted(set(target.labels)),
        "samples": len(target.rows),
        "contract": contract,
    }
    if reference_path is not None:
        reference = load_features(reference_path)
        report["reference"] = reference.source
        report["domain_shift"] = domain_shift(reference, target, model_features)
        report["direction"] = direction_consistency(reference, target, model_features)
    flipped = report.get("direction", {}).get("flipped", [])
    report["ok"] = contract["contract_ok"] and not flipped
    reasons = []
    if contract["missing"]:
        reasons.append(f"缺少模型特征 {len(contract['missing'])} 项")
    if contract["nonfinite_count"]:
        reasons.append(f"非有限数值 {contract['nonfinite_count']} 处")
    if flipped:
        reasons.append(f"特征方向反转 {len(flipped)} 项（跨来源语义不一致）")
    report["reasons"] = reasons
    report["note"] = ("ok=true 仅表示特征契约与方向一致，不代表准确率；跨来源准确率仍需标注测试集。"
                      " 方向反转时必须停止直接推理，先统一特征定义或重新训练。")
    return report
