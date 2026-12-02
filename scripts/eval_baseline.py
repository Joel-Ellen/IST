"""重算基线数字（供 docs/evaluation.md 第 6 节引用）。

用法：
    python scripts/eval_baseline.py [--dataset datasets/synthetic] [--split test] [--devices 600] [--regen]

注意：predictors 含 `trained`（L1 门控融合训练基线），需要 ml extra
（lightgbm / scikit-learn）；未安装或实现未落地时请先用
`--predictors oracle,majority,rule,fusion` 口径（CLI `aegis eval run` 默认即此）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.cli import _force_utf8_stdio
    _force_utf8_stdio()
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default=str(ROOT / "datasets" / "synthetic"))
    parser.add_argument("--split", default="test")
    parser.add_argument("--devices", type=int, default=600)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--regen", action="store_true", help="先重新生成合成数据集")
    parser.add_argument("--report-dir", default=str(ROOT / "var" / "eval"))
    parser.add_argument("--predictors", default="oracle,majority,rule,fusion,trained")
    parser.add_argument("--gate-predictor", default="fusion", help="用于 M1 门禁判定的预测器")
    parser.add_argument("--metrics", default="M1,M2,M3", help="逗号分隔；公共集缺少归属/影子真值时应只传 M1")
    args = parser.parse_args()

    from campus_aegis.eval.dataset import load_dataset, save_dataset
    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.report import write_report
    from campus_aegis.eval.runner import EvaluationRunner
    from campus_aegis.eval.synthetic import generate_synthetic_dataset
    from campus_aegis.platform.container import build_container

    if args.regen:
        save_dataset(generate_synthetic_dataset(devices=args.devices, seed=args.seed), args.dataset)

    dataset = load_dataset(args.dataset)
    summary = dataset.summary()
    print(f"数据集: {summary['name']} 样本条数={summary['devices']} 类别={summary['classes']} "
          f"影子={summary['shadow_devices']} 台账={summary['ledger']} 工单={summary['change_tickets']} splits={summary['splits']}")

    metrics = tuple(item.strip() for item in args.metrics.split(",") if item.strip())
    report = EvaluationRunner(build_container()).run(
        dataset,
        predictors=tuple(name.strip() for name in args.predictors.split(",") if name.strip()),
        metrics=metrics,
        split=None if args.split == "all" else args.split,
        record=False,
    )
    for outcome in report.outcomes:
        line = f"{outcome.metric_id:3s} {outcome.predictor:12s} primary={outcome.primary_value} secondary={outcome.secondary_value} samples={outcome.samples}"
        detail = outcome.detail
        if outcome.metric_id == "M1":
            line += f" layers={detail['layer_distribution']} unresolved={detail['unresolved_rate']} macro_f1={detail['macro_f1']}"
        elif outcome.metric_id == "M2":
            line += f" owner_top1={detail['owner_top1_accuracy']} owner_top3={detail['owner_top3_accuracy']} location={detail['location_top1_accuracy']}"
        elif outcome.metric_id == "M3":
            line += f" tp={detail['tp']} fp={detail['fp']} fn={detail['fn']} fpr={detail['false_positive_rate']} reasons={detail['by_reason']}"
        print(line)

    print()
    print(evaluate_gate(report, metrics=metrics, predictor=args.gate_predictor).to_markdown())
    print()
    print(write_report(report, args.report_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
