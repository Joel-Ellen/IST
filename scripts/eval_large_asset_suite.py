"""Build and evaluate a 10,000+ device isolated test split for M1-M3."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.core.config import load_settings
    from campus_aegis.eval.dataset import load_dataset, save_dataset
    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.report import load_report, write_report
    from campus_aegis.eval.runner import EvaluationRunner
    from campus_aegis.eval.synthetic import generate_synthetic_dataset
    from campus_aegis.platform.container import build_container

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--devices", type=int, default=20_000)
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--dataset", type=Path, default=ROOT / "datasets/simulated/asset-eval-20000-v3")
    parser.add_argument("--out", type=Path, default=ROOT / "var/eval/asset-eval-20000-v3")
    parser.add_argument("--regenerate", action="store_true")
    parser.add_argument("--reuse-report", action="store_true", help="数据未变时复用 out/latest.json")
    args = parser.parse_args()

    if args.devices < 18_500:
        parser.error("默认 55% test 配比下至少需要 18,500 台，才能稳定得到 10,000+ 独立测试样本")
    if args.regenerate or not (args.dataset / "manifest.yaml").exists():
        dataset = generate_synthetic_dataset(
            devices=args.devices,
            seed=args.seed,
            name="asset-eval-20000-v3",
            split_weights=(0.35, 0.05, 0.55, 0.05),
        )
        save_dataset(dataset, args.dataset)
    dataset = load_dataset(args.dataset)
    test_samples = len(dataset.split("test"))
    if test_samples < 10_000:
        raise RuntimeError(f"独立 test 样本不足 10,000：{test_samples}")
    latest_report = args.out / "latest.json"
    if args.reuse_report and latest_report.exists():
        report = load_report(latest_report)
        if report.dataset_summary.get("devices") != len(dataset.samples) or report.split != "test":
            raise RuntimeError("latest.json 与当前数据集不匹配，不能复用")
        paths = {
            "json": str(latest_report),
            "markdown": str(args.out / "latest.md"),
        }
    else:
        report = EvaluationRunner(build_container(load_settings())).run(
            dataset,
            predictors=("trained",),
            metrics=("M1", "M2", "M3"),
            split="test",
            record=False,
        )
        report.notes.extend(
            [
                f"独立 test 划分包含 {test_samples} 台设备，满足任务书不少于 10,000 台测试设备的规模要求。",
                "数据仍为合成，acceptance_eligible=false；不得替代校园人工金标准。",
            ]
        )
        paths = write_report(report, args.out)
    gate = evaluate_gate(report, metrics=("M1", "M2", "M3"), predictor="trained")
    result = {
        "dataset": str(args.dataset),
        "devices": len(dataset.samples),
        "test_samples": test_samples,
        "classes": dataset.summary()["classes"],
        "gate_passed": gate.passed,
        "json": paths["json"],
        "markdown": paths["markdown"],
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if gate.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
