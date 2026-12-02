"""Prepare verified UNSW packet metadata; no API calls and no synthetic observations."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import Dataset, DatasetManifest, GroundTruth, SampleRecord, save_dataset
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import AssetType


def device_splits(labels: list[dict], seed: str) -> dict[str, str]:
    by_class = defaultdict(set)
    assigned = {}
    group_labels = {}
    for row in labels:
        if row["true_type"]:
            if (
                row["physical_group"] in group_labels
                and group_labels[row["physical_group"]] != row["true_type"]
            ):
                raise ValidationError("Physical group has conflicting classes")
            group_labels[row["physical_group"]] = row["true_type"]
            by_class[row["true_type"]].add(row["physical_group"])
    for label, groups in by_class.items():
        if len(groups) < 3:
            raise ValidationError(f"Need at least 3 physical groups per class: {label}")
        order = sorted(groups, key=lambda group: hashlib.sha256((seed + group).encode()).hexdigest())
        train = max(1, int(len(order) * 0.6))
        dev = max(1, int(len(order) * 0.2))
        for index, group in enumerate(order):
            split = "train" if index < train else "dev" if index < train + dev else "test"
            if group in assigned and assigned[group] != split:
                raise ValidationError("Conflicting physical-group labels")
            assigned[group] = split
    return assigned


def prepare(config_path: Path, project_root: Path) -> dict:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    raw = project_root / config["raw_root"]
    output = project_root / config["output"]
    if output.exists():
        raise ValidationError("Prepared version already exists; use a new output path")
    with (project_root / config["labels"]).open(encoding="utf-8-sig", newline="") as label_file:
        labels = list(csv.DictReader(label_file))
    known = {row["mac"]: row for row in labels if row["true_type"]}
    split_by_group = device_splits(labels, config["split_seed"])
    manifest = json.loads((raw / "download_manifest.json").read_text(encoding="utf-8"))
    window = int(config["window_seconds"])
    packet_cap = int(config["max_packets_per_window"])
    flow_cap = int(config["max_flows_per_window"])
    if window != 900 or min(packet_cap, flow_cap) < 1:
        raise ValidationError("Current xstat extractor requires a 900-second window and positive caps")
    buckets = {}
    counts = Counter()
    source_hashes = {}
    for item in manifest["files"]:
        path = raw / item["name"]
        with path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest != item["sha256"]:
            raise ValidationError(f"Source checksum mismatch: {path.name}")
        source_hashes[path.name] = digest
        if not path.name.endswith(".csv.zip"):
            continue
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if not name.endswith(".csv"):
                    continue
                with archive.open(name) as stream:
                    reader = csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8-sig"))
                    required = {
                        "TIME",
                        "Size",
                        "eth.src",
                        "eth.dst",
                        "IP.src",
                        "IP.dst",
                        "IP.proto",
                        "port.src",
                        "port.dst",
                    }
                    if not required.issubset(reader.fieldnames or []):
                        raise ValidationError("Source packet schema mismatch")
                    for row in reader:
                        counts["raw_packets"] += 1
                        src, dst = row["eth.src"].lower(), row["eth.dst"].lower()
                        if (
                            src in known
                            and dst in known
                            and split_by_group[known[src]["physical_group"]]
                            != split_by_group[known[dst]["physical_group"]]
                        ):
                            counts["cross_split_local_packets_excluded"] += 1
                            continue
                        try:
                            ts = float(row["TIME"])
                            size = int(row["Size"])
                            if not math.isfinite(ts) or size < 0:
                                raise ValueError()
                        except (ValueError, TypeError):
                            counts["bad_packets"] += 1
                            continue
                        for mac, direction in ((src, "up"), (dst, "down")):
                            if mac not in known or (src == dst and direction == "down"):
                                continue
                            slot = int(ts // window) * window
                            bucket = buckets.setdefault(
                                (mac, slot), {"packets": [], "flows": {}, "count": 0, "files": set()}
                            )
                            bucket["count"] += 1
                            bucket["files"].add(path.name)
                            if len(bucket["packets"]) < packet_cap:
                                bucket["packets"].append({"ts": ts, "size": size, "direction": direction})
                            device_ip = row["IP.src"] if direction == "up" else row["IP.dst"]
                            peer_ip = row["IP.dst"] if direction == "up" else row["IP.src"]
                            try:
                                device_port = int(row["port.src"] if direction == "up" else row["port.dst"])
                                peer_port = int(row["port.dst"] if direction == "up" else row["port.src"])
                            except ValueError:
                                device_port = peer_port = 0
                            protocol = {"6": "tcp", "17": "udp", "1": "icmp"}.get(
                                row["IP.proto"], row["IP.proto"]
                            )
                            flow_key = (device_ip, peer_ip, device_port, peer_port, protocol)
                            if flow_key not in bucket["flows"]:
                                if len(bucket["flows"]) >= flow_cap:
                                    counts["packets_outside_retained_flows"] += 1
                                    continue
                                bucket["flows"][flow_key] = {
                                    "src_ip": device_ip,
                                    "dst_ip": peer_ip,
                                    "src_port": device_port,
                                    "dst_port": peer_port,
                                    "protocol": protocol,
                                    "bytes_up": 0,
                                    "bytes_down": 0,
                                    "packets_up": 0,
                                    "packets_down": 0,
                                    "start": ts,
                                    "end": ts,
                                }
                            flow = bucket["flows"][flow_key]
                            flow["bytes_" + direction] += size
                            flow["packets_" + direction] += 1
                            flow["start"] = min(flow["start"], ts)
                            flow["end"] = max(flow["end"], ts)
    samples = []
    groups = defaultdict(set)
    per_class = defaultdict(Counter)
    for (mac, slot), bucket in sorted(buckets.items()):
        if bucket["count"] < int(config["minimum_packets_per_window"]) or not bucket["flows"]:
            counts["sparse_windows_excluded"] += 1
            continue
        label = known[mac]
        split = split_by_group[label["physical_group"]]
        uuid = "window-" + hashlib.sha256(f"{mac}:{slot}".encode()).hexdigest()[:24]
        sessions = []
        peers = []
        for flow in bucket["flows"].values():
            start, end = flow.pop("start"), flow.pop("end")
            sessions.append({**flow, "duration_s": end - start})
            if flow["dst_ip"]:
                peers.append({"peer": flow["dst_ip"], "ts": start})
        observation = Observation(
            device_uuid=uuid,
            sessions=sessions,
            packets=bucket["packets"],
            peer_stats=peers,
            meta={
                "physical_group": label["physical_group"],
                "window_start": slot,
                "window_seconds": window,
                "raw_packet_count": bucket["count"],
                "source_archives": sorted(bucket["files"]),
                "packet_sample_truncated": bucket["count"] > packet_cap,
                "gcorr_provenance": "real_retained_flow_start_peer_ip; not packet-level cooccurrence",
            },
        )
        truth = GroundTruth(
            device_uuid=uuid,
            true_type=label["true_type"],
            mac=mac,
            truth_source="public_device_inventory_function_mapping",
            notes="No campus owner/location/shadow labels; byte counts are packet lengths, not application payload lengths",
        )
        samples.append(SampleRecord(device_uuid=uuid, observation=observation, truth=truth, split=split))
        groups[split].add(label["physical_group"])
        per_class[label["true_type"]][split] += 1
    if not samples or any(not groups.get(split) for split in ("train", "dev", "test")):
        raise ValidationError("Not enough observations for train/dev/test")
    if any(groups[a] & groups[b] for a, b in (("train", "dev"), ("train", "test"), ("dev", "test"))):
        raise ValidationError("Physical-device leakage detected")
    for label, splits in per_class.items():
        if any(not splits[part] for part in ("train", "dev", "test")):
            raise ValidationError(f"Class missing in a split: {label}")
    dataset = Dataset(
        manifest=DatasetManifest(
            name=config["dataset_name"],
            description="Real packet metadata; three function-mapped classes; physical-device-heldout",
            license=config["license"],
            notes="Exploratory M1 only. No M2/M3 ground truth. No API or synthetic observations.",
        ),
        samples=samples,
    )
    save_dataset(dataset, output)
    report = {
        "samples": len(samples),
        "split_samples": dict(Counter(s.split for s in samples)),
        "physical_groups": {k: len(v) for k, v in groups.items()},
        "per_class": {k: dict(v) for k, v in per_class.items()},
        "source_sha256": source_hashes,
        "counts": dict(counts),
        "classes_missing_from_campus_ten": sorted(
            {item.value for item in AssetType if item.value != "other"} - set(per_class)
        ),
        "label_mapping_sha256": hashlib.sha256((project_root / config["labels"]).read_bytes()).hexdigest(),
        "readiness": {
            "exploratory_m1_training": True,
            "campus_acceptance": False,
            "small_split_cells": {
                label: {part: count for part, count in values.items() if count < 20}
                for label, values in per_class.items()
                if any(count < 20 for count in values.values())
            },
        },
        "protocol": config,
        "supported_metrics": ["M1"],
        "api_required": False,
    }
    (output / "preparation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (output / "physical_groups.json").write_text(
        json.dumps({k: sorted(v) for k, v in groups.items()}, indent=2), encoding="utf-8"
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    report = prepare(args.config, args.project_root)
    print(
        json.dumps(
            {key: report[key] for key in ("samples", "split_samples", "physical_groups", "per_class")},
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
