"""真实数据加载与字段映射（设计方案 §7.1 测试集构建）。

支持两类输入：
  1) **通用流记录**（CSV / JSONL）：Zeek conn.log、Suricata EVE flow、NetFlow/IPFIX 导出、
     nDPI 输出等 —— 通过列名别名表自动归一化为 `Observation.sessions`；
  2) **UNSW IoT 数据集**（Sivanathan et al., IEEE TMC 2019，即模态一 xstat 38 维特征的原始出处）：
     目录布局 `<root>/<device>/<capture>.CSV`，配 `device-info` 标签表。

标签（ground truth）单独用 CSV 提供，字段与 `GroundTruth` 一致；
生成 `datasets/<name>/` 结构后即可用 `aegis eval run --dataset datasets/<name>` 评测。
"""

from __future__ import annotations

import contextlib
import csv
import json
from collections import defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.eval.dataset import Dataset, DatasetManifest, GroundTruth, SampleRecord, save_dataset
from campus_aegis.fingerprint.modalities import Observation

logger = get_logger(__name__)

#: 归一化字段 → 常见列名别名（Zeek / EVE / NetFlow / UNSW / nDPI）
FLOW_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("ts", "timestamp", "time", "@timestamp", "starttime", "start_time", "datetime", "firstseen"),
    "src_ip": ("src_ip", "srcip", "id_orig_h", "source.ip", "sip", "src", "srcaddr", "src_ip_address", "sourceip", "source"),
    "dst_ip": ("dst_ip", "dstip", "dest_ip", "destip", "id_resp_h", "destination.ip", "dip", "dst", "dstaddr", "dst_ip_address", "destinationip", "destination"),
    "src_port": ("src_port", "sport", "id_orig_p", "source.port", "sp", "srcport", "spt", "sourceport"),
    "dst_port": ("dst_port", "dport", "dest_port", "destport", "id_resp_p", "destination.port", "dp", "dstport", "dpt", "destinationport"),
    "protocol": ("proto", "protocol", "ip_proto", "l4proto", "transport", "pr"),
    "duration_s": ("duration", "dur", "duration_s", "flow_duration_s", "lasting"),
    "bytes_up": ("orig_bytes", "bytes_up", "src_bytes", "sbytes", "bytes_out", "packetstotclient"),
    "bytes_down": ("resp_bytes", "bytes_down", "dst_bytes", "dbytes", "bytes_in", "packetstoserver"),
    "packets_up": ("orig_pkts", "packets_up", "src_pkts", "spkts", "packets"),
    "packets_down": ("resp_pkts", "packets_down", "dst_pkts", "dpkts"),
    "ja4": ("ja4", "ja4_plus", "ja3", "ja3s"),
    "app": ("service", "app", "app_proto", "protocol_name", "l7_proto"),
    "ttl": ("ttl", "ip_ttl"),
    "mac": ("mac", "src_mac", "source.mac", "eth_src", "macaddress"),
    "sni": ("sni", "server_name", "ssl_server_name"),
    "tcp_init_window": ("tcp_init_window", "window", "tcp_window"),
}

#: ground truth CSV 列名别名
LABEL_ALIASES: dict[str, tuple[str, ...]] = {
    "device_uuid": ("device_uuid", "id", "device", "device_id", "mac", "ip", "src_ip"),
    "true_type": ("true_type", "label", "type", "asset_type", "class", "device_type", "category"),
    "owner_org_id": ("owner_org_id", "owner", "org", "organization", "department", "dept"),
    "space_id": ("space_id", "room_id", "location", "space"),
    "building": ("building",),
    "room": ("room",),
    "is_shadow": ("is_shadow", "shadow", "unregistered"),
    "mac": ("mac", "src_mac"),
    "ip": ("ip", "src_ip"),
    "switch_port": ("switch_port", "port", "nas_port"),
    "account_8021x": ("account_8021x", "account", "user", "username"),
    "criticality": ("criticality", "importance"),
    "truth_source": ("truth_source", "source"),
}


def _pick(row: dict[str, Any], aliases: Iterable[str]) -> Any:
    lowered = {str(k).lower().replace("-", "_"): v for k, v in row.items()}
    for alias in aliases:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def normalize_flow_row(row: dict[str, Any]) -> dict[str, Any]:
    """把任意来源的流记录归一化为平台字段名。"""

    out: dict[str, Any] = {}
    for field, aliases in FLOW_COLUMN_ALIASES.items():
        value = _pick(row, aliases)
        if value is None:
            continue
        if field in {"src_port", "dst_port", "ttl", "packets_up", "packets_down"}:
            try:
                value = int(float(value))
            except (TypeError, ValueError):
                continue
        elif field in {"duration_s", "bytes_up", "bytes_down", "ts"}:
            try:
                value = float(value)
            except (TypeError, ValueError):
                continue
        out[field] = value
    return out


def read_flows(path: str | Path) -> Iterator[dict[str, Any]]:
    """读取 CSV 或 JSONL 流记录（自动嗅探）。"""

    file = Path(path)
    if not file.exists():
        raise ValidationError(f"流记录文件不存在: {file}")
    if file.suffix.lower() in {".json", ".jsonl", ".ndjson"}:
        with file.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    logger.warning("跳过无法解析的 JSON 行: %s", line[:80])
        return
    with file.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            yield dict(row)


def group_flows_by_device(rows: Iterable[dict[str, Any]], *, key: str = "src_ip") -> dict[str, list[dict[str, Any]]]:
    """按设备键分组（IP 或 MAC）。"""

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        normalized = normalize_flow_row(row)
        device = str(normalized.get(key) or normalized.get("mac") or normalized.get("src_ip") or "").strip()
        if not device:
            continue
        grouped[device].append(normalized)
    return dict(grouped)


def flows_to_observation(device: str, flows: list[dict[str, Any]], *, packet_sample_limit: int = 2000) -> Observation:
    """把归一化流记录转成四模态观测（sessions / packets / peer_stats / dns）。"""

    sessions: list[dict[str, Any]] = []
    packets: list[dict[str, Any]] = []
    peers: list[dict[str, Any]] = []
    dns: list[str] = []
    for flow in flows:
        sessions.append(
            {
                "src_ip": flow.get("src_ip"),
                "dst_ip": flow.get("dst_ip"),
                "src_port": flow.get("src_port"),
                "dst_port": flow.get("dst_port"),
                "protocol": flow.get("protocol") or ("udp" if flow.get("app") in {"dns", "ntp", "mqtt"} else "tcp"),
                "duration_s": flow.get("duration_s"),
                "bytes_up": flow.get("bytes_up"),
                "bytes_down": flow.get("bytes_down"),
                "packets_up": flow.get("packets_up"),
                "packets_down": flow.get("packets_down"),
                "app": flow.get("app"),
                "ja4": flow.get("ja4"),
                "ttl": flow.get("ttl"),
                "tcp_init_window": flow.get("tcp_init_window"),
                "sni": flow.get("sni"),
            }
        )
        ts = flow.get("ts")
        if ts is not None and len(packets) < packet_sample_limit:
            packets.append({"ts": float(ts), "size": float(flow.get("bytes_up") or 0)})
        peer = flow.get("dst_ip") or flow.get("sni")
        if peer and ts is not None:
            peers.append({"peer": str(peer), "ts": float(ts)})
        if flow.get("sni"):
            dns.append(str(flow["sni"]))
    return Observation(device_uuid=device, sessions=sessions, packets=packets, peer_stats=peers, dns_queries=dns, meta={"source": "flows"})


def load_labels(path: str | Path) -> dict[str, GroundTruth]:
    """读取 ground truth CSV（列名走别名表，容错大小写/命名差异）。"""

    file = Path(path)
    if not file.exists():
        raise ValidationError(f"标签文件不存在: {file}")
    out: dict[str, GroundTruth] = {}
    with file.open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            device = str(_pick(row, LABEL_ALIASES["device_uuid"]) or "").strip()
            label = _pick(row, LABEL_ALIASES["true_type"])
            if not device or not label:
                continue
            payload: dict[str, Any] = {"device_uuid": device, "true_type": str(label).strip()}
            for field in ("owner_org_id", "space_id", "building", "room", "mac", "ip", "switch_port", "account_8021x", "truth_source"):
                value = _pick(row, LABEL_ALIASES[field])
                if value is not None:
                    payload[field] = str(value).strip()
            shadow = _pick(row, LABEL_ALIASES["is_shadow"])
            payload["is_shadow"] = str(shadow).strip().lower() in {"1", "true", "yes", "y"} if shadow is not None else False
            payload["ledger_registered"] = not payload["is_shadow"]
            criticality = _pick(row, LABEL_ALIASES["criticality"])
            if criticality is not None:
                with contextlib.suppress(TypeError, ValueError):
                    payload["criticality"] = int(float(criticality))
            out[device] = GroundTruth.model_validate(payload)
    if not out:
        raise ValidationError(f"标签文件无有效记录: {file}")
    return out


def build_dataset_from_flows(
    *,
    flows_path: str | Path,
    labels_path: str | Path,
    name: str = "flows",
    description: str = "",
    key: str = "src_ip",
    split: str = "test",
    ledger_path: str | Path | None = None,
) -> Dataset:
    """从流记录 + 标签构建评测数据集（未标注的设备会被跳过并计数）。"""

    labels = load_labels(labels_path)
    grouped = group_flows_by_device(read_flows(flows_path), key=key)
    samples: list[SampleRecord] = []
    skipped = 0
    for device, flows in grouped.items():
        truth = labels.get(device)
        if truth is None:
            skipped += 1
            continue
        samples.append(
            SampleRecord(
                device_uuid=truth.device_uuid,
                observation=flows_to_observation(device, flows),
                truth=truth,
                split=split,  # type: ignore[arg-type]
            )
        )
    if not samples:
        raise ValidationError(f"没有可用样本（流记录设备键与标签不匹配；key={key}，标签数={len(labels)}，分组数={len(grouped)}）")
    if ledger_path:
        with Path(ledger_path).open("r", encoding="utf-8", newline="") as fh:
            ledger = [str(row["id"]) for row in csv.DictReader(fh) if row.get("id")]
    else:
        ledger = [s.device_uuid for s in samples if s.truth.ledger_registered]
    dataset = Dataset(
        manifest=DatasetManifest(
            name=name,
            version=1,
            description=description or f"由流记录构建（{Path(flows_path).name} + {Path(labels_path).name}）",
            schema_hint="campus_aegis.v1",
        ),
        samples=samples,
        ledger=ledger,
        scan_current=[s.device_uuid for s in samples],
    )
    logger.info("流记录数据集构建完成: 样本 %d，跳过未标注 %d", len(samples), skipped)
    return dataset


class UnswIotAdapter:
    """UNSW IoT 数据集适配器（Sivanathan et al., IEEE TMC 2019）。

    目录布局：`<root>/<device_name>/<capture>.CSV`（列含 ts/srcip/sport/dstip/dport/proto/...），
    标签可用官方 device-info 表或自备 CSV（列名走 `LABEL_ALIASES`）。

    TODO(§7.1): 校验全量语料（21 类设备、多批次采集）并按 §7.1 混入影子预埋域与靶场域。
    """

    device_info_columns = ("device", "mac", "ip", "vendor", "type", "category", "location", "owner")

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve()
        if not self.root.is_dir():
            raise ValidationError(f"UNSW IoT 数据根目录不存在: {self.root}")

    def discover(self) -> list[tuple[str, list[Path]]]:
        """发现 `<device>/<capture>.CSV` 布局。"""

        found: list[tuple[str, list[Path]]] = []
        for device_dir in sorted(p for p in self.root.iterdir() if p.is_dir()):
            captures = sorted(list(device_dir.glob("*.CSV")) + list(device_dir.glob("*.csv")))
            if captures:
                found.append((device_dir.name, captures))
        if not found:
            raise ValidationError(f"未发现 <device>/<capture>.CSV 结构: {self.root}")
        return found

    def to_dataset(
        self,
        *,
        labels_path: str | Path,
        name: str = "unsw_iot",
        max_captures_per_device: int = 1,
        max_rows_per_capture: int = 20000,
        split: str = "test",
    ) -> Dataset:
        """把语料转成评测数据集（设备名或 MAC 作为与标签对齐的键）。"""

        labels = load_labels(labels_path)
        samples: list[SampleRecord] = []
        for device, captures in self.discover():
            truth = labels.get(device) or next((v for k, v in labels.items() if k.lower() in device.lower()), None)
            if truth is None:
                logger.debug("跳过无标签设备: %s", device)
                continue
            flows: list[dict[str, Any]] = []
            for capture in captures[:max_captures_per_device]:
                for index, row in enumerate(read_flows(capture)):
                    if index >= max_rows_per_capture:
                        break
                    flows.append(normalize_flow_row(row))
            if not flows:
                continue
            samples.append(
                SampleRecord(
                    device_uuid=truth.device_uuid,
                    observation=flows_to_observation(truth.device_uuid, flows),
                    truth=truth,
                    split=split,  # type: ignore[arg-type]
                )
            )
        if not samples:
            raise ValidationError("UNSW IoT 语料与标签未匹配到任何设备")
        return Dataset(
            manifest=DatasetManifest(
                name=name,
                version=1,
                description=f"UNSW IoT（Sivanathan TMC'19）转换：{len(samples)} 台设备",
                license="research-only",
                schema_hint="unsw_iot",
            ),
            samples=samples,
            ledger=[s.device_uuid for s in samples],
            scan_current=[s.device_uuid for s in samples],
        )


def export_dataset(dataset: Dataset, directory: str | Path) -> Path:
    """导出为 `datasets/<name>/` 标准结构。"""

    return save_dataset(dataset, directory)