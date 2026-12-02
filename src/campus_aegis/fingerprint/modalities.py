"""四模态特征体系（设计方案 §5.1.1）。

模态一 xstat：Sivanathan(TMC'19) 滑动窗（5min/15min/1h）流统计 → 38 维连续向量；
模态二 xfreq：AuDI(JSAC'19) 包到达时间序列 DFT+ACF → 主周期/谐波能量比/抖动率；
模态三 xprobe：主动探测协议语义（HTTP/SNMP/mDNS/ONVIF/BACnet/Modbus）；
模态四 Gcorr：FlowPrint(NDSS'20) 加密流时间相关性图。

框架阶段：xstat/xfreq 提供可运行的统计实现（stdlib），xprobe/gcorr 提供结构化抽取骨架；
模型化编码（1D-CNN/Transformer/GCN）见 `fusion.GatedMultimodalFusion` 的 TODO。
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.ids import fingerprint_text
from campus_aegis.core.plugin import Registry
from campus_aegis.models.base import AegisModel

#: 模态一 38 维向量的特征名（Sivanathan 流统计，§5.1.1）
XSTAT_FEATURE_NAMES: tuple[str, ...] = (
    "flow_duration_mean",
    "flow_duration_std",
    "flow_duration_max",
    "up_down_byte_ratio",
    "up_down_packet_ratio",
    "active_dormant_ratio",
    "coupled_port_count",
    "dns_query_entropy",
    "dns_query_rate",
    "ntp_sync_freq",
    "packet_size_mean",
    "packet_size_std",
    "inter_arrival_mean",
    "inter_arrival_std",
    "burst_count",
    "unique_dst_count",
    "unique_src_count",
    "protocol_ratio_tcp",
    "protocol_ratio_udp",
    "protocol_ratio_icmp",
    "tls_ratio",
    "http_ratio",
    "dns_ratio",
    "ntp_ratio",
    "dhcp_ratio",
    "ssdp_ratio",
    "mdns_ratio",
    "sni_entropy",
    "sni_unique_count",
    "port_entropy",
    "top_port_ratio",
    "ttl_mean",
    "tcp_init_window_mean",
    "tcp_option_count_mean",
    "retransmit_ratio",
    "session_per_hour",
    "bytes_per_hour",
    "silence_ratio",
)
assert len(XSTAT_FEATURE_NAMES) == 38, "模态一必须为 38 维连续向量（§5.1.1）"


class FeatureVector(AegisModel):
    """模态特征输出。"""

    modality: str
    device_uuid: str | None = None
    window: str = "15m"  # 5min / 15min / 1h（Sivanathan 滑动窗）
    values: dict[str, float] = {}
    raw: dict[str, Any] = {}
    available: bool = True
    quality: float = 1.0  # 样本充分性；缺失模态置 available=False 供门控降权

    def as_vector(self, names: Sequence[str]) -> list[float]:
        return [float(self.values.get(n, 0.0)) for n in names]


class Observation(AegisModel):
    """模态抽取输入的统一观测对象（由采集层事件汇聚而来）。"""

    device_uuid: str | None = None
    sessions: list[dict[str, Any]] = []
    packets: list[dict[str, Any]] = []
    probe_results: list[dict[str, Any]] = []
    peer_stats: list[dict[str, Any]] = []  # 对端 IP/证书主体共现（模态四）
    dns_queries: list[str] = []
    meta: dict[str, Any] = {}


class ModalityExtractor(ABC):
    """模态特征抽取器接口。"""

    modality: str = "abstract"
    design_ref: str = "§5.1.1"

    @abstractmethod
    def extract(self, observation: Observation) -> FeatureVector: ...

    def describe(self) -> dict[str, Any]:
        return {"modality": self.modality, "design_ref": self.design_ref, "class": type(self).__name__}


class XStatExtractor(ModalityExtractor):
    """模态一：被动流与加密元数据统计（38 维）。"""

    modality = "xstat"
    design_ref = "§5.1.1 模态一 / Sivanathan IEEE TMC 2019"

    def __init__(self, window: str = "15m") -> None:
        self.window = window

    def extract(self, observation: Observation) -> FeatureVector:
        sessions = observation.sessions
        if not sessions:
            return FeatureVector(modality=self.modality, device_uuid=observation.device_uuid, window=self.window, available=False, quality=0.0)

        durations = [float(s.get("duration_s") or 0.0) for s in sessions]
        up = sum(float(s.get("bytes_up") or 0) for s in sessions)
        down = sum(float(s.get("bytes_down") or 0) for s in sessions)
        pkts_up = sum(float(s.get("packets_up") or 0) for s in sessions)
        pkts_down = sum(float(s.get("packets_down") or 0) for s in sessions)
        proto = Counter(str(s.get("protocol") or "tcp").lower() for s in sessions)
        ports = Counter(int(s.get("dst_port") or 0) for s in sessions)
        dsts = {s.get("dst_ip") for s in sessions if s.get("dst_ip")}
        srcs = {s.get("src_ip") for s in sessions if s.get("src_ip")}
        total = max(1, len(sessions))

        values: dict[str, float] = {
            "flow_duration_mean": _mean(durations),
            "flow_duration_std": _std(durations),
            "flow_duration_max": max(durations) if durations else 0.0,
            "up_down_byte_ratio": _safe_ratio(up, down),
            "up_down_packet_ratio": _safe_ratio(pkts_up, pkts_down),
            "active_dormant_ratio": _active_dormant(durations, self.window),
            "coupled_port_count": float(len({p for p in ports if p})),
            "dns_query_entropy": _entropy(observation.dns_queries),
            "dns_query_rate": len(observation.dns_queries) / _window_seconds(self.window),
            "ntp_sync_freq": proto.get("ntp", 0) / _window_seconds(self.window),
            "packet_size_mean": _mean([_safe_ratio(float(s.get("bytes_up") or 0) + float(s.get("bytes_down") or 0), float(s.get("packets_up") or 0) + float(s.get("packets_down") or 0)) for s in sessions]),
            "packet_size_std": 0.0,
            "inter_arrival_mean": _mean([float(s.get("inter_arrival_mean") or 0.0) for s in sessions]),
            "inter_arrival_std": 0.0,
            "burst_count": float(sum(1 for s in sessions if int(s.get("packets_up") or 0) > 50)),
            "unique_dst_count": float(len(dsts)),
            "unique_src_count": float(len(srcs)),
            "protocol_ratio_tcp": proto.get("tcp", 0) / total,
            "protocol_ratio_udp": proto.get("udp", 0) / total,
            "protocol_ratio_icmp": proto.get("icmp", 0) / total,
            "tls_ratio": _app_ratio(sessions, {"tls", "https", 443}),
            "http_ratio": _app_ratio(sessions, {"http", 80, 8080}),
            "dns_ratio": _app_ratio(sessions, {"dns", 53}),
            "ntp_ratio": _app_ratio(sessions, {"ntp", 123}),
            "dhcp_ratio": _app_ratio(sessions, {"dhcp", 67, 68}),
            "ssdp_ratio": _app_ratio(sessions, {"ssdp", 1900}),
            "mdns_ratio": _app_ratio(sessions, {"mdns", 5353}),
            "sni_entropy": _entropy([str(s.get("sni") or "") for s in sessions if s.get("sni")]),
            "sni_unique_count": float(len({s.get("sni") for s in sessions if s.get("sni")})),
            "port_entropy": _entropy([str(p) for p in ports.elements()]),
            "top_port_ratio": (max(ports.values()) / total) if ports else 0.0,
            "ttl_mean": _mean([float(s.get("ttl") or 0.0) for s in sessions]),
            "tcp_init_window_mean": _mean([float(s.get("tcp_init_window") or 0.0) for s in sessions]),
            "tcp_option_count_mean": _mean([float(len(s.get("tcp_options") or [])) for s in sessions]),
            "retransmit_ratio": _mean([float(s.get("retransmit_ratio") or 0.0) for s in sessions]),
            "session_per_hour": total / (_window_seconds(self.window) / 3600.0),
            "bytes_per_hour": (up + down) / (_window_seconds(self.window) / 3600.0),
            "silence_ratio": _silence_ratio(durations, self.window),
        }
        quality = min(1.0, total / 20.0)  # 样本充分性
        return FeatureVector(
            modality=self.modality,
            device_uuid=observation.device_uuid,
            window=self.window,
            values={k: round(v, 6) for k, v in values.items()},
            raw={"session_count": total, "up_bytes": up, "down_bytes": down},
            available=True,
            quality=round(quality, 3),
        )


class XFreqExtractor(ModalityExtractor):
    """模态二：周期通信频谱（AuDI, JSAC'19）。

    框架阶段：以自相关函数（ACF）估计主周期，谐波能量比与抖动率用简化实现；
    生产实现应做 DFT（零填充 + 窗函数）与多尺度 ACF。
    """

    modality = "xfreq"
    design_ref = "§5.1.1 模态二 / AuDI IEEE JSAC 2019"

    def extract(self, observation: Observation) -> FeatureVector:
        arrivals = sorted(float(p.get("ts") or 0.0) for p in observation.packets if p.get("ts") is not None)
        if len(arrivals) < 8:
            return FeatureVector(modality=self.modality, device_uuid=observation.device_uuid, available=False, quality=0.0)
        iat = [b - a for a, b in zip(arrivals, arrivals[1:], strict=False)]
        if not iat:
            return FeatureVector(modality=self.modality, device_uuid=observation.device_uuid, available=False, quality=0.0)
        period, acf_peak = _dominant_period_acf(iat)
        jitter = _std(iat) / _mean(iat) if _mean(iat) else 0.0
        harmonic = _harmonic_energy_ratio(iat, period) if period else 0.0
        values = {
            "dominant_period_s": period or 0.0,
            "acf_peak": acf_peak,
            "harmonic_energy_ratio": harmonic,
            "periodic_jitter_rate": jitter,
            "iat_mean": _mean(iat),
            "iat_std": _std(iat),
            "packet_count": float(len(arrivals)),
            "regularity_score": max(0.0, 1.0 - jitter),
        }
        return FeatureVector(
            modality=self.modality,
            device_uuid=observation.device_uuid,
            values={k: round(v, 6) for k, v in values.items()},
            raw={"iat_samples": len(iat)},
            quality=min(1.0, len(iat) / 50.0),
        )


class XProbeExtractor(ModalityExtractor):
    """模态三：受控主动探测协议语义（Naabu/Httpx/FingerprintHub/Nmap/fingerprintx/nerva/ObserverWard）。"""

    modality = "xprobe"
    design_ref = "§5.1.1 模态三"

    #: 探测结果字段 → 规范化特征名
    FIELD_MAP: dict[str, str] = {
        "http_status": "http.status",
        "http_headers": "http.headers",
        "http_server_header": "http.server_header",
        "server_header": "http.server_header",
        "http_title": "http.title",
        "favicon_hash": "http.favicon_hash",
        "dom_digest": "http.dom_digest",
        "product": "app.product",
        "version": "app.version",
        "cpe": "app.cpe",
        "snmp_sysdescr": "snmp.sys_descr",
        "onvif_device_info": "onvif.device_info",
        "rtsp_banner": "rtsp.banner",
        "mdns_txt": "mdns.txt",
        "upnp_model": "upnp.model",
        "bacnet_object_name": "bacnet.object_name",
        "modbus_unit_id": "modbus.unit_id",
        "tls_cert_subject_ou": "tls.cert_subject_ou",
        "tls_cert_chain": "tls.cert_chain",
        "ja4": "tls.ja4",
    }

    def extract(self, observation: Observation) -> FeatureVector:
        if not observation.probe_results:
            return FeatureVector(modality=self.modality, device_uuid=observation.device_uuid, available=False, quality=0.0)
        features: dict[str, float] = {}
        raw: dict[str, Any] = {}
        for probe in observation.probe_results:
            for src_key, dst_key in self.FIELD_MAP.items():
                value = probe.get(src_key)
                if value is None:
                    continue
                raw[dst_key] = value
                features[f"has.{dst_key}"] = 1.0
                if isinstance(value, str):
                    features[f"len.{dst_key}"] = float(len(value))
        if "http.title" in raw and isinstance(raw["http.title"], str):
            raw["http.title_digest"] = fingerprint_text(raw["http.title"], 12)
        return FeatureVector(
            modality=self.modality,
            device_uuid=observation.device_uuid,
            values=features,
            raw=raw,
            available=bool(raw),
            quality=min(1.0, len(raw) / 5.0),
        )


class GcorrExtractor(ModalityExtractor):
    """模态四：加密流时间相关性图（FlowPrint, NDSS'20）。

    以对端 IP/证书主体为节点、短窗共现概率为边权构建相关性子图。
    """

    modality = "gcorr"
    design_ref = "§5.1.1 模态四 / FlowPrint NDSS 2020"

    def __init__(self, window_s: float = 60.0) -> None:
        self.window_s = window_s

    def extract(self, observation: Observation) -> FeatureVector:
        if not observation.peer_stats:
            return FeatureVector(modality=self.modality, device_uuid=observation.device_uuid, available=False, quality=0.0)
        buckets: dict[int, set[str]] = defaultdict(set)
        for item in observation.peer_stats:
            peer = str(item.get("peer") or item.get("dst_ip") or item.get("cert_subject") or "")
            if not peer:
                continue
            ts = float(item.get("ts") or 0.0)
            buckets[int(ts // self.window_s)].add(peer)
        cooccur: Counter[tuple[str, str]] = Counter()
        peers: Counter[str] = Counter()
        for members in buckets.values():
            ordered = sorted(members)
            for peer in ordered:
                peers[peer] += 1
            for i, a in enumerate(ordered):
                for b in ordered[i + 1 :]:
                    cooccur[(a, b)] += 1
        windows = max(1, len(buckets))
        edges = [
            {"src": a, "dst": b, "weight": round(count / windows, 4)}
            for (a, b), count in cooccur.items()
            if count / windows >= 0.3
        ]
        values = {
            "node_count": float(len(peers)),
            "edge_count": float(len(edges)),
            "density": round(2 * len(edges) / max(1, len(peers) * (len(peers) - 1)), 4),
            "avg_weight": round(_mean([e["weight"] for e in edges]) if edges else 0.0, 4),
            "window_count": float(windows),
        }
        return FeatureVector(
            modality=self.modality,
            device_uuid=observation.device_uuid,
            values=values,
            raw={"nodes": peers.most_common(50), "edges": edges[:200]},
            quality=min(1.0, windows / 10.0),
        )


EXTRACTORS: Registry[ModalityExtractor] = Registry("modality_extractor")


def build_extractors(settings: Settings | None = None) -> Registry[ModalityExtractor]:
    """按配置构造四模态抽取器注册表。"""

    wanted = set(settings.fingerprint.modalities) if settings else {"xstat", "xfreq", "xprobe", "gcorr"}
    registry: Registry[ModalityExtractor] = Registry("modality_extractor")
    factories = {
        "xstat": XStatExtractor,
        "xfreq": XFreqExtractor,
        "xprobe": XProbeExtractor,
        "gcorr": GcorrExtractor,
    }
    for name in ("xstat", "xfreq", "xprobe", "gcorr"):
        if name in wanted:
            registry.register(name, factories[name]())
    return registry


# --- 统计工具（stdlib 实现，避免框架阶段引入 numpy 依赖） ---------------------------------
def _mean(values: Iterable[float]) -> float:
    data = [v for v in values if v is not None]
    return sum(data) / len(data) if data else 0.0


def _std(values: Iterable[float]) -> float:
    data = list(values)
    if len(data) < 2:
        return 0.0
    mu = _mean(data)
    return math.sqrt(sum((v - mu) ** 2 for v in data) / (len(data) - 1))


def _safe_ratio(a: float, b: float) -> float:
    return a / b if b else 0.0


def _entropy(items: Iterable[str]) -> float:
    data = [i for i in items if i]
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _window_seconds(window: str) -> float:
    unit = window[-1] if window else "m"
    value = float(window[:-1]) if window[:-1].replace(".", "").isdigit() else 15.0
    return value * {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(unit, 60)


def _active_dormant(durations: Sequence[float], window: str) -> float:
    total = _window_seconds(window)
    active = min(total, sum(durations))
    return _safe_ratio(active, max(0.0, total - active))


def _silence_ratio(durations: Sequence[float], window: str) -> float:
    total = _window_seconds(window)
    return max(0.0, 1.0 - min(1.0, sum(durations) / total)) if total else 0.0


def _app_ratio(sessions: Sequence[dict[str, Any]], markers: set[Any]) -> float:
    if not sessions:
        return 0.0
    hits = 0
    for s in sessions:
        app = str(s.get("app") or s.get("service") or "").lower()
        port = s.get("dst_port")
        if app in markers or port in markers:
            hits += 1
    return hits / len(sessions)


def _dominant_period_acf(iat: Sequence[float], max_lag: int | None = None) -> tuple[float | None, float]:
    """以 ACF 峰值估计主周期（秒）。"""

    n = len(iat)
    if n < 4:
        return None, 0.0
    limit = max_lag or max(2, n // 2)
    mu = _mean(iat)
    var = sum((v - mu) ** 2 for v in iat) or 1.0
    best_lag, best_acf = None, 0.0
    for lag in range(1, min(limit, n - 1) + 1):
        acc = sum((iat[i] - mu) * (iat[i + lag] - mu) for i in range(n - lag))
        acf = acc / var
        if acf > best_acf:
            best_lag, best_acf = lag, acf
    if best_lag is None or best_acf < 0.2:
        return None, round(max(best_acf, 0.0), 4)
    return round(best_lag * mu, 4), round(best_acf, 4)


def _harmonic_energy_ratio(iat: Sequence[float], period: float) -> float:
    """谐波能量比（简化实现：周期整数倍处的能量占比）。"""

    if not period or len(iat) < 8:
        return 0.0
    mu = _mean(iat)
    total_energy = sum((v - mu) ** 2 for v in iat) or 1.0
    harmonic_energy = 0.0
    for k in (1, 2, 3):
        target = period / k
        if target <= 0:
            continue
        harmonic_energy += sum((v - mu) ** 2 for v in iat if abs(v - target) <= 0.15 * target)
    return round(min(1.0, harmonic_energy / total_energy), 4)