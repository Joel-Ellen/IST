"""合成数据集生成器（无外部数据即可验证 harness 并拿基线）。

生成规则对齐 §7.1 测试集构成：
  - 10 类资产（有线交换/路由、无线 AP/控制器、数据中心服务器、办公与移动终端、通用 IoT 传感器、
    安防摄像头、门禁控制器、实验室科研仪器、智能楼宇空调/电表、自助打印/教务一体机）
  - 按类别生成可区分的四模态观测：模态三 xprobe（HTTP/SNMP/ONVIF 回显）、模态二 xfreq（固定心跳周期）、
    模态一 xstat（流统计/DNS/端口分布）、模态四 Gcorr（对端共现）
  - 预埋影子设备（默认 5%），其中部分带私接 NAT 信号
  - ground truth 含归属组织、楼宇房间、接入交换机端口、802.1X 账号、标注人与来源
  - 划分 train/dev/test/blind（blind 用于 §7.1 盲测）
"""

from __future__ import annotations

import random
from typing import Any

from campus_aegis.core.ids import build_device_uuid
from campus_aegis.core.logging import get_logger
from campus_aegis.eval.dataset import Dataset, DatasetManifest, GroundTruth, SampleRecord
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import AssetType

logger = get_logger(__name__)

ORGS = ["org-网管中心", "org-保卫处", "org-后勤集团", "org-物理学院", "org-计算机学院", "org-图书馆", "org-教务处"]
BUILDINGS = ["实验楼", "图书馆", "行政楼", "数据中心", "体育中心", "第三教学楼"]
SPLITS = ("train", "dev", "test", "blind")
SPLIT_WEIGHTS = (0.55, 0.10, 0.30, 0.05)

# 可通过 802.1X 用户身份或设备证书映射责任人的资产。服务型设备使用证书主体形式，
# 仍走同一 BOUND_TO → AUTHENTICATED_BY → MEMBER_OF 可观测身份链。
IDENTITY_COVERED_TYPES = {
    AssetType.DC_SERVER,
    AssetType.OFFICE_MOBILE_TERMINAL,
    AssetType.LAB_INSTRUMENT,
    AssetType.SELF_SERVICE_KIOSK,
}

#: 每类资产的观测特征画像（决定"能否被识别"，从而形成真实的基线覆盖率）
CLASS_PROFILES: dict[AssetType, dict[str, Any]] = {
    AssetType.SECURITY_CAMERA: {
        "period_s": None,
        "ports": [80, 554, 8000],
        "probe": {"http_server_header": "Hikvision-Webs", "http_title": "Hikvision", "onvif_device_info": "Hikvision DS-2CD"},
        "probe_variants": [
            {"http_server_header": "Dahua", "http_title": "Dahua Web Login", "product": "Dahua"},
            {"http_title": "IP Camera", "product": "Generic-IPC"},
        ],
        "variant_weights": [0.5, 0.25, 0.25],
        "dns": ["cam.local", "ntp.aliyun.com"],
        "org": "org-保卫处",
    },
    AssetType.ACCESS_CONTROLLER: {
        "period_s": 5.0,
        "ports": [80, 443, 8341],
        "probe": {"http_title": "Access Control", "product": "DoorController"},
        "probe_variants": [],
        "variant_weights": [],
        "dns": ["door.local"],
        "org": "org-保卫处",
    },
    AssetType.LAB_INSTRUMENT: {
        "period_s": 1.0,
        "ports": [502, 1883],
        "probe": {"modbus_unit_id": 1, "http_title": "Lab Instrument Panel"},
        "probe_variants": [{"snmp_sysdescr": "Keysight N8740A", "product": "Keysight"}],
        "variant_weights": [0.3],
        "dns": ["lab.local", "instrument.local"],
        "org": "org-物理学院",
    },
    AssetType.BUILDING_HVAC_METER: {
        "period_s": 2.0,
        "ports": [47808, 502],
        "probe": {"bacnet_object_name": "AHU-3", "product": "BACnet-Meter"},
        "probe_variants": [],
        "variant_weights": [],
        "dns": ["bacnet.local"],
        "org": "org-后勤集团",
    },
    AssetType.GENERIC_IOT_SENSOR: {
        "period_s": 10.0,
        "ports": [1883, 5683],
        "probe": {},
        "probe_variants": [{"http_title": "Sensor Gateway"}],
        "variant_weights": [0.3],
        "dns": ["mqtt.local"],
        "org": "org-后勤集团",
    },
    AssetType.WIRED_SWITCH_ROUTER: {
        "period_s": 30.0,
        "ports": [22, 161, 443],
        "probe": {"snmp_sysdescr": "Cisco IOS Software, C2960X", "product": "cisco"},
        "probe_variants": [{"snmp_sysdescr": "H3C Comware Platform", "product": "h3c"}],
        "variant_weights": [0.4],
        "dns": ["snmp.local"],
        "org": "org-网管中心",
    },
    AssetType.WIRELESS_AP_CONTROLLER: {
        "period_s": 15.0,
        "ports": [443, 5246, 5247],
        "probe": {"http_title": "Wireless Controller", "product": "WLC"},
        "probe_variants": [],
        "variant_weights": [],
        "dns": ["wlc.local", "capwap.local"],
        "org": "org-网管中心",
    },
    AssetType.DC_SERVER: {
        "period_s": None,
        "ports": [22, 443, 3306, 6443],
        "probe": {"http_server_header": "nginx/1.24.0", "http_title": "Kubernetes Dashboard", "product": "nginx"},
        "probe_variants": [{"http_server_header": "Apache/2.4.58", "http_title": "GitLab"}],
        "variant_weights": [0.4],
        "dns": ["repo.local", "registry.local", "ntp.aliyun.com"],
        "org": "org-网管中心",
    },
    AssetType.OFFICE_MOBILE_TERMINAL: {
        "period_s": None,
        "ports": [443, 80, 53],
        "probe": {},
        "probe_variants": [],
        "variant_weights": [],
        "dns": ["mail.univ.edu.cn", "portal.univ.edu.cn", "cdn.example.com", "update.example.com"],
        "org": "org-教务处",
    },
    AssetType.SELF_SERVICE_KIOSK: {
        "period_s": 60.0,
        "ports": [80, 443, 9100],
        "probe": {"http_title": "PrintSelf Service", "product": "Kiosk"},
        "probe_variants": [{"http_title": "教务自助终端", "product": "Kiosk"}],
        "variant_weights": [0.5],
        "dns": ["print.local", "jwxt.univ.edu.cn"],
        "org": "org-图书馆",
    },
}


def generate_synthetic_dataset(
    *,
    devices: int = 200,
    shadow_ratio: float = 0.05,
    seed: int = 42,
    name: str = "synthetic",
    sessions_per_device: int = 14,
    packets_per_device: int = 48,
    peers_per_device: int = 24,
    ledger_coverage: float = 0.97,   # 3% 已备案设备故意缺失台账（模拟 NetBox 不完整，M3 误报主因）
    split_weights: tuple[float, float, float, float] = SPLIT_WEIGHTS,
    description: str = "合成评测数据集（框架自检与基线用；正式评测请替换为 §7.1 综合测试集）",
) -> Dataset:
    """生成合成数据集（确定性：同 seed 同结果）。"""

    if len(split_weights) != len(SPLITS) or any(weight < 0 for weight in split_weights):
        raise ValueError(f"split_weights 必须为 {len(SPLITS)} 个非负数")
    total_weight = sum(split_weights)
    if abs(total_weight - 1.0) > 1e-9:
        raise ValueError(f"split_weights 之和必须为 1，实际 {total_weight}")
    rng = random.Random(seed)
    classes = list(CLASS_PROFILES)
    samples: list[SampleRecord] = []
    ledger: list[str] = []
    scan_current: list[str] = []
    scan_previous: list[str] = []
    tickets: list[str] = []
    nat_signals: dict[str, dict[str, float]] = {}

    shadow_count = max(1, int(devices * shadow_ratio))

    # 房间池（6 栋 × 6 间 = 36 间），每间房固定归属组织与责任人：
    # 这样"身份共现/业务访问"元路径才有可遍历的同房间已备案对端（§5.3），M2 评测才有意义。
    room_pool = [(building, f"{i + 1}0{j + 1}") for building in BUILDINGS for i in range(2) for j in range(3)]
    room_org = {f"space-{b}-{r}": rng.choice(ORGS) for b, r in room_pool}
    # 兼容旧数据集的随机序列：历史生成器按房间消耗一次 randint；保留该消耗以维持其余抽样/基线可复现
    for _building, _room in room_pool:
        rng.randint(1000, 9999)
    # 每台设备独立责任人：避免"一间房一个人"导致同一 Person 累积到多个组织（M2 身份路径冲突）

    for index in range(devices):
        asset_type = classes[index % len(classes)]
        profile = CLASS_PROFILES[asset_type]
        is_shadow = index >= devices - shadow_count
        mac = f"3C:5A:B4:{rng.randint(0, 255):02X}:{rng.randint(0, 255):02X}:{rng.randint(0, 255):02X}"
        account = None
        if asset_type in IDENTITY_COVERED_TYPES:
            if asset_type == AssetType.OFFICE_MOBILE_TERMINAL:
                account = f"{rng.choice(['2021', '2022', '2023'])}{rng.randint(100000, 999999)}"
            else:
                account = f"device-cert-{index:06d}"
        # 接入端口全局唯一（现实约束：一个端口同一时刻只接一台设备；重复会让物理定位评测失真）
        switch_port = f"sw-{index % 12:02d}/Gi1/0/{index // 12 + 1}"
        device_uuid = build_device_uuid(mac=mac, account_8021x=account, switch_port_fingerprint=switch_port)
        building, room = rng.choice(room_pool)
        space_id = f"space-{building}-{room}"
        # 归属以房间为主（实验室/课题组占用房间），15% 为跨部门共用；影子设备归属未知
        org = room_org[space_id] if rng.random() < 0.85 else rng.choice(ORGS)
        person_id = f"person-{index:06d}"  # 一设备一责任人，避免共享 Person 多组织冲突

        observation = _build_observation(
            rng,
            device_uuid=device_uuid,
            profile=profile,
            sessions=sessions_per_device,
            packets=packets_per_device,
            peers=peers_per_device,
            ip=f"10.{rng.randint(10, 40)}.{rng.randint(0, 255)}.{rng.randint(2, 250)}",
        )

        truth = GroundTruth(
            device_uuid=device_uuid,
            true_type=asset_type.value,
            owner_org_id=org,
            responsible_person_id=person_id,
            space_id=space_id,
            building=building,
            room=room,
            is_shadow=is_shadow,
            ledger_registered=(not is_shadow) and rng.random() < ledger_coverage,
            criticality=rng.choice([1, 2, 3, 3, 4, 5]),
            mac=mac,
            ip=observation.sessions[0]["src_ip"] if observation.sessions else None,
            switch_port=switch_port,
            account_8021x=account,
            truth_source="pre_planted" if is_shadow else "procurement_ledger",
            annotators=["annotator-a", "annotator-b"],
            notes=None,
        )
        split = _pick_split(rng, split_weights)
        samples.append(SampleRecord(device_uuid=device_uuid, observation=observation, truth=truth, split=split))

        if truth.ledger_registered:
            ledger.append(device_uuid)
        scan_current.append(device_uuid)

        # 计划内上线：非影子设备本期新增但有变更工单（用于验证 M3 的工单关联误报控制）
        planned_rollout = (not is_shadow) and rng.random() < 0.05
        if not is_shadow and not planned_rollout and rng.random() < 0.9:
            scan_previous.append(device_uuid)
        if planned_rollout:
            tickets.append(device_uuid)

        # 私接 NAT 信号：仅影子设备中的小路由器（§5.1.3 第 3 路差分）
        if is_shadow and rng.random() < 0.4:
            nat_signals[device_uuid] = {
                "ip_id_monotonic_violation": round(rng.uniform(0.35, 0.8), 3),
                "tcp_timestamp_slope_dev": round(rng.uniform(0.25, 0.7), 3),
                "ttl_hop_anomaly_decrement": rng.randint(1, 2),
                "distinct_ttl_values": rng.randint(2, 5),
            }

    manifest = DatasetManifest(
        name=name,
        version=2,
        description=description,
        license="internal-synthetic",
        schema_hint="campus_aegis.v1",
        notes="由 campus_aegis.eval.synthetic 生成；seed 决定可复现性；v2 增加可观测设备证书身份链",
    )
    dataset = Dataset(
        manifest=manifest,
        samples=samples,
        ledger=ledger,
        scan_current=scan_current,
        scan_previous=scan_previous,
        change_tickets=tickets,
        nat_signals=nat_signals,
    )
    logger.info("合成数据集生成完成: %d 设备 / %d 类 / %d 影子 / %d NAT 信号", len(samples), len(classes), shadow_count, len(nat_signals))
    return dataset


def _pick_split(rng: random.Random, weights: tuple[float, float, float, float] = SPLIT_WEIGHTS) -> str:
    value = rng.random()
    cumulative = 0.0
    for split, weight in zip(SPLITS, weights, strict=False):
        cumulative += weight
        if value <= cumulative:
            return split
    return SPLITS[-1]


def _build_observation(
    rng: random.Random,
    *,
    device_uuid: str,
    profile: dict[str, Any],
    sessions: int,
    packets: int,
    peers: int,
    ip: str,
) -> Observation:
    """按类别画像构造四模态观测。"""

    ports: list[int] = list(profile["ports"])
    session_rows: list[dict[str, Any]] = []
    for _ in range(sessions):
        port = rng.choice(ports)
        session_rows.append(
            {
                "src_ip": ip,
                "dst_ip": f"10.{rng.randint(0, 60)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
                "src_port": rng.randint(30000, 65000),
                "dst_port": port,
                "protocol": "udp" if port in {53, 123, 1883, 5683, 47808} else "tcp",
                "duration_s": round(rng.uniform(0.05, 12.0), 3),
                "bytes_up": rng.randint(60, 4000),
                "bytes_down": rng.randint(60, 20000),
                "packets_up": rng.randint(1, 40),
                "packets_down": rng.randint(1, 60),
                "app": _app_for_port(port),
                "ttl": rng.choice([64, 64, 64, 128, 255]),
                "tcp_init_window": rng.choice([8192, 16384, 29200, 65535]),
                "tcp_options": ["mss", "sack", "ts", "wscale"][: rng.randint(1, 4)],
                "sni": rng.choice(profile["dns"]) if profile["dns"] else None,
            }
        )

    period = profile["period_s"]
    packet_rows: list[dict[str, Any]] = []
    if period:
        # 固定心跳 + 抖动（模态二 xfreq 可检出）
        jitter = period * 0.03
        for i in range(packets):
            packet_rows.append({"ts": round(i * period + rng.uniform(-jitter, jitter), 4), "size": rng.randint(54, 300)})
    else:
        # 无固定周期（人机交互型流量）
        ts = 0.0
        for _ in range(packets):
            ts += rng.uniform(0.2, 40.0)
            packet_rows.append({"ts": round(ts, 4), "size": rng.randint(54, 1500)})

    probe_rows: list[dict[str, Any]] = []
    base_probe = dict(profile["probe"])
    if base_probe:
        probe_rows.append({**base_probe, "http_status": 200, "target_port": ports[0]})
    variants: list[dict[str, Any]] = list(profile["probe_variants"])
    weights: list[float] = list(profile["variant_weights"])
    if variants and rng.random() < sum(weights):
        pick = rng.randrange(len(variants))
        probe_rows.append({**variants[pick], "http_status": 200, "target_port": ports[0]})

    peer_rows: list[dict[str, Any]] = []
    peer_pool = [f"10.{rng.randint(0, 60)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(max(2, peers // 6))]
    for i in range(peers):
        peer_rows.append({"peer": rng.choice(peer_pool), "ts": float(i * rng.uniform(4.0, 12.0))})

    dns_queries = [rng.choice(profile["dns"]) for _ in range(rng.randint(2, 12))] if profile["dns"] else []
    return Observation(
        device_uuid=device_uuid,
        sessions=session_rows,
        packets=packet_rows,
        probe_results=probe_rows,
        peer_stats=peer_rows,
        dns_queries=dns_queries,
        meta={"mac_oui": "3C:5A:B4", "synthetic": True},
    )


def _app_for_port(port: int) -> str:
    return {
        53: "dns",
        123: "ntp",
        80: "http",
        443: "tls",
        1883: "mqtt",
        5683: "coap",
        47808: "bacnet",
        502: "modbus",
        22: "ssh",
        161: "snmp",
        554: "rtsp",
        9100: "jetdirect",
    }.get(port, "other")
