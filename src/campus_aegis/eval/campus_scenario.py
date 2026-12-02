"""校园模拟场景生成器（模拟数据，用于全链路联调与演示，**不构成现场验收**）。

与 `eval.synthetic` 的通用合成集不同，本模块按**真实校园结构**生成数据：

- 校区布局：图书馆、第三教学楼、实验楼、行政楼、学生宿舍 1–6 栋、体育馆、食堂、
  数据中心机房、校门与楼宇门禁点位；每栋含楼层与真实用途房间；
- 网络分区：教学区 / 办公区 / 宿舍区 / 安防区 / 实验区 / 数据中心 / DMZ，各自 VLAN 段
  与网段；接入交换机按「楼宇-楼层」命名，端口编号符合校园弱电惯例；
- 设备按类别落到真实位置（摄像头→楼宇公共区与校门，门禁→宿舍/校门，实验仪器→实验楼，
  服务器→数据中心，办公终端→行政楼/教学楼，物联传感器→宿舍/食堂，自助机→图书馆/行政楼）；
- 账号：教职工工号 `T20xxxxxxx`、学生学号 `20xxxxxxxxx`，姓名一律稳定假名（脱敏）；
- 影子资产：私接路由器/未知摄像头/学生私接 AP，含 NAT 信号；台账有 3% 故意缺失（模拟
  NetBox 不完整，制造 M3 误报样本）；计划内上线带变更工单；
- 物理设备级隔离：`physical_groups.json` 中每台设备为独立物理组，划分 train/dev/test/blind。

**所有数据均为模拟**；台账、告警、处置与验收结论必须使用真实校园数据重新证明。
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from campus_aegis.core.ids import build_device_uuid
from campus_aegis.core.logging import get_logger
from campus_aegis.eval.dataset import Dataset, DatasetManifest, GroundTruth, SampleRecord, save_dataset
from campus_aegis.eval.synthetic import CLASS_PROFILES, _build_observation
from campus_aegis.models.asset import AssetType

logger = get_logger(__name__)

SIMULATION_NOTICE = "校园模拟场景（模拟数据；用于联调/演示，不构成现场验收）"

#: 校区楼宇与房间（真实校园常见布局；房间用途参与归属/位置推理）
CAMPUS_BUILDINGS: dict[str, dict[str, Any]] = {
    "图书馆": {
        "floors": 5,
        "rooms": ["开架阅览室", "电子阅览室", "古籍室", "研讨间", "自习区", "自助打印区"],
        "org": "org-图书馆",
        "zone": "教学区",
        "vlan": 110,
    },
    "第三教学楼": {
        "floors": 5,
        "rooms": ["阶梯教室", "多媒体教室", "语音室", "教师休息室", "实验室"],
        "org": "org-计算机学院",
        "zone": "教学区",
        "vlan": 120,
    },
    "实验楼": {
        "floors": 4,
        "rooms": ["物理实验室", "化学实验室", "电子实验室", "科研工作室"],
        "org": "org-物理学院",
        "zone": "实验区",
        "vlan": 160,
    },
    "行政楼": {
        "floors": 6,
        "rooms": ["教务处", "学工处", "财务处", "人事处", "校办", "会议室"],
        "org": "org-教务处",
        "zone": "办公区",
        "vlan": 130,
    },
    "学生宿舍1栋": {"floors": 6, "rooms": ["学生寝室", "辅导员室", "公共活动室"], "org": "org-学工处", "zone": "宿舍区", "vlan": 210},
    "学生宿舍2栋": {"floors": 6, "rooms": ["学生寝室", "辅导员室", "公共活动室"], "org": "org-学工处", "zone": "宿舍区", "vlan": 211},
    "学生宿舍3栋": {"floors": 6, "rooms": ["学生寝室", "辅导员室", "公共活动室"], "org": "org-学工处", "zone": "宿舍区", "vlan": 212},
    "体育馆": {"floors": 2, "rooms": ["篮球馆", "器材室", "体测中心"], "org": "org-体育部", "zone": "教学区", "vlan": 140},
    "食堂": {"floors": 2, "rooms": ["就餐区", "后厨", "冷库", "仓储"], "org": "org-后勤集团", "zone": "后勤区", "vlan": 150},
    "数据中心机房": {"floors": 1, "rooms": ["核心机房", "网络汇聚间", "存储区"], "org": "org-网管中心", "zone": "数据中心", "vlan": 100},
    "校门": {"floors": 1, "rooms": ["南门门岗", "北门门岗", "监控室"], "org": "org-保卫处", "zone": "安防区", "vlan": 180},
}

#: 类别 → 部署位置（楼宇、房间偏好）与权限/关键度
CLASS_PLACEMENT: dict[AssetType, dict[str, Any]] = {
    AssetType.SECURITY_CAMERA: {"buildings": ["校门", "图书馆", "学生宿舍1栋", "第三教学楼", "食堂"], "rooms": ["监控室", "公共活动室", "就餐区", "阶梯教室"], "criticality": 3},
    AssetType.ACCESS_CONTROLLER: {"buildings": ["校门", "学生宿舍1栋", "学生宿舍2栋", "图书馆"], "rooms": ["南门门岗", "北门门岗", "学生寝室"], "criticality": 4},
    AssetType.LAB_INSTRUMENT: {"buildings": ["实验楼"], "rooms": ["物理实验室", "化学实验室", "电子实验室", "科研工作室"], "criticality": 3},
    AssetType.BUILDING_HVAC_METER: {"buildings": ["食堂", "学生宿舍3栋", "图书馆", "行政楼"], "rooms": ["后厨", "冷库", "学生寝室", "会议室"], "criticality": 2},
    AssetType.GENERIC_IOT_SENSOR: {"buildings": ["学生宿舍2栋", "食堂", "实验楼"], "rooms": ["学生寝室", "就餐区", "仓储"], "criticality": 1},
    AssetType.WIRED_SWITCH_ROUTER: {"buildings": ["数据中心机房", "图书馆", "第三教学楼", "行政楼", "学生宿舍1栋"], "rooms": ["核心机房", "网络汇聚间"], "criticality": 5},
    AssetType.WIRELESS_AP_CONTROLLER: {"buildings": ["第三教学楼", "图书馆", "体育馆", "学生宿舍1栋"], "rooms": ["多媒体教室", "开架阅览室", "篮球馆"], "criticality": 3},
    AssetType.DC_SERVER: {"buildings": ["数据中心机房"], "rooms": ["核心机房", "存储区"], "criticality": 5},
    AssetType.OFFICE_MOBILE_TERMINAL: {"buildings": ["行政楼", "第三教学楼", "图书馆"], "rooms": ["教务处", "教师休息室", "电子阅览室", "会议室"], "criticality": 2},
    AssetType.SELF_SERVICE_KIOSK: {"buildings": ["图书馆", "行政楼", "食堂"], "rooms": ["自助打印区", "教务处", "就餐区"], "criticality": 2},
}

#: 私接设备画像（影子资产噪声：路由器/私接 AP/未知摄像头）
SHADOW_PROFILES = ["student_router", "rogue_ap", "unknown_camera", "personal_nas"]

#: 设备显示名前缀（工作台展示用；按类别沿用校园弱电/资产命名习惯）
NAME_PREFIX: dict[AssetType, str] = {
    AssetType.SECURITY_CAMERA: "CAM",
    AssetType.ACCESS_CONTROLLER: "ACS",
    AssetType.LAB_INSTRUMENT: "LAB",
    AssetType.BUILDING_HVAC_METER: "HVAC",
    AssetType.GENERIC_IOT_SENSOR: "IOT",
    AssetType.WIRED_SWITCH_ROUTER: "SW",
    AssetType.WIRELESS_AP_CONTROLLER: "AP",
    AssetType.DC_SERVER: "SRV",
    AssetType.OFFICE_MOBILE_TERMINAL: "PC",
    AssetType.SELF_SERVICE_KIOSK: "KIOSK",
}

SHADOW_LABELS = {
    "student_router": "私接路由",
    "rogue_ap": "私接AP",
    "unknown_camera": "未知摄像头",
    "personal_nas": "个人NAS",
}

ZONE_NETWORKS = {
    "教学区": "10.10",
    "办公区": "10.20",
    "宿舍区": "10.30",
    "后勤区": "10.40",
    "安防区": "10.50",
    "实验区": "10.60",
    "数据中心": "10.70",
}


def _pseudonym(value: str) -> str:
    return "person-" + hashlib.sha256(value.encode()).hexdigest()[:10]


def _pick_room(rng: random.Random, placement: dict[str, Any]) -> tuple[str, str, str]:
    building = rng.choice(placement["buildings"])
    meta = CAMPUS_BUILDINGS[building]
    room = rng.choice(placement["rooms"]) if placement.get("rooms") else rng.choice(meta["rooms"])
    floor = rng.randint(1, meta["floors"])
    return building, room, f"{floor}F"


def _split_plan(counts: dict[AssetType, int]) -> dict[AssetType, list[str]]:
    """按类别分层划分，保证每个类别 train/dev/test 均有样本。"""

    plan: dict[AssetType, list[str]] = {}
    for asset_type, total in counts.items():
        if total >= 4:
            train = max(1, round(total * 0.6))
            dev = max(1, round(total * 0.1))
            blind = 1 if total >= 20 else 0
            test = total - train - dev - blind
            labels = ["train"] * train + ["dev"] * dev + ["test"] * max(1, test)
            labels = labels[:total]
            labels += ["test"] * (total - len(labels))
            if blind:
                labels[-blind:] = ["blind"] * blind
        else:
            labels = (["train"] * (total - 1)) + (["test"] if total > 1 else ["train"])
        plan[asset_type] = labels
    return plan


@dataclass
class CampusScenario:
    """校园模拟场景：数据集 + 物理组划分 + 设备台账（模拟）。"""

    dataset: Dataset
    physical_groups: dict[str, list[str]] = field(default_factory=dict)
    inventory: list[dict[str, Any]] = field(default_factory=list)

    @property
    def manifest(self):
        return self.dataset.manifest

    @property
    def samples(self):
        return self.dataset.samples

    def summary(self) -> dict[str, Any]:
        return {**self.dataset.summary(), "simulation": True,
                "notice": SIMULATION_NOTICE,
                "physical_groups": {k: len(v) for k, v in self.physical_groups.items()}}


def generate_campus_dataset(
    *,
    devices: int = 400,
    seed: int = 42,
    shadow_ratio: float = 0.06,
    ledger_coverage: float = 0.97,
    sessions_per_device: int = 14,
    packets_per_device: int = 48,
    peers_per_device: int = 24,
) -> Dataset:
    """生成校园模拟数据集（确定性：同 seed 同结果）。"""

    rng = random.Random(seed)
    classes = list(CLASS_PROFILES)
    counts = {asset_type: max(1, devices // len(classes)) for asset_type in classes}
    extra = devices - sum(counts.values())
    for index in range(max(0, extra)):
        counts[classes[index % len(classes)]] += 1
    split_labels = _split_plan(counts)
    # 每类的分配游标
    cursor = dict.fromkeys(classes, 0)

    shadow_count = max(1, int(devices * shadow_ratio))
    shadow_indices = set(rng.sample(range(devices), min(shadow_count, devices)))

    samples: list[SampleRecord] = []
    ledger: list[str] = []
    scan_current: list[str] = []
    scan_previous: list[str] = []
    tickets: list[str] = []
    nat_signals: dict[str, dict[str, float]] = {}
    physical_groups: dict[str, list[str]] = {"train": [], "dev": [], "test": [], "blind": []}
    inventory: list[dict[str, Any]] = []

    for index in range(devices):
        asset_type = classes[index % len(classes)]
        placement = CLASS_PLACEMENT[asset_type]
        profile = CLASS_PROFILES[asset_type]
        labels = split_labels[asset_type]
        split = labels[min(cursor[asset_type], len(labels) - 1)]
        cursor[asset_type] += 1

        is_shadow = index in shadow_indices
        building, room, floor = _pick_room(rng, placement)
        meta = CAMPUS_BUILDINGS[building]
        zone = meta["zone"] if not is_shadow else "宿舍区" if rng.random() < 0.6 else "办公区"
        vlan = meta["vlan"] + (rng.randint(0, 3) if not is_shadow else rng.randint(40, 60))

        mac = f"{rng.choice(['3C:5A:B4', 'A4:5E:60', '00:1B:21', '8C:85:90'])}:{rng.randint(0, 255):02X}:{rng.randint(0, 255):02X}:{rng.randint(0, 255):02X}"
        # 账号：办公终端/服务器→工号；宿舍无线终端→学号；其余设备无 802.1X 账号
        if asset_type in {AssetType.OFFICE_MOBILE_TERMINAL, AssetType.DC_SERVER}:
            account = f"T{2000 + rng.randint(0, 25)}{rng.randint(100000, 999999)}"
        elif is_shadow and rng.random() < 0.7:
            account = None  # 私接设备通常无认证账号
        elif zone == "宿舍区" and asset_type == AssetType.GENERIC_IOT_SENSOR:
            account = f"2{2020 + rng.randint(0, 5)}{rng.randint(1000000, 9999999)}"
        else:
            account = None

        # 接入端口：楼宇-楼层-交换机编号/端口（同一端口同一时刻仅接一台设备）
        switch_port = f"SW-{building}-{floor}-{index % 8 + 1:02d}/Gi1/0/{index % 48 + 1}"
        device_uuid = build_device_uuid(mac=mac, account_8021x=account, switch_port_fingerprint=switch_port)
        space_id = f"space-{building}-{floor}-{room}"
        subnet = ZONE_NETWORKS.get(zone, "10.90")
        ip = f"{subnet}.{rng.randint(1, 249)}.{rng.randint(2, 250)}"

        observation = _build_observation(
            rng, device_uuid=device_uuid, profile=profile,
            sessions=sessions_per_device, packets=packets_per_device, peers=peers_per_device, ip=ip,
        )
        # 影子设备画像补充到 notes，供人工复核与 M3 分析
        shadow_profile = rng.choice(SHADOW_PROFILES) if is_shadow else None
        ledger_registered = (not is_shadow) and rng.random() < ledger_coverage
        criticality = placement["criticality"]
        # 设备显示名：正常资产按「类别-楼宇-楼层-序号」，影子设备按「未登记-画像-序号」
        name = (
            f"未登记-{SHADOW_LABELS.get(shadow_profile or '', '设备')}-{index:04d}"
            if is_shadow
            else f"{NAME_PREFIX.get(asset_type, 'DEV')}-{building}-{floor}-{index:04d}"
        )
        person = _pseudonym(f"{building}-{room}-{asset_type.value}")

        truth = GroundTruth(
            device_uuid=device_uuid,
            true_type=asset_type.value,
            owner_org_id=meta["org"],
            responsible_person_id=person,
            space_id=space_id,
            building=building,
            room=room,
            is_shadow=is_shadow,
            ledger_registered=ledger_registered,
            criticality=criticality,
            mac=mac,
            ip=ip,
            switch_port=switch_port,
            account_8021x=account,
            truth_source="pre_planted" if is_shadow else "procurement_ledger",
            annotators=["标注员-甲", "标注员-乙"],
            notes=(
                f"zone={zone}; vlan={vlan}; floor={floor}; shadow_profile={shadow_profile}"
                if shadow_profile else f"zone={zone}; vlan={vlan}; floor={floor}"
            ),
        )
        samples.append(SampleRecord(device_uuid=device_uuid, observation=observation, truth=truth, split=split))
        physical_groups[split].append(device_uuid)
        inventory.append({
            "device_uuid": device_uuid, "name": name, "asset_type": asset_type.value,
            "criticality": criticality, "ip": ip, "building": building,
            "floor": floor, "room": room, "zone": zone, "vlan": vlan,
            "switch_port": switch_port, "account_8021x": account, "org": meta["org"],
            "is_shadow": is_shadow, "shadow_profile": shadow_profile,
        })

        if ledger_registered:
            ledger.append(device_uuid)
        scan_current.append(device_uuid)

        planned_rollout = (not is_shadow) and rng.random() < 0.05
        if planned_rollout:
            tickets.append(device_uuid)
        if not is_shadow and not planned_rollout and rng.random() < 0.9:
            scan_previous.append(device_uuid)

        if is_shadow and rng.random() < 0.45:
            nat_signals[device_uuid] = {
                "ip_id_monotonic_violation": round(rng.uniform(0.35, 0.85), 3),
                "tcp_timestamp_slope_dev": round(rng.uniform(0.25, 0.75), 3),
                "ttl_hop_anomaly_decrement": rng.randint(1, 3),
                "distinct_ttl_values": rng.randint(2, 6),
            }

    manifest = DatasetManifest(
        name="campus-simulation",
        version=1,
        description=f"{SIMULATION_NOTICE}；校区布局/分区/VLAN/账号/影子设备按真实校园结构生成",
        license="internal-simulation",
        schema_hint="campus_aegis.v1",
        notes=(
            "由 campus_aegis.eval.campus_scenario 生成；seed 决定可复现性；"
            "物理组=设备级隔离；所有标识为模拟，禁止作为验收依据"
        ),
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
    logger.info("校园模拟数据集生成完成: %d 设备 / %d 类 / %d 影子 / %d NAT", len(samples), len(classes), shadow_count, len(nat_signals))
    return CampusScenario(dataset=dataset, physical_groups=physical_groups, inventory=inventory)


def save_campus_dataset(scenario: CampusScenario, directory: str | Path) -> Path:
    """落盘数据集并写出 physical_groups.json 与 campus_inventory.json。"""

    root = save_dataset(scenario.dataset, directory)
    (root / "physical_groups.json").write_text(
        json.dumps(scenario.physical_groups, ensure_ascii=False, indent=1), encoding="utf-8")
    (root / "campus_inventory.json").write_text(
        json.dumps(scenario.inventory, ensure_ascii=False, indent=1), encoding="utf-8")
    return root


def campus_layout() -> dict[str, Any]:
    """校园布局摘要（CLI/文档使用）。"""

    return {
        "notice": SIMULATION_NOTICE,
        "buildings": {
            name: {
                "floors": meta["floors"], "org": meta["org"], "zone": meta["zone"],
                "vlan": meta["vlan"], "rooms": meta["rooms"],
            }
            for name, meta in CAMPUS_BUILDINGS.items()
        },
        "zones": ZONE_NETWORKS,
        "classes": [asset_type.value for asset_type in CLASS_PLACEMENT],
        "shadow_profiles": SHADOW_PROFILES,
    }


def _seed_campus_graph(store, scenario: CampusScenario) -> dict[str, int]:
    """把校园台账（组织/空间/端口/资产/关系）写入图存储（幂等 upsert）。"""

    from campus_aegis.graph.anchoring import EntityAnchor
    from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

    anchor = EntityAnchor(store)
    seed_at = datetime(2026, 11, 18, tzinfo=timezone.utc)
    orgs: set[str] = set()
    spaces: set[str] = set()
    ports: set[str] = set()
    for item in scenario.inventory:
        org = str(item["org"])
        if org not in orgs:
            orgs.add(org)
            store.upsert_node(GraphNode(node_id=org, label=NodeLabel.ORGANIZATION, props={"name": org}, source="campus-sim"))
        space = f"space-{item['building']}-{item['floor']}-{item['room']}"
        if space not in spaces:
            spaces.add(space)
            store.upsert_node(GraphNode(node_id=space, label=NodeLabel.SPACE,
                                        props={"building": item["building"], "floor": item["floor"], "room": item["room"]},
                                        source="campus-sim"))
        port = str(item["switch_port"])
        if port not in ports:
            ports.add(port)
            store.upsert_node(GraphNode(node_id=port, label=NodeLabel.SWITCH_PORT,
                                        props={"switch": port.split("/")[0], "port": port}, source="campus-sim"))
        device = item["device_uuid"]
        props: dict[str, Any] = {
            "device_uuid": device,
            "name": item["name"],
            "status": "shadow" if item["is_shadow"] else "registered",
            "criticality": item["criticality"],
            "zone": item["zone"],
            "vlan": item["vlan"],
            "building": item["building"],
            "floor": item["floor"],
            "room": item["room"],
            "switch_port": item["switch_port"],
            "last_seen_src_ip": item["ip"],
        }
        if not item["is_shadow"]:
            # 登记类别（台账声明）；识别结果由 IdentificationService 写入 asset_type
            props["type"] = item["asset_type"]
        store.upsert_node(GraphNode(node_id=device, label=NodeLabel.ASSET, props=props, source="campus-sim"))
        anchor.assign_ip(device, item["ip"], at=seed_at)
        store.upsert_edge(GraphEdge(edge_id=f"e-loc-{device}", rel_type=RelationType.LOCATED_AT,
                                    src_label=NodeLabel.ASSET, src_id=device,
                                    dst_label=NodeLabel.SPACE, dst_id=space, confidence=0.9, source="campus-sim"))
        store.upsert_edge(GraphEdge(edge_id=f"e-org-{device}", rel_type=RelationType.OWNED_BY,
                                    src_label=NodeLabel.ASSET, src_id=device,
                                    dst_label=NodeLabel.ORGANIZATION, dst_id=org, confidence=0.9, source="campus-sim"))
        store.upsert_edge(GraphEdge(edge_id=f"e-via-{device}", rel_type=RelationType.CONNECTS_VIA,
                                    src_label=NodeLabel.ASSET, src_id=device,
                                    dst_label=NodeLabel.SWITCH_PORT, dst_id=port, confidence=0.9, source="campus-sim"))
    return {"orgs": len(orgs), "spaces": len(spaces), "ports": len(ports), "devices": len(scenario.inventory)}


def _train_and_attach_fusion(container, dataset, seed: int):
    """在校园 train 划分上训练 L1 并挂到融合引擎（模拟模型，仅用于演练）。"""

    from campus_aegis.eval.predictors import TrainedFusionPredictor

    predictor = TrainedFusionPredictor(container)
    predictor.warmup(dataset)
    predictor.artifact_metadata = {"model_version": f"campus-sim-{seed}", "model_sha256": "simulation-only"}
    container.get("fusion_engine").trained = predictor
    return predictor


def _identify_samples(container, dataset, *, limit: int, seed: int) -> list[dict[str, Any]]:
    """对校园样本执行识别（证据登记 + 融合 + 资产投影），返回逐条结果。"""

    from campus_aegis.fingerprint.identification import IdentificationService

    evidence_store = container.get("evidence_store")
    service = IdentificationService(container)
    results: list[dict[str, Any]] = []
    base_ts = datetime(2026, 11, 18, 8, 0, tzinfo=timezone.utc)
    for index, sample in enumerate([s for s in dataset.samples if not s.truth.is_shadow][:limit]):
        observation = sample.observation
        evidence = evidence_store.register(
            source="campus-simulation-v1", source_record_id=f"seed{seed}-{sample.device_uuid}",
            payload={"observation": observation.model_dump(mode="json")},
            captured_at=base_ts + timedelta(seconds=index), actor="campus-sim",
        )
        record = service.identify(sample.device_uuid, observation, [evidence["id"]],
                                  idempotency_key=f"campus-{seed}-{evidence['id']}")
        result = record["result"]
        results.append({
            "device_uuid": sample.device_uuid,
            "truth_type": sample.truth.true_type,
            "predicted_type": result["asset_type"],
            "confidence": result["confidence"],
            "layer": result["layer"],
            "needs_human_review": result["needs_human_review"],
            "correct": result["asset_type"] == sample.truth.true_type,
        })
    return results


def run_campus_scenario(container, *, devices: int = 160, seed: int = 42, identify_limit: int = 12) -> dict[str, Any]:
    """在本地存储中跑一遍校园端到端演练（模拟数据；结果标注 simulation=True）。"""

    from campus_aegis.core.constants import ActionLevel
    from campus_aegis.fingerprint.shadow import NatSignals
    from campus_aegis.zerotrust.approval import ApprovalRequest

    scenario = generate_campus_dataset(devices=devices, seed=seed)
    dataset = scenario.dataset
    store = container.get("graph_store")
    out: dict[str, Any] = {
        "simulation": True,
        "notice": SIMULATION_NOTICE,
        "campus": {name: {"zone": meta["zone"], "org": meta["org"]} for name, meta in CAMPUS_BUILDINGS.items()},
        "stages": {},
    }

    graph_summary = _seed_campus_graph(store, scenario)
    out["stages"]["1_campus_graph"] = {
        "buildings": len(CAMPUS_BUILDINGS), **graph_summary,
    }

    # 2) 识别：先在校园 train 划分上训练 L1（模拟数据自训练），再走 IdentificationService
    predictor = _train_and_attach_fusion(container, dataset, seed)
    identified = _identify_samples(container, dataset, limit=identify_limit, seed=seed)
    correct = sum(1 for item in identified if item["correct"])
    out["stages"]["2_identification"] = {
        "train_samples": len(dataset.split("train")),
        "model": predictor.model_type,
        "features": len(predictor.feature_names or []),
        "sample": len(identified), "correct": correct,
        "accuracy": round(correct / len(identified), 3) if identified else None,
        "results": identified[:6],
        "note": "仅在模拟 train 划分上训练；样本量小，非 M1 验收",
    }

    # 3) 影子资产：五路差分（台账 / 前后扫描 / 工单 / NAT / 私接 AP）
    shadow = container.get("shadow_engine")
    rogue_aps = [item["device_uuid"] for item in scenario.inventory
                 if item.get("shadow_profile") == "rogue_ap"]
    candidates = shadow.detect(
        observed=dataset.scan_current,
        ledger=dataset.ledger,
        current_scan=dataset.scan_current,
        previous_scan=dataset.scan_previous,
        change_tickets=dataset.change_tickets,
        nat_signals={device: NatSignals(**signals) for device, signals in dataset.nat_signals.items()},
        rogue={"unregistered_aps": rogue_aps},
    )
    out["stages"]["3_shadow"] = {
        "observed": len(dataset.scan_current), "ledger": len(dataset.ledger),
        "candidates": len(candidates),
        "high_confidence": sum(1 for c in candidates if c.confidence >= 0.8),
        "sample": [{"candidate": c.candidate_id, "reasons": [r.value for r in c.reasons],
                    "confidence": c.confidence} for c in candidates[:5]],
        "note": "预埋影子为模拟真值；召回/误报率不作验收",
    }

    # 4) 信任评分 → 审批 → 快路径处置（PEP 为模拟回执）
    target = candidates[0].candidate_id if candidates else scenario.inventory[0]["device_uuid"]
    trust = container.get("trust_engine")
    score = trust.evaluate(target, i_shadow=1.0, r_ctx=6.0, s_anomaly=0.9)
    request = ApprovalRequest(level=ActionLevel.L2_BLOCK, playbook="pb_fastpath_contain_compromised_host",
                              asset_ids=[target], asset_criticality=3, confidence=0.95,
                              tscore=score.tscore, reason="校园模拟：影子设备私接")
    decision = container.get("approval_matrix").evaluate(request)
    soar = container.get("soar_engine")
    response = soar.respond(target=target, tscore=score.tscore, confidence=0.95,
                            playbook_name="pb_fastpath_contain_compromised_host", asset_ids=[target])
    record = response.get("record")
    playbook_success = record.get("success") if isinstance(record, dict) else getattr(record, "success", None)
    out["stages"]["4_response"] = {
        "target": target, "tscore": score.tscore, "decision": decision.mode,
        "approved": decision.approved,
        "playbook_success": playbook_success,
        "note": "PEP 为 stub/simulated；真实 PacketFence/Cilium/OpenZiti 未接入",
    }

    # 5) 审计与报告
    chain = container.get("audit_chain")
    verify = chain.verify_integrity()
    from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
    from campus_aegis.models.report import ReportRequest, ReportType

    report_request = ReportRequest(
        report_id=f"rpt-campus-{seed}", report_type=ReportType.ASSET_LEDGER,
        template=DEFAULT_TEMPLATES[ReportType.ASSET_LEDGER.value],
        scope={"campus": "模拟校区·东校区"}, renderer="markdown",
    )
    report = container.get("report_engine").generate(report_request, {
        "stats": {"assets": len(scenario.inventory),
                  "shadow_candidates": len(candidates),
                  "buildings": len(CAMPUS_BUILDINGS)},
    })
    out["stages"]["5_audit_report"] = {
        "audit_records": chain.stats()["records"],
        "audit_consistent": verify["consistent"],
        "report_status": report.status if isinstance(report.status, str) else report.status.value,
        "report_uri": report.output_uri,
    }
    return out


def seed_campus_workspace(container, *, devices: int = 400, seed: int = 42, identify_limit: int = 24) -> dict[str, Any]:
    """把校园模拟数据灌入**当前配置的工作区存储**（工作台展示用；模拟数据）。

    写入：图谱（组织/空间/端口/资产与关系）、识别历史（证据 + 融合结果）、
    待批审批（L3 双人签核 + L2 值班确认）、审计记录与一份资产台账报告。
    重复执行是幂等 upsert / 幂等键；不会删除既有数据。
    """

    from campus_aegis.core.constants import ActionLevel
    from campus_aegis.fingerprint.shadow import NatSignals
    from campus_aegis.zerotrust.approval import ApprovalRequest

    scenario = generate_campus_dataset(devices=devices, seed=seed)
    dataset = scenario.dataset
    store = container.get("graph_store")
    summary: dict[str, Any] = {"simulation": True, "notice": SIMULATION_NOTICE, "stages": {}}

    summary["stages"]["graph"] = {"buildings": len(CAMPUS_BUILDINGS), **_seed_campus_graph(store, scenario)}

    predictor = _train_and_attach_fusion(container, dataset, seed)
    identified = _identify_samples(container, dataset, limit=identify_limit, seed=seed)
    correct = sum(1 for item in identified if item["correct"])
    summary["stages"]["identifications"] = {
        "model": predictor.model_type, "train_samples": len(dataset.split("train")),
        "sample": len(identified), "correct": correct,
        "accuracy": round(correct / len(identified), 3) if identified else None,
    }

    shadow = container.get("shadow_engine")
    rogue_aps = [item["device_uuid"] for item in scenario.inventory if item.get("shadow_profile") == "rogue_ap"]
    candidates = shadow.detect(
        observed=dataset.scan_current, ledger=dataset.ledger,
        current_scan=dataset.scan_current, previous_scan=dataset.scan_previous,
        change_tickets=dataset.change_tickets,
        nat_signals={device: NatSignals(**signals) for device, signals in dataset.nat_signals.items()},
        rogue={"unregistered_aps": rogue_aps},
    )
    summary["stages"]["shadow"] = {"candidates": len(candidates),
                                   "high_confidence": sum(1 for c in candidates if c.confidence >= 0.8)}

    matrix = container.get("approval_matrix")
    approval_ids: list[str] = []
    for index, candidate in enumerate(candidates[:2]):
        level = ActionLevel.L3_MAJOR if index == 0 else ActionLevel.L2_BLOCK
        request = ApprovalRequest(
            level=level, playbook="pb_fastpath_contain_compromised_host",
            asset_ids=[candidate.candidate_id],
            asset_criticality=5 if level == ActionLevel.L3_MAJOR else 4,
            confidence=round(candidate.confidence, 3),
            reason=f"校园模拟：影子设备（{', '.join(r.value for r in candidate.reasons[:2])}）",
        )
        decision = matrix.evaluate(request)
        approval_ids.append(decision.request_id)
    summary["stages"]["approvals"] = {"created": len(approval_ids), "ids": approval_ids,
                                      "pending": matrix.stats().get("pending")}

    from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
    from campus_aegis.models.report import ReportRequest, ReportType

    report = container.get("report_engine").generate(
        ReportRequest(report_id=f"rpt-campus-workspace-{seed}", report_type=ReportType.ASSET_LEDGER,
                      template=DEFAULT_TEMPLATES[ReportType.ASSET_LEDGER.value],
                      scope={"campus": "模拟校区·东校区"}, renderer="markdown"),
        {"stats": {"assets": len(scenario.inventory), "shadow_candidates": len(candidates),
                   "buildings": len(CAMPUS_BUILDINGS)}},
    )
    summary["stages"]["report"] = {"status": report.status if isinstance(report.status, str) else report.status.value,
                                   "uri": report.output_uri}
    summary["stages"]["audit"] = {"records": container.get("audit_chain").stats()["records"],
                                  "consistent": container.get("audit_chain").verify_integrity()["consistent"]}
    return summary
