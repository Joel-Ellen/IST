"""校园模拟场景：确定性生成、校园结构覆盖、物理组隔离与端到端演练（模拟数据）。"""

from __future__ import annotations

import json

from campus_aegis.core.config import load_settings
from campus_aegis.eval.campus_scenario import (
    CAMPUS_BUILDINGS,
    SIMULATION_NOTICE,
    generate_campus_dataset,
    save_campus_dataset,
)
from campus_aegis.platform.container import build_container


def test_generation_is_deterministic_and_covers_campus():
    first = generate_campus_dataset(devices=60, seed=7)
    second = generate_campus_dataset(devices=60, seed=7)
    assert [s.device_uuid for s in first.samples] == [s.device_uuid for s in second.samples]
    assert len(first.samples) == 60
    assert len({s.truth.true_type for s in first.samples}) == 10  # 10 类资产
    assert sum(len(v) for v in first.physical_groups.values()) == 60  # 物理组=设备级
    for split in ("train", "dev", "test"):
        assert first.physical_groups[split], f"{split} 划分不应为空"
    # blind 仅在每类样本足够（>=20）时分配；小规模场景允许为空
    assert len(first.dataset.shadow_ids()) >= 1
    used_buildings = {item["building"] for item in first.inventory}
    assert len(used_buildings) >= 6 and used_buildings <= set(CAMPUS_BUILDINGS)
    assert any(item["zone"] == "宿舍区" for item in first.inventory)
    assert any(item["account_8021x"] for item in first.inventory)
    assert first.manifest.description.startswith(SIMULATION_NOTICE)
    assert first.summary()["simulation"] is True


def test_generated_assets_carry_realistic_identity_and_location():
    """演示用资产必须有可读名称、楼宇/分区/VLAN 与 IP，影子设备形如「未登记-画像-序号」。"""

    scenario = generate_campus_dataset(devices=60, seed=5)
    assert len({item["name"] for item in scenario.inventory}) == 60
    for item in scenario.inventory:
        assert item["building"] and item["zone"] and item["vlan"] and item["ip"]
        assert item["name"].startswith("未登记-") == item["is_shadow"]
        assert item["criticality"] in range(1, 6)


def test_save_and_load_roundtrip(tmp_path):
    from campus_aegis.eval.dataset import load_dataset

    scenario = generate_campus_dataset(devices=40, seed=11)
    root = save_campus_dataset(scenario, tmp_path / "campus")
    files = {p.name for p in root.iterdir()}
    assert {"samples.jsonl", "ground_truth.csv", "physical_groups.json", "campus_inventory.json"} <= files
    loaded = load_dataset(root)
    assert len(loaded.samples) == 40
    assert set(loaded.labels()) == {s.truth.true_type for s in scenario.samples}
    groups = json.loads((root / "physical_groups.json").read_text(encoding="utf-8"))
    assert sum(len(v) for v in groups.values()) == 40


def test_campus_scenario_end_to_end(tmp_path, monkeypatch):
    from campus_aegis.eval import campus_scenario

    settings = load_settings()
    settings.evidence.database_path = str(tmp_path / "evidence.sqlite3")
    settings.compliance.audit_database_path = str(tmp_path / "audit.sqlite3")
    settings.fingerprint.identification_store_path = str(tmp_path / "ident.sqlite3")
    settings.zerotrust.approval_database_path = str(tmp_path / "approvals.sqlite3")
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    container = build_container(settings)

    # 报告落盘重定向到 tmp，避免污染工作区
    engine = container.get("report_engine")
    monkeypatch.setattr(engine, "_save", lambda report_id, content, ext: str(tmp_path / f"{report_id}.{ext}"))

    result = campus_scenario.run_campus_scenario(container, devices=60, seed=13, identify_limit=4)
    assert result["simulation"] is True and result["notice"] == SIMULATION_NOTICE
    stages = result["stages"]
    assert stages["1_campus_graph"]["buildings"] == len(CAMPUS_BUILDINGS)
    assert stages["1_campus_graph"]["devices"] == 60
    assert stages["2_identification"]["sample"] == 4
    assert stages["2_identification"]["accuracy"] is not None
    assert stages["3_shadow"]["candidates"] >= 1
    assert stages["4_response"]["tscore"] is not None
    assert stages["5_audit_report"]["audit_consistent"] is True
    assert stages["5_audit_report"]["report_status"] in {"succeeded", "degraded", "manual_fallback"}

    # 工作台展示所需的资产字段与 IP 历史必须真实落图（演示环境数据完整性）
    from campus_aegis.graph.anchoring import EntityAnchor
    from campus_aegis.models.graph import NodeLabel

    store = container.get("graph_store")
    nodes = store.find_nodes(NodeLabel.ASSET)
    assert len(nodes) == 60
    assert all(node.props.get("name") for node in nodes)
    registered = [node for node in nodes if node.props.get("status") == "registered"]
    assert registered and all(node.props.get("type") for node in registered)
    assert EntityAnchor(store).ip_history(registered[0].node_id)


def test_campus_incident_scenario_end_to_end(tmp_path, monkeypatch):
    from campus_aegis.eval import campus_incident

    settings = load_settings()
    settings.evidence.database_path = str(tmp_path / "inc-e.sqlite3")
    settings.compliance.audit_database_path = str(tmp_path / "inc-a.sqlite3")
    settings.fingerprint.identification_store_path = str(tmp_path / "inc-i.sqlite3")
    settings.zerotrust.approval_database_path = str(tmp_path / "inc-ap.sqlite3")
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "inc-g.sqlite3")
    container = build_container(settings)
    engine = container.get("report_engine")
    monkeypatch.setattr(engine, "_save", lambda report_id, content, ext: str(tmp_path / f"{report_id}.{ext}"))

    result = campus_incident.run_campus_incident(container, devices=80, seed=21)
    assert result["simulation"] is True
    stages = result["stages"]
    detection = stages["1_detection"]
    assert detection["alerts"] == 6 and detection["chains"] == 1
    assert detection["apt_qualified"] == [True]
    assert len(detection["phases"]) == 6
    risk = stages["2_risk"]
    assert risk["assessments"] >= 1
    assert risk["top"][0]["vuln"] == "vuln-campus-sim-0001"
    response = stages["3_response"]
    assert response["camera"]["approved"] is True
    assert response["server"]["decision"] == "dual_human_sign"
    assert response["server"]["approved"] is False
    assert stages["4_audit_report"]["audit_consistent"] is True
    assert stages["4_audit_report"]["report_status"] in {"succeeded", "degraded"}
