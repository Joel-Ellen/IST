"""Real-input identification: storage, abstention, input validation and API lifecycle."""
import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.core.config import load_settings
from campus_aegis.fingerprint.identification import IdentificationService
from campus_aegis.platform.container import build_container


@pytest.fixture
def client(tmp_path):
    settings = load_settings()
    settings.fingerprint.model_path = None
    settings.fingerprint.zeroshot_enabled = False
    settings.fingerprint.identification_store_path = str(tmp_path / "decisions.sqlite3")
    container = build_container(settings)
    with TestClient(create_app(settings=settings, container=container)) as api:
        yield api, container, settings


def register(api):
    result = api.post("/api/v1/assets", json={"mac": "02:00:00:00:00:23"})
    assert result.status_code == 200
    return result.json()["device_uuid"]


def test_identification_abstains_without_model_and_history_survives_restart(client):
    api, container, settings = client
    uuid = register(api)
    path = f"/api/v1/assets/{uuid}"
    result = api.post(path + "/identify", json={"observation": {"sessions": [{"dst_port": 65001, "bytes_up": 13}]}, "evidence_ids": ["collector/source-record-23"]})
    assert result.status_code == 200, result.text
    decision = result.json()
    assert decision["result"]["asset_type"] is None
    assert decision["result"]["layer"] == "L3_human_in_loop"
    assert decision["result"]["needs_human_review"] is True
    assert decision["model"] is None
    listing = api.get("/api/v1/assets").json()["assets"]
    asset = next(item for item in listing if item["node_id"] == uuid)
    assert asset["props"]["identification_id"] == decision["id"]
    # A fresh container has no in-memory assets, but decisions must still exist.
    fresh = IdentificationService(build_container(settings))
    assert fresh.history(uuid)["decisions"] == [decision]
    assert api.get(path + "/identifications?limit=1&offset=1").json()["decisions"] == []


def test_invalid_input_does_not_write_history(client):
    api, _, _ = client
    uuid = register(api)
    path = f"/api/v1/assets/{uuid}"
    for observation, evidence in [({}, ["record"]), ({"device_uuid": "other", "sessions": [{}]}, ["record"]), ({"sessions": [{}]}, [" "])]:
        response = api.post(path + "/identify", json={"observation": observation, "evidence_ids": evidence})
        assert 400 <= response.status_code < 500
    assert api.get(path + "/identifications").json()["count"] == 0
    missing = api.post("/api/v1/assets/missing/identify", json={"observation": {"sessions": [{}]}, "evidence_ids": ["record"]})
    assert missing.status_code == 404


def test_history_is_device_scoped_and_parameterized(client):
    api, _, _ = client
    uuid = register(api)
    payload = {"observation": {"sessions": [{"dst_port": 65001}]}, "evidence_ids": ["record"]}
    for _ in range(2):
        assert api.post(f"/api/v1/assets/{uuid}/identify", json=payload).status_code == 200
    assert api.get(f"/api/v1/assets/{uuid}/identifications?limit=1").json()["count"] == 2
    assert api.get("/api/v1/assets/another/identifications").json()["count"] == 0
    assert api.get(f"/api/v1/assets/{uuid}/identifications?offset=-1").status_code == 422


def test_configured_model_decision_includes_version(client, tmp_path):
    from campus_aegis.eval.predictors import TrainedFusionPredictor
    from campus_aegis.eval.synthetic import generate_synthetic_dataset
    from campus_aegis.fingerprint.model_artifact import save_model
    api, container, settings = client
    dataset = generate_synthetic_dataset(devices=120, seed=19)
    predictor = TrainedFusionPredictor()
    predictor.warmup(dataset)
    path = tmp_path / "trained-version"
    save_model(predictor, path, dataset="test-only", train_digest="fixture", rule_digest="fixture")
    settings.fingerprint.model_path = str(path)
    uuid = register(api)
    observation = dataset.split("test")[0].observation.model_dump(mode="json")
    observation["device_uuid"] = uuid
    response = api.post(f"/api/v1/assets/{uuid}/identify", json={"observation": observation, "evidence_ids": ["input-record"]})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["model"]["model_version"] == path.name
    assert len(result["model"]["model_sha256"]) == 64
    assert result["input_evidence_ids"] == ["input-record"]
    assert api.get(f"/api/v1/assets/{uuid}/identifications").json()["decisions"][0] == result
