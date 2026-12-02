"""Analyzer HTTP contract, deterministic HMAC, rejection of unsafe responses and outages."""
import hashlib
import hmac
import json
import os

import httpx
import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, MaskingError
from campus_aegis.ingestion.governance.masking import build_masking_gateway
from campus_aegis.ingestion.governance.presidio import PresidioMaskingGateway


def configuration():
    settings = load_settings()
    settings.compliance.masking_backend = "presidio"
    settings.compliance.fpe_mode = "consistent_hash"
    settings.compliance.pseudonymization_key = "test-only-key-with-32-or-more-bytes"
    settings.compliance.presidio_endpoint = "http://presidio.test/base"
    return settings


def responder(request):
    if request.url.path.endswith("/supportedentities"):
        assert request.url.params["language"] == "zh"
        return httpx.Response(200, json=["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS"])
    body = json.loads(request.content)
    assert request.url.path == "/base/analyze"
    assert body["language"] == "zh" and body["return_decision_process"] is False
    text = body["text"]
    offset = text.find("张三")
    findings = [{"start": offset, "end": offset+2, "score": 0.98, "entity_type": "PERSON"}] if offset >= 0 else []
    return httpx.Response(200, json=findings)


def test_analyzer_and_local_campus_patterns_are_hmac_masked():
    settings = configuration()
    gateway = PresidioMaskingGateway(settings, transport=httpx.MockTransport(responder))
    try:
        masked, hits = gateway.mask_text("张三 13800138000 2021001234 qa@example.org 3栋-304室")
        for original in ("张三", "13800138000", "2021001234", "qa@example.org", "3栋-304室"):
            assert original not in masked
        assert set(hits) == {"person_name", "phone", "student_staff_id", "email", "dorm_room"}
        expected = hmac.new(settings.compliance.pseudonymization_key.get_secret_value().encode(), "person_name\0张三".encode(), hashlib.sha256).hexdigest()
        assert f"<person_name:v1:{expected}>" in masked
        assert gateway.mask_text(masked) == (masked, [])
        assert gateway.pseudonymize("2021001234", "student_id") == gateway.pseudonymize("2021001234", "staff_id")
        assert gateway.pseudonymize("2021001234", "student_id") != gateway.pseudonymize("2021001234", "phone")
    finally:
        gateway.close()


def test_nested_structured_numeric_identifiers_and_keys_are_masked():
    gateway = PresidioMaskingGateway(configuration(), transport=httpx.MockTransport(responder))
    try:
        payload = {"张三": [{"student_id": 2021001234, "person_name": "李四", "safe": 15, "text": "张三"}]}
        masked, hits = gateway.mask_payload(payload)
        assert "张三" not in str(masked) and "李四" not in str(masked) and "2021001234" not in str(masked)
        assert hits >= 4
        assert next(iter(masked.values()))[0]["safe"] == 15
        assert payload["张三"][0]["student_id"] == 2021001234
    finally:
        gateway.close()


def test_staff_identifier_phone_conflict_and_landline_boundaries():
    text = "工号 T2021001234 学号2023123456 手机13800138000 总机010-12345678"

    def conflicting_phone(request):
        if request.url.path.endswith("/supportedentities"):
            return httpx.Response(200, json=["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS"])
        if "2023123456" not in json.loads(request.content)["text"]:
            return httpx.Response(200, json=[])
        start = text.index("2023123456")
        return httpx.Response(200, json=[{
            "start": start, "end": start + 10, "score": 0.9, "entity_type": "PHONE_NUMBER",
        }])

    gateway = PresidioMaskingGateway(configuration(), transport=httpx.MockTransport(conflicting_phone))
    try:
        detected = gateway.detect(text)
        assert [(row["entity_type"], row["value"]) for row in detected] == [
            ("student_staff_id", "T2021001234"),
            ("student_staff_id", "2023123456"),
            ("phone", "13800138000"),
        ]
        masked, _ = gateway.mask_text(text)
        assert all(row["value"] not in masked for row in detected)
        assert "010-12345678" in masked
        assert gateway.mask_text(masked) == (masked, [])
    finally:
        gateway.close()


@pytest.mark.parametrize("rows", [
    {}, [None], [{"start": -1, "end": 3, "score": 0.9, "entity_type": "PERSON"}],
    [{"start": 0, "end": 999, "score": 0.9, "entity_type": "PERSON"}],
    [{"start": True, "end": 2, "score": 0.9, "entity_type": "PERSON"}],
    [{"start": 0, "end": 2, "score": float("nan"), "entity_type": "PERSON"}],
    [{"start": 0, "end": 2, "score": 0.9, "entity_type": "UNKNOWN"}],
])
def test_malformed_results_never_return_raw_content(rows):
    def handler(request):
        return responder(request) if request.url.path.endswith("supportedentities") else httpx.Response(200, content=json.dumps(rows))
    gateway = PresidioMaskingGateway(configuration(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(MaskingError) as caught:
            gateway.mask_text("张三")
        assert "张三" not in str(caught.value)
    finally:
        gateway.close()


@pytest.mark.parametrize("mode", ["timeout", "500", "redirect", "oversized", "missing_person"])
def test_dependencies_fail_closed(mode):
    config = configuration()
    config.compliance.presidio_max_response_bytes = 1024
    def handler(request):
        if mode == "timeout":
            raise httpx.ReadTimeout("test timeout")
        if mode == "missing_person":
            return httpx.Response(200, json=["PHONE_NUMBER", "EMAIL_ADDRESS"])
        if mode == "oversized":
            return httpx.Response(200, content=b" " * 2048)
        return httpx.Response(500 if mode == "500" else 302, headers={"location": "http://untrusted.test/"}, text="raw confidential service error")
    gateway = PresidioMaskingGateway(config, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(MaskingError) as caught:
            gateway.mask_text("张三")
        assert "confidential" not in str(caught.value)
    finally:
        gateway.close()


def test_overlapping_detections_do_not_leave_unmasked_suffix():
    def handler(request):
        if request.url.path.endswith("supportedentities"):
            return responder(request)
        return httpx.Response(200, json=[{"start": 0, "end": 8, "score": 0.9, "entity_type": "PERSON"},
                                       {"start": 5, "end": 11, "score": 0.8, "entity_type": "PHONE_NUMBER"}])
    gateway = PresidioMaskingGateway(configuration(), transport=httpx.MockTransport(handler))
    try:
        masked, hits = gateway.mask_text("abcdefghijk")
        assert "ijk" not in masked and len(hits) == 1
    finally:
        gateway.close()


def test_configuration_requires_secret_and_implemented_algorithm():
    settings = configuration()
    settings.compliance.pseudonymization_key = None
    with pytest.raises(ConfigurationError, match="key"):
        PresidioMaskingGateway(settings)
    settings = configuration()
    settings.compliance.fpe_mode = "ff1"
    with pytest.raises(ConfigurationError, match="AES-FF1"):
        PresidioMaskingGateway(settings)
    settings = configuration()
    settings.compliance.presidio_endpoint = "https://user:password@host/analyze"
    with pytest.raises(ConfigurationError):
        PresidioMaskingGateway(settings)
    settings = configuration()
    settings.app.runtime_profile = "production"
    settings.compliance.masking_backend = "stub"
    with pytest.raises(ConfigurationError, match="Production"):
        build_masking_gateway(settings)
    assert "test-only-key" not in str(configuration().to_redacted_dict())


def test_analyzer_failure_prevents_ingest_and_evidence_storage(container):
    gateway = PresidioMaskingGateway(configuration(), transport=httpx.MockTransport(lambda request: httpx.Response(500)))
    container.register_instance("masking_gateway", gateway)
    try:
        pipeline = container.get("ingest_pipeline")
        adapter = container.get("adapter_registry").get("s05_nac_radius")()
        record = adapter.receive({"User-Name": "13800138000", "Calling-Station-Id": "aa:bb:cc:dd:ee:ff"})
        with pytest.raises(MaskingError):
            pipeline.ingest(adapter, [record])
        assert not container.get("event_bus").history()
        assert container.get("evidence_store").list(role="scout", purpose="audit")["count"] == 0
        assert container.get("evidence_store").deliveries()["count"] == 0
    finally:
        container.close_resources()
        assert gateway.client.is_closed


def test_real_presidio_service_when_configured():
    endpoint = os.getenv("AEGIS_TEST_PRESIDIO_ENDPOINT")
    if not endpoint:
        pytest.skip("AEGIS_TEST_PRESIDIO_ENDPOINT is not configured")
    config = configuration()
    config.compliance.presidio_endpoint = endpoint
    config.compliance.presidio_language = os.getenv("AEGIS_TEST_PRESIDIO_LANGUAGE", "zh")
    gateway = PresidioMaskingGateway(config)
    try:
        masked, hits = gateway.mask_text("qa@example.org")
        assert "qa@example.org" not in masked and "email" in hits
    finally:
        gateway.close()
