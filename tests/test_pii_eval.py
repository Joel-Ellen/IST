"""中文 PII 精度评估：span 级 TP/FP/FN、负样本误报与 Presidio detect 一致性（§5.9）。"""

from __future__ import annotations

import json

import httpx
import pytest

from campus_aegis.compliance.pii_eval import evaluate, load_corpus
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.ingestion.governance.presidio import PresidioMaskingGateway


class FakeGateway:
    backend = "presidio"

    def __init__(self, detections):
        self._detections = detections

    def detect(self, text):
        return self._detections.get(text, [])


def sample(sample_id, text, entities):
    return {"id": sample_id, "text": text,
            "entities": [{"type": kind, "value": value, "start": text.find(value), "end": text.find(value) + len(value)}
                         for kind, value in entities]}


def test_span_evaluation_counts_tp_fp_fn_and_negatives():
    text = "张三电话13800138000，住3栋-512室。"
    entities = [("person_name", "张三"), ("phone", "13800138000"), ("dorm_room", "3栋-512室")]
    negative = "课程代码 CS101，教室 3F-305。"
    gateway = FakeGateway({
        text: [
            {"entity_type": "person_name", "start": 0, "end": 2},
            {"entity_type": "phone", "start": text.find("13800138000"), "end": text.find("13800138000") + 11},
            {"entity_type": "student_staff_id", "start": text.find("512"), "end": text.find("512") + 3},  # 误报
        ],
        negative: [{"entity_type": "person_name", "start": 0, "end": 2}],  # 负样本误报
    })
    report = evaluate(gateway, [sample("s1", text, entities), sample("n1", negative, [])]).report()
    assert report["per_type"]["person_name"]["tp"] == 1
    assert report["per_type"]["phone"]["tp"] == 1
    assert report["per_type"]["dorm_room"]["fn"] == 1
    assert report["per_type"]["student_staff_id"]["fp"] == 1
    assert report["negatives"] == 1 and report["negatives_false_positive"] == 1
    assert report["micro"]["tp"] == 2 and report["micro"]["fp"] == 2 and report["micro"]["fn"] == 1
    assert report["misses"] and report["false_positives"]


def test_iou_matching_requires_type_agreement():
    text = "手机13800138000"
    gateway = FakeGateway({text: [{"entity_type": "phone", "start": 2, "end": 13}]})
    matched = evaluate(gateway, [sample("s", text, [("phone", "13800138000")])]).report()
    assert matched["micro"]["tp"] == 1
    mismatched = evaluate(FakeGateway({text: [{"entity_type": "student_staff_id", "start": 2, "end": 13}]}),
                          [sample("s", text, [("phone", "13800138000")])]).report()
    assert mismatched["micro"]["tp"] == 0 and mismatched["per_type"]["phone"]["fn"] == 1


def test_gateway_without_detect_is_rejected():
    class NoDetect:
        backend = "stub"

    with pytest.raises(ValidationError, match="detect"):
        evaluate(NoDetect(), [sample("s", "张三", [("person_name", "张三")])])


def test_corpus_loading_and_validation(tmp_path):
    path = tmp_path / "corpus.jsonl"
    rows = [sample("a", "张三 13800138000", [("person_name", "张三"), ("phone", "13800138000")]),
            {"id": "neg", "text": "只有课程 CS101", "entities": []}]
    path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n", encoding="utf-8")
    loaded = load_corpus(path)
    assert len(loaded) == 2

    with pytest.raises(NotFoundError):
        load_corpus(tmp_path / "missing.jsonl")
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"id": "x", "text": "abc", "entities": [{"type": "person_name", "start": 0, "end": 99}]}\n',
                   encoding="utf-8")
    with pytest.raises(ValidationError, match="越界"):
        load_corpus(bad)


def test_presidio_detect_matches_mask_text_spans():
    settings = load_settings()
    settings.compliance.masking_backend = "presidio"
    settings.compliance.presidio_endpoint = "http://127.0.0.1:5001"
    settings.compliance.fpe_mode = "consistent_hash"
    settings.compliance.pseudonymization_key = "k" * 32  # type: ignore[assignment]

    def responder(request):
        if request.url.path.endswith("/supportedentities"):
            return httpx.Response(200, json=["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "IP_ADDRESS"])
        assert request.url.path.endswith("/analyze")
        assert json.loads(request.content)["text"].startswith("张三")
        return httpx.Response(200, json=[{"entity_type": "PERSON", "start": 0, "end": 2, "score": 0.95}])

    gateway = PresidioMaskingGateway(settings, transport=httpx.MockTransport(responder))
    text = "张三的电话是13800138000"
    detected = gateway.detect(text)
    masked, kinds = gateway.mask_text(text)
    assert [item["entity_type"] for item in detected] == kinds
    assert detected[0]["value"] == "张三"
    assert "13800138000" not in masked
    gateway.close()
