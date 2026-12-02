"""Presidio Analyzer adapter with local HMAC pseudonyms and fail-closed validation."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import threading
from urllib.parse import urlsplit

import httpx

from campus_aegis.core.errors import ConfigurationError, MaskingError, ValidationError
from campus_aegis.ingestion.governance.masking_base import MaskingGateway

# The local campus identifiers supplement Analyzer's language/model recognizers.
REMOTE_ENTITIES = {"person_name": "PERSON", "phone": "PHONE_NUMBER", "email": "EMAIL_ADDRESS", "ipv4": "IP_ADDRESS"}
LOCAL_PATTERNS = {
    "phone": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "id_card": re.compile(r"(?<!\d)(?:\d{17}[\dXx]|\d{15})(?!\d)"),
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "student_staff_id": re.compile(r"(?<![A-Za-z0-9-])(?:[A-Za-z]20\d{8}|20\d{9}|20\d{8}|\d{8,10})(?![A-Za-z0-9])"),
    "dorm_room": re.compile(r"[A-Z]?\d{1,3}栋-\d{3,4}室"),
}
SENSITIVE_FIELDS = {"student_id": "student_staff_id", "staff_id": "student_staff_id", "account_8021x": "student_staff_id",
                    "account": "student_staff_id", "studentid": "student_staff_id", "staffid": "student_staff_id",
                    "person_name": "person_name", "full_name": "person_name", "phone": "phone",
                    "phone_number": "phone", "email": "email", "id_card": "id_card", "dorm_room": "dorm_room"}


class PresidioMaskingGateway(MaskingGateway):
    backend = "presidio"

    def __init__(self, settings, *, transport=None):
        config = settings.compliance
        parsed = urlsplit(config.presidio_endpoint)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment):
            raise ConfigurationError("Presidio requires an HTTP(S) service base URL without embedded credentials")
        if config.fpe_mode != "consistent_hash":
            raise ConfigurationError("Presidio supports consistent_hash; AES-FF1 is not implemented")
        if not config.pseudonymization_key or len(config.pseudonymization_key.get_secret_value().encode()) < 32:
            raise ConfigurationError("Presidio requires a pseudonymization key of at least 32 UTF-8 bytes")
        self.key = config.pseudonymization_key.get_secret_value().encode()
        self.key_id = config.pseudonymization_key_id
        self.language = config.presidio_language
        self.threshold = config.presidio_score_threshold
        self.max_chars = config.presidio_max_text_chars
        self.max_response = config.presidio_max_response_bytes
        aliases = {"student_id": "student_staff_id", "staff_id": "student_staff_id"}
        self.entities = {aliases.get(item, item) for item in config.pii_entity_types}
        if not self.entities or self.entities - (set(LOCAL_PATTERNS) | set(REMOTE_ENTITIES)):
            raise ConfigurationError("Presidio entity configuration is empty or unsupported")
        self.remote = sorted({REMOTE_ENTITIES[item] for item in self.entities if item in REMOTE_ENTITIES})
        self.token_pattern = re.compile(r"<(?:" + "|".join(re.escape(item) for item in sorted(self.entities))
                                        + r"):" + re.escape(self.key_id) + r":[0-9a-f]{64}>")
        headers = {"Authorization": f"Bearer {config.presidio_api_token.get_secret_value()}"} if config.presidio_api_token else {}
        self.client = httpx.Client(base_url=config.presidio_endpoint.rstrip("/") + "/", timeout=config.presidio_timeout_s,
                                   follow_redirects=False, trust_env=False, headers=headers, transport=transport)
        self._capabilities_checked = False
        self._lock = threading.Lock()

    def close(self):
        self.client.close()

    def _request(self, method: str, path: str, **kwargs):
        # Stream and bound responses; never log raw text, service bodies or credentials.
        try:
            with self.client.stream(method, path, **kwargs) as response:
                if response.status_code != 200:
                    raise MaskingError("Presidio request failed; original data was not forwarded")
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self.max_response:
                        raise MaskingError("Presidio response exceeds configured limit")
                    chunks.append(chunk)
                return json.loads(b"".join(chunks))
        except (httpx.HTTPError, ValueError, UnicodeError) as exc:
            raise MaskingError("Presidio unavailable or invalid response; original data was not forwarded") from exc

    def _check_capabilities(self):
        with self._lock:
            if self._capabilities_checked:
                return
            supported = self._request("GET", "supportedentities", params={"language": self.language})
            if not isinstance(supported, list) or any(not isinstance(item, str) for item in supported) or set(self.remote) - set(supported):
                raise MaskingError("Presidio does not support required entities for the configured language")
            self._capabilities_checked = True

    def pseudonymize(self, value: str, entity_type: str) -> str:
        entity_type = {"student_id": "student_staff_id", "staff_id": "student_staff_id"}.get(entity_type, entity_type)
        if entity_type not in self.entities:
            raise ValidationError("PII entity is not enabled in the masking policy")
        if self.token_pattern.fullmatch(value):
            return value
        digest = hmac.new(self.key, f"{entity_type}\0{value}".encode(), hashlib.sha256).hexdigest()
        return f"<{entity_type}:{self.key_id}:{digest}>"

    def _prepare_spans(self, text: str) -> tuple[str, list[tuple[int, int, str]]]:
        """计算合并后的 PII 跨度（Analyzer + 本地校园模式；不修改文本）。"""

        if len(text) > self.max_chars:
            raise ValidationError("Text exceeds configured masking limit")
        sanitized = self.token_pattern.sub(lambda match: " " * len(match.group()), text)
        if not sanitized.strip():
            return sanitized, []
        self._check_capabilities()
        spans = []
        if self.remote:
            rows = self._request("POST", "analyze", json={"text": sanitized, "language": self.language,
                "entities": self.remote, "score_threshold": self.threshold, "return_decision_process": False})
            if not isinstance(rows, list):
                raise MaskingError("Presidio returned an invalid findings collection")
            inverse = {value: key for key, value in REMOTE_ENTITIES.items()}
            for row in rows:
                if not isinstance(row, dict):
                    raise MaskingError("Presidio returned an invalid finding")
                start, end, score, kind = (row.get(key) for key in ("start", "end", "score", "entity_type"))
                if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(text)
                        or type(score) not in {float, int} or not math.isfinite(score) or not 0 <= score <= 1
                        or not isinstance(kind, str) or kind not in self.remote):
                    raise MaskingError("Presidio returned invalid offsets, confidence or entity type")
                if score >= self.threshold:
                    spans.append((start, end, inverse[kind]))
        for kind in sorted(self.entities):
            pattern = LOCAL_PATTERNS.get(kind)
            if pattern:
                spans.extend((match.start(), match.end(), kind) for match in pattern.finditer(sanitized))
        # Generic phone recognizers also classify campus identifiers as phone numbers.
        identifiers = [(start, end) for start, end, kind in spans if kind == "student_staff_id"]
        spans = [(start, end, kind) for start, end, kind in spans
                 if kind != "phone" or not any(start <= left and right <= end for left, right in identifiers)]
        # Union overlapping spans so a shorter recognizer never leaves part of a PII value behind.
        merged: list[tuple[int, int, str]] = []
        for start, end, kind in sorted(spans, key=lambda item: (item[0], -item[1], item[2])):
            if merged and start < merged[-1][1]:
                old_start, old_end, old_kind = merged[-1]
                merged[-1] = (old_start, max(end, old_end), old_kind)
            else:
                merged.append((start, end, kind))
        return sanitized, merged

    def detect(self, text: str) -> list[dict]:
        """返回识别到的 PII 跨度（供精度评估；mask_text 与 detect 共用同一识别逻辑）。"""

        _sanitized, merged = self._prepare_spans(text)
        return [{"entity_type": kind, "start": start, "end": end, "value": text[start:end]}
                for start, end, kind in merged]

    def mask_text(self, text: str) -> tuple[str, list[str]]:
        sanitized, merged = self._prepare_spans(text)
        if not merged:
            return text, []
        masked = text
        for start, end, kind in reversed(merged):
            masked = masked[:start] + self.pseudonymize(text[start:end], kind) + masked[end:]
        return masked, [kind for _, _, kind in merged]

    def mask_key(self, key: str) -> tuple[str, list[str]]:
        masked, entities = self.mask_text(key)
        # These exact schema keys are reserved and cannot themselves be person names.
        if key in {"title", "rule_id", "rule", "id", "raw", "raw_excerpt"} and entities == ["person_name"]:
            return key, []
        return masked, entities

    def mask_payload(self, payload):
        hits = 0
        def walk(value):
            nonlocal hits
            if isinstance(value, dict):
                result = {}
                for key, child in value.items():
                    name, found = self.mask_key(key)
                    hits += len(found)
                    if name in result:
                        raise ValidationError("Masking produced ambiguous object keys")
                    kind = SENSITIVE_FIELDS.get(key.lower())
                    if kind in self.entities and isinstance(child, (str, int, float)) and not isinstance(child, bool) and str(child):
                        result[name] = self.pseudonymize(str(child), kind)
                        hits += 1
                    else:
                        result[name] = walk(child)
                return result
            if isinstance(value, list):
                return [walk(child) for child in value]
            if isinstance(value, str):
                masked, found = self.mask_text(value)
                hits += len(found)
                return masked
            return value
        return walk(payload), hits
