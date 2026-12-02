import json
import os
import secrets
from pydantic import SecretStr
from campus_aegis.core.config import load_settings
from campus_aegis.ingestion.governance.masking import build_masking_gateway

settings = load_settings(use_env=False)
settings.app.runtime_profile = "production"
settings.compliance.masking_backend = "presidio"
settings.compliance.presidio_endpoint = os.environ.get("IST_PRESIDIO_ENDPOINT", "http://127.0.0.1:3000")
language = os.environ.get("IST_PRESIDIO_LANGUAGE", "en")
entity, original, sensitive = (
    ("person_name", "张三今天在北京参加会议。李明是他的同事。", ("张三", "李明"))
    if language == "zh" else ("email", "Contact test@example.org for information.", ("test@example.org",))
)
settings.compliance.presidio_language = language
settings.compliance.pii_entity_types = [entity]
settings.compliance.pseudonymization_key = SecretStr(secrets.token_hex(32))
gateway = build_masking_gateway(settings)
try:
    masked, hits = gateway.mask_text(original)
    repeat, _ = gateway.mask_text(original)
    assert all(value not in masked for value in sensitive) and entity in hits and repeat == masked
    print(json.dumps({"profile": "production", "language": language, "entity": entity,
                      "detected": True, "stable_pseudonym": True}))
finally:
    gateway.close()
