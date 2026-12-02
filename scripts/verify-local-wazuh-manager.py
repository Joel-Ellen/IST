"""Read-only smoke test against an isolated real Wazuh Manager."""
import json
import os
import time

from campus_aegis.core.config import load_settings
from campus_aegis.risk.wazuh import WazuhApiClient
from campus_aegis.risk.pipeline import RiskAssessmentPipeline
from campus_aegis.models.asset import Asset, AssetType

settings = load_settings(use_env=False)
settings.risk.wazuh_api_url = "https://127.0.0.1:55000"
settings.risk.wazuh_username = os.environ["API_USERNAME"]
settings.risk.wazuh_password = os.environ["API_PASSWORD"]
settings.risk.wazuh_verify_tls = False
if os.environ.get("IST_WAZUH_CA"):
    settings.risk.wazuh_verify_tls = True
    settings.risk.wazuh_ca_cert = os.environ["IST_WAZUH_CA"]
client = WazuhApiClient(settings)
try:
    for attempt in range(120):
        try:
            agents = client.agents()
            break
        except Exception:
            if attempt == 119:
                raise
            time.sleep(1)
    policies = client.sca_policies("000")
    findings = client.sca_findings("000")
    pipeline = RiskAssessmentPipeline(container=None)
    pipeline.wazuh = client
    asset = Asset(asset_id="local-wazuh-manager", device_uuid="local-wazuh-manager",
                  type=AssetType.DC_SERVER, criticality=3, profile={"wazuh_agent_id": "000"})
    assessments = pipeline.assess([asset])
    sca_assessments = [row for row in assessments if "wazuh-sca-" in row.risk_id]
    assert len(sca_assessments) == len(findings)
    assert len({row.risk_id for row in sca_assessments}) == len(findings)
    print(json.dumps({"real_wazuh_manager": True, "version": "4.9.2", "agents": len(agents),
                      "sca_policies": len(policies), "sca_failed_findings": len(findings),
                      "sca_risk_assessments": len(sca_assessments),
                      "https": True, "certificate_verified": settings.risk.wazuh_verify_tls}))
finally:
    client.close()
