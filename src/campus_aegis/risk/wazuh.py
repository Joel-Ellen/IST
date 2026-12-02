"""Wazuh 管理器 API 真实客户端（设计方案 §5.4.1 被动来源：SCA 配置基线 / 漏洞库）。

契约（Wazuh 4.x API）：
- ``POST /security/user/authenticate?raw=true``：HTTP Basic → JWT（raw 模式返回纯文本）；
- 后续请求 ``Authorization: Bearer <jwt>``；令牌过期时 **刷新一次** 后重放；
- ``GET /agents``、``GET /sca/{agent_id}``、``GET /sca/{agent_id}/checks/{policy_id}``、
  ``GET /vulnerability/{agent_id}``（旧版 Manager，4.8 起移除）、``GET /manager/logs``。

边界：字段名随 Wazuh 版本略有差异，本客户端只做**宽容读取**（缺字段不崩溃），
未在真实 Wazuh 集群验收；网络失败抛 ``AdapterError``，由风险管道降级（不阻断主流程）。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from campus_aegis.core.errors import AdapterError, ConfigurationError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)

#: SCA 严重度 → CVSS 近似（仅用于风险排序，不冒充真实 CVSS）
SCA_SEVERITY_CVSS = {"critical": 9.0, "high": 8.0, "medium": 5.5, "low": 2.0}


class WazuhApiClient:
    """Wazuh 管理器 REST 客户端（惰性 httpx；默认不信任环境代理）。"""

    def __init__(self, settings) -> None:
        cfg = settings.risk
        if not cfg.wazuh_api_url:
            raise ConfigurationError("Wazuh 接入需要 risk.wazuh_api_url")
        if not cfg.wazuh_username or not cfg.wazuh_password:
            raise ConfigurationError("Wazuh 接入需要 risk.wazuh_username 与 risk.wazuh_password")
        self.base_url = cfg.wazuh_api_url.rstrip("/")
        self.username = cfg.wazuh_username
        self.password = cfg.wazuh_password.get_secret_value()
        self.verify = cfg.wazuh_ca_cert or cfg.wazuh_verify_tls
        self.timeout_s = cfg.wazuh_timeout_s
        self.indexer_url = cfg.wazuh_indexer_url
        self.indexer_username = cfg.wazuh_indexer_username
        self.indexer_password = cfg.wazuh_indexer_password
        if self.indexer_url and (not self.indexer_username or not self.indexer_password):
            raise ConfigurationError("Wazuh Indexer requires separate username and password")
        self._token: str | None = None
        self._client = None

    # -- 连接与认证 -------------------------------------------------------------------
    def _http(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(timeout=self.timeout_s, verify=self.verify, trust_env=False)
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def authenticate(self) -> str:
        try:
            response = self._http().post(
                f"{self.base_url}/security/user/authenticate",
                params={"raw": "true"},
                auth=(self.username, self.password),
            )
        except Exception as exc:  # noqa: BLE001
            raise AdapterError(f"Wazuh 认证失败（{type(exc).__name__}: {exc}）") from exc
        if response.status_code != 200:
            raise AdapterError(f"Wazuh 认证 HTTP {response.status_code}")
        text = response.text.strip()
        if text.startswith("{"):
            try:
                self._token = str(response.json()["data"]["token"])
            except (ValueError, KeyError, TypeError) as exc:
                raise AdapterError("Wazuh 认证响应缺少 token") from exc
        else:
            self._token = text
        if not self._token:
            raise AdapterError("Wazuh 认证返回空 token")
        return self._token

    def _get(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._token is None:
            self.authenticate()
        for attempt in range(2):
            try:
                response = self._http().get(
                    f"{self.base_url}{path}", params=params,
                    headers={"Authorization": f"Bearer {self._token}"},
                )
            except Exception as exc:  # noqa: BLE001
                raise AdapterError(f"Wazuh 请求失败（{type(exc).__name__}: {exc}）") from exc
            if response.status_code == 401 and attempt == 0:
                self.authenticate()
                continue
            if response.status_code != 200:
                raise AdapterError(f"Wazuh HTTP {response.status_code}: {response.text[:200]}")
            try:
                payload = response.json()
            except ValueError as exc:
                raise AdapterError("Wazuh 响应不是合法 JSON") from exc
            if not isinstance(payload, dict):
                raise AdapterError("Wazuh 响应结构非法")
            return payload
        raise AdapterError("Wazuh 认证后仍被拒绝（401）")

    # -- 查询 -------------------------------------------------------------------------
    def agents(self, *, limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        payload = self._get("/agents", params={"limit": limit, "offset": offset,
                                               "select": "id,name,ip,status,version,os.name"})
        return list((payload.get("data") or {}).get("affected_items") or [])

    def sca_policies(self, agent_id: str) -> list[dict[str, Any]]:
        return self._sca_pages(f"/sca/{agent_id}", limit=500, sort="+policy_id")

    def sca_checks(self, agent_id: str, policy_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        return self._sca_pages(f"/sca/{agent_id}/checks/{policy_id}", limit=limit, sort="+id")

    def _sca_pages(self, path: str, *, limit: int, sort: str) -> list[dict[str, Any]]:
        if not 1 <= limit <= 100000:
            raise ConfigurationError("Wazuh SCA page size must be between 1 and 100000")
        checks = []
        seen = set()
        identity_field = sort.lstrip("+")
        offset = 0
        total = None
        while total is None or offset < total:
            payload = self._get(path, params={"limit": limit, "offset": offset, "sort": sort})
            data = payload.get("data") or {}
            items = data.get("affected_items") or []
            reported_total = data.get("total_affected_items")
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise AdapterError("Wazuh SCA returned invalid checks")
            if reported_total is None:
                if offset or len(items) >= limit:
                    raise AdapterError("Wazuh SCA pagination requires total_affected_items")
                return items
            if type(reported_total) is not int or reported_total < 0:
                raise AdapterError("Wazuh SCA returned invalid total")
            if total is not None and total != reported_total:
                raise AdapterError("Wazuh SCA changed during pagination; retry synchronization")
            total = reported_total
            if (not items and offset < total) or offset + len(items) > total:
                raise AdapterError("Wazuh SCA pagination ended inconsistently")
            for item in items:
                identity = item.get(identity_field)
                if not isinstance(identity, (str, int)) or isinstance(identity, bool):
                    raise AdapterError("Wazuh SCA item lacks a valid identity")
                key = str(identity)
                if key in seen:
                    raise AdapterError("Wazuh SCA repeated an item during pagination; retry synchronization")
                seen.add(key)
            checks.extend(items)
            offset += len(items)
        return checks

    def sca_findings(self, agent_id: str) -> list[dict[str, Any]]:
        """Fetch every policy's checks and preserve policy identity on findings."""
        findings = []
        for policy in self.sca_policies(agent_id):
            policy_id = policy.get("policy_id")
            if not isinstance(policy_id, str) or not policy_id:
                raise AdapterError("Wazuh SCA policy lacks policy_id")
            for finding in self.sca_failed_findings(agent_id, self.sca_checks(agent_id, policy_id)):
                findings.append({**finding, "policy_id": policy_id})
        return findings

    def vulnerabilities(self, agent_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        """旧版 Manager 漏洞接口；4.8 起应使用独立 Indexer 查询。"""

        if self.indexer_url:
            return self._indexer_vulnerabilities(agent_id, limit)
        try:
            payload = self._get(f"/vulnerability/{agent_id}", params={"limit": limit})
        except AdapterError as exc:
            if "HTTP 404" in str(exc):
                raise AdapterError("Wazuh Manager 漏洞接口不可用（4.8 起已移除；需配置 Indexer 漏洞查询）") from exc
            raise
        return list((payload.get("data") or {}).get("affected_items") or [])

    def _indexer_vulnerabilities(self, agent_id: str, limit: int) -> list[dict[str, Any]]:
        if not 1 <= limit <= 10000:
            raise ConfigurationError("Wazuh Indexer limit must be between 1 and 10000")
        scroll_id = None
        auth = (self.indexer_username, self.indexer_password.get_secret_value())
        try:
            response = self._http().post(
                self.indexer_url.rstrip("/") + "/wazuh-states-vulnerabilities-*/_search",
                auth=auth, params={"scroll": "1m"},
                json={"size": limit, "track_total_hits": True,
                      "sort": ["_doc"],
                      "query": {"term": {"agent.id": agent_id}}},
            )
            if response.status_code != 200:
                raise AdapterError(f"Wazuh Indexer HTTP {response.status_code}")
            payload = response.json()
            scroll_id = payload.get("_scroll_id")
            if payload.get("timed_out") or payload.get("_shards", {}).get("failed", 0):
                raise AdapterError("Wazuh Indexer returned partial results")
            hits = payload["hits"]["hits"]
            total = payload["hits"]["total"]
            if isinstance(total, dict):
                if total.get("relation") != "eq":
                    raise AdapterError("Wazuh Indexer returned an inexact total")
                total = total["value"]
            if type(total) is not int or total < 0 or not isinstance(hits, list) or len(hits) > total:
                raise AdapterError("Wazuh Indexer returned invalid result counts")
            if total > len(hits):
                if not scroll_id:
                    raise AdapterError("Wazuh Indexer result exceeds limit without scroll context")
                hits = list(hits)
                while len(hits) < total:
                    response = self._http().post(
                        self.indexer_url.rstrip("/") + "/_search/scroll", auth=auth,
                        json={"scroll": "1m", "scroll_id": scroll_id},
                    )
                    if response.status_code != 200:
                        raise AdapterError(f"Wazuh Indexer scroll HTTP {response.status_code}")
                    page = response.json()
                    scroll_id = page.get("_scroll_id", scroll_id)
                    if page.get("timed_out") or page.get("_shards", {}).get("failed", 0):
                        raise AdapterError("Wazuh Indexer returned partial scroll results")
                    batch = page["hits"]["hits"]
                    if not isinstance(batch, list) or not batch or len(hits) + len(batch) > total:
                        raise AdapterError("Wazuh Indexer scroll ended inconsistently")
                    hits.extend(batch)
            rows = []
            for hit in hits:
                source = hit["_source"]
                vulnerability = source["vulnerability"]
                package = source.get("package", {})
                rows.append({"cve": vulnerability["id"], "severity": vulnerability.get("severity"),
                             "cvss": vulnerability.get("score", {}).get("base"),
                             "title": vulnerability.get("description"), "package_name": package.get("name"),
                             "package_version": package.get("version")})
            return rows
        except AdapterError:
            raise
        except Exception as exc:
            raise AdapterError("Wazuh Indexer request or response failed") from exc
        finally:
            if scroll_id:
                try:
                    self._http().request("DELETE", self.indexer_url.rstrip("/") + "/_search/scroll",
                                         auth=auth, json={"scroll_id": [scroll_id]})
                except Exception:
                    logger.warning("Wazuh Indexer scroll cleanup failed; context expires after one minute")

    def manager_logs(self, *, limit: int = 200, level: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if level:
            params["level"] = level
        payload = self._get("/manager/logs", params=params)
        return list((payload.get("data") or {}).get("affected_items") or [])

    # -- 风险转换 ---------------------------------------------------------------------
    @staticmethod
    def sca_failed_findings(agent_id: str, checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """SCA 失败项 → 风险发现（配置基线，非 CVE）。"""

        findings: list[dict[str, Any]] = []
        for check in checks:
            if str(check.get("result", "")).lower() not in {"failed", "fail"}:
                continue
            severity = str(check.get("severity") or "medium").lower()
            findings.append({
                "type": "config_baseline",
                "agent_id": agent_id,
                "check_id": str(check["id"] if check.get("id") is not None else check.get("check_id", "")),
                "title": check.get("title") or check.get("description"),
                "severity": severity,
                "cvss_base": SCA_SEVERITY_CVSS.get(severity, 5.5),
                "rationale": check.get("rationale"),
                "remediation": check.get("remediation"),
                "source": "wazuh_sca",
            })
        return findings

    @staticmethod
    def vulnerability_entities(agent_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Wazuh 漏洞条目 → 平台漏洞字段（宽容读取不同版本字段名）。"""

        results: list[dict[str, Any]] = []
        seen = set()
        for item in items:
            cve = item.get("cve") or item.get("CVE") or item.get("name")
            if not cve:
                continue
            severity = str(item.get("severity") or "").lower()
            cvss = item.get("cvss2_score") or item.get("cvss3_score") or item.get("cvss")
            try:
                cvss_value = float(cvss) if cvss not in (None, "") else SCA_SEVERITY_CVSS.get(severity, 5.5)
            except (TypeError, ValueError):
                cvss_value = SCA_SEVERITY_CVSS.get(severity, 5.5)
            identity = [agent_id, str(cve), item.get("package_name") or item.get("package"),
                        item.get("package_version") or item.get("version")]
            digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]
            if digest in seen:
                continue
            seen.add(digest)
            results.append({
                "vuln_id": f"wazuh-{agent_id}-{cve}-{digest}",
                "cve": str(cve),
                "title": item.get("title") or item.get("package_name"),
                "cvss_base": cvss_value,
                "severity": severity or None,
                "package": item.get("package_name") or item.get("package"),
                "version": item.get("package_version") or item.get("version"),
                "agent_id": agent_id,
                "source": "wazuh_vulnerability",
            })
        return results


def wazuh_enabled(settings) -> bool:
    return bool(settings.risk.wazuh_api_url)
