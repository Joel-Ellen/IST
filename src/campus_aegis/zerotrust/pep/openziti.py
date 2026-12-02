"""PEP 3：应用/会话层 OpenZiti 零信任隧道即时吊销问题会话（设计方案 §5.8.2）。

真实模式通过 OpenZiti Edge Management API：

1. 显式会话 ID，或按身份名称→身份 ID→API 会话→唯一服务会话查询；
2. ``DELETE /edge/management/v1/sessions/{id}`` 吊销会话；
3. ``verify``：GET 会话返回 404 视为已吊销；
4. 回滚：会话吊销不可逆（需重新认证），明确返回 ``not_implemented`` 并说明原因。

默认使用登录返回的 opaque zt-session；JWT 可显式选择 bearer。多服务会话拒绝任意选择。
OIDC 客户端会话不可通过旧式 sessions 枚举；显式提供 revocation_type
（IDENTITY/API_SESSION/JTI）和 revocation_target 可创建不可撤销的令牌吊销记录。
该记录不等于持续隔离，客户端可能重新认证；控制器验证不声明数据面已阻断。
"""

from __future__ import annotations

import json
import time
from urllib.parse import quote

from campus_aegis.core.logging import get_logger
from campus_aegis.zerotrust.pep.base import PepAction, PepExecutor, PepResult

logger = get_logger(__name__)


class OpenZitiSessionRevoker(PepExecutor):
    name = "openziti_session"
    layer = "application_session"
    design_ref = "§5.8.2 快路径 PEP3 / §5.8.1 SDP"
    default_budget_ms = 500

    def __init__(self, *, stub: bool = True, settings=None) -> None:
        super().__init__(stub=stub, settings=settings)
        if not stub:
            self._require_config("openziti_api_url", "openziti_token")

    def _http(self):
        token = self.config.openziti_token.get_secret_value()
        header = {"Authorization": f"Bearer {token}"} if self.config.openziti_token_type == "bearer" else {"zt-session": token}
        return self._client(headers={**header, "Accept": "application/json"})

    def _base(self) -> str:
        return f"{self.config.openziti_api_url.rstrip('/')}/edge/management/v1"

    def _resolve_session(self, client, action: PepAction) -> tuple[str | None, str | None]:
        explicit = action.params.get("session_id") or action.params.get("target_session")
        if explicit:
            return str(explicit), None
        identity = str(action.params.get("subject") or action.target)
        identities = self._list(client, "identities", "name=" + json.dumps(identity))
        if len(identities) != 1:
            return None, f"身份 {identity} 匹配数量 {len(identities)}，需要唯一身份"
        api_sessions = self._list(client, "api-sessions", "identity=" + json.dumps(identities[0]["id"]))
        sessions = []
        for api_session in api_sessions:
            sessions.extend(self._list(client, "sessions", "apiSession=" + json.dumps(api_session["id"])))
        if not sessions:
            return None, f"未找到身份 {identity} 的旧式会话；OIDC 需显式 revocation_type/revocation_target"
        if len(sessions) != 1:
            return None, f"身份 {identity} 有多个服务会话，请显式指定 session_id"
        session_id = (sessions[0] or {}).get("id")
        return (str(session_id), None) if session_id else (None, "会话响应缺少 id")

    def _list(self, client, resource: str, query: str) -> list[dict]:
        rows = []
        while True:
            response = client.get(f"{self._base()}/{resource}",
                                  params={"limit": 100, "offset": len(rows), "filter": query})
            response.raise_for_status()
            payload = response.json()
            page = payload["data"]
            total = payload["meta"]["pagination"]["totalCount"]
            known = {row["id"] for row in rows}
            ids = [row["id"] for row in page]
            if len(set(ids)) != len(ids) or known.intersection(ids):
                raise ValueError("OpenZiti 分页返回重复身份")
            rows.extend(page)
            if len(rows) == total:
                return rows
            if not page or len(rows) > total:
                raise ValueError("OpenZiti 分页数量不一致")

    # -- 执行 -------------------------------------------------------------------------
    def enforce(self, action: PepAction) -> PepResult:
        started = time.perf_counter()
        if self.stub:
            logger.info("[模拟] OpenZiti 会话吊销 target=%s", action.target)
            return PepResult(
                action_id=action.action_id, pep=self.name, status="simulated",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "subject": action.params.get("subject")},
                rollback_available=False,
            )
        client = self._http()
        try:
            revocation_type = action.params.get("revocation_type")
            if revocation_type:
                if revocation_type not in {"IDENTITY", "API_SESSION", "JTI"}:
                    return self._failed(action, started, "未知 revocation_type")
                revocation_target = action.params.get("revocation_target")
                if not isinstance(revocation_target, str) or not revocation_target:
                    return self._failed(action, started, "OIDC 吊销需要显式 revocation_target ID")
                response = client.post(f"{self._base()}/revocations",
                                       json={"type": revocation_type, "id": revocation_target})
                response.raise_for_status()
                revocation_id = response.json()["data"]["id"]
                action.params["revocation_id"] = revocation_id
                return PepResult(action_id=action.action_id, pep=self.name, status="applied",
                    latency_ms=round((time.perf_counter() - started) * 1000, 3),
                    detail={"target": action.target, "revocation_id": revocation_id,
                            "revocation_type": revocation_type, "revocation_target": revocation_target},
                    rollback_available=False)
            session_id, error = self._resolve_session(client, action)
            if error:
                return self._failed(action, started, error, target=action.target)
            action.params["session_id"] = session_id
            response = client.delete(f"{self._base()}/sessions/{quote(session_id, safe='')}")
            if response.status_code not in {200, 202, 204, 404}:
                return self._failed(action, started, f"吊销会话 HTTP {response.status_code}",
                                    target=action.target)
            return PepResult(
                action_id=action.action_id, pep=self.name, status="applied",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "session_id": session_id,
                        "already_revoked": response.status_code == 404},
                rollback_available=False,
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()

    def rollback(self, action: PepAction) -> PepResult:
        return PepResult(
            action_id=action.action_id, pep=self.name, status="not_implemented",
            detail={"reason": "会话吊销不可逆（需重新认证）", "design_ref": self.design_ref},
        )

    def _failed(self, action: PepAction, started: float, error: str, **detail) -> PepResult:
        result = super()._failed(action, started, error, **detail)
        result.rollback_available = False
        return result

    def verify(self, action: PepAction, *, expect: str = "denied") -> PepResult:
        started = time.perf_counter()
        if self.stub:
            return PepResult(action_id=action.action_id, pep=self.name, status="simulated",
                             detail={"observed": expect, "simulated": True})
        client = self._http()
        try:
            if action.params.get("revocation_type"):
                revocation_id = action.params.get("revocation_id")
                if not revocation_id:
                    return self._failed(action, started, "验证需要 revocation_id")
                response = client.get(f"{self._base()}/revocations/{quote(str(revocation_id), safe='')}")
                response.raise_for_status()
                data = response.json()["data"]
                matches = (data.get("id") == revocation_id
                           and data.get("type") == action.params["revocation_type"])
                return PepResult(action_id=action.action_id, pep=self.name,
                    status="applied" if matches and expect == "denied" else "failed",
                    latency_ms=round((time.perf_counter() - started) * 1000, 3),
                    detail={"revocation_record_present": matches, "revocation_id": revocation_id,
                            "observation_scope": "controller_revocation_record"})
            session_id = action.params.get("session_id") or action.params.get("target_session")
            if not session_id:
                return self._failed(action, started, "验证需要显式 session_id", target=action.target)
            response = client.get(f"{self._base()}/sessions/{quote(str(session_id), safe='')}")
            revoked = response.status_code == 404
            observed = "denied" if revoked else "allowed" if response.status_code == 200 else "unknown"
            return PepResult(
                action_id=action.action_id, pep=self.name,
                status="applied" if observed == expect else "failed",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "session_id": session_id, "revoked": revoked,
                        "observed": observed, "observation_scope": "controller_session"},
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()
