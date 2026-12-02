"""#12 组织台账与威胁情报（设计方案 §4.4 #12；归属基线与情报碰撞）。

真实增量采集（§4.6）：经 ``ingestion.sources.s12_cmdb_intel`` 配置端点后，
``poll``/``fetch_batch`` 按 ``source_system`` 走真实 HTTP 连接器：

- ``netbox``：NetBox REST（``/api/dcim/devices/?last_updated__gte=...``，next 分页，
  ``last_updated`` 驱动时间戳游标）；
- ``itsm``：通用 REST 变更工单列表（``updated_field`` 驱动时间戳游标，可配 ``paged=false``）；
- ``epss``：FIRST EPSS 按日期全量快照（``date=YYYY-MM-DD`` 游标）；
- ``taxii``：TAXII 2.1 discovery → collections → objects（``added_after`` 游标，
  STIX 对象 ``modified`` 推进）。

时间戳游标带 ``overlap_seconds`` 重叠窗口（默认 5s），重复记录由下游质量稽核去重。
未配置端点的适配器仍是解析契约（``poll`` 抛配置错误，不伪造数据）。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from campus_aegis.core.errors import AdapterError
from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.ingestion.cursors import Cursor
from campus_aegis.ingestion.http_source import HttpSourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS

#: TAXII 2.1 媒体类型
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"


@ADAPTERS.decorator("s12_cmdb_intel")
class CmdbIntelAdapter(HttpSourceAdapter):
    """REST API / STIX 2.1（NetBox、OpenCTI、MISP、NVD/CNNVD、EPSS、ITSM）。"""

    source_index = 12
    name = "s12_cmdb_intel"
    title = "组织台账与威胁情报"
    protocols = ["REST API", "STIX 2.1", "TAXII"]
    components = ["NetBox", "OpenCTI", "MISP", "NVD", "CNNVD", "FIRST EPSS", "ITSM"]
    core_fields = ["组织树", "房产房间台账", "资产台账(SSOT)", "CVE/EPSS", "IOC", "变更工单"]
    purpose = "归属基线（OWNED_BY/LOCATED_AT）、情报碰撞、台账差分与变更工单关联（M3）"
    design_ref = "§4.4 #12 / §5.1.3 / §5.4"
    default_event_type = EventType.ASSET_UPSERT

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self._system() == "netbox_deletions":
            self.cursor_system = "netbox_deletions"

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        kind = str(raw.get("kind", "ledger")).lower()
        event_type = {
            "ledger": EventType.ASSET_UPSERT,
            "org": EventType.ASSET_UPSERT,
            "space": EventType.ASSET_UPSERT,
            "intel": EventType.PASSIVE_FLOW,
            "cve": EventType.VULNERABILITY_FOUND,
            "epss": EventType.VULNERABILITY_FOUND,
            "change_ticket": EventType.ASSET_UPSERT,
        }.get(kind, EventType.ASSET_UPSERT)
        payload = {
            "kind": kind,
            "source_system": raw.get("source_system"),  # netbox / opencti / itsm
            "asset_id": raw.get("asset_id"),
            "device_uuid": raw.get("device_uuid"),
            "name": raw.get("name"),
            "asset_type": raw.get("type"),
            "criticality": raw.get("criticality"),
            "org_id": raw.get("org_id"),
            "person_id": raw.get("person_id"),
            "space_id": raw.get("space_id"),
            "cve": raw.get("cve"),
            "epss": raw.get("epss"),
            "ioc_type": raw.get("ioc_type"),
            "ioc_value": raw.get("ioc_value"),
            "stix_id": raw.get("stix_id"),
            "change_ticket_id": raw.get("ticket_id"),
            "sync_cursor": raw.get("cursor"),
            "ledger_status": raw.get("ledger_status"),
            "source_change_id": raw.get("source_change_id"),
            "last_updated": raw.get("last_updated"),
        }
        event_key = payload.get("device_uuid") or payload.get("asset_id") or payload.get("ioc_value")
        return [
            self.make_event(
                record,
                event_type=event_type,
                payload={k: v for k, v in payload.items() if v is not None},
                key=str(event_key) if event_key is not None else None,
            )
        ]

    # -- 增量采集（§4.6：真实 HTTP 连接 + 游标） ---------------------------------------
    def _system(self) -> str:
        return str(self.config.get("source_system", "netbox")).lower()

    def _build_client(self):
        if self._system() in {"netbox", "netbox_deletions"}:
            self.config.setdefault("token_scheme", "Token")
        return super()._build_client()

    def fetch_batch(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        system = self._system()
        if system == "netbox":
            return self._fetch_netbox(cursor, limit)
        if system == "netbox_deletions":
            return self._fetch_netbox_deletions(cursor, limit)
        if system == "itsm":
            return self._fetch_itsm(cursor, limit)
        if system == "epss":
            return self._fetch_epss(cursor, limit)
        if system == "nvd":
            return self._fetch_nvd(cursor, limit)
        if system == "taxii":
            return self._fetch_taxii(cursor, limit)
        raise AdapterError(
            f"暂不支持真实接入的台账/情报系统: {system}（已实现 netbox/itsm/epss/taxii；"
            "OpenCTI/MISP/NVD 等保持解析契约，不伪造连接）"
        )

    # -- 通用游标工具 -----------------------------------------------------------------
    def _overlap(self) -> timedelta:
        return timedelta(seconds=float(self.config.get("overlap_seconds", 5)))

    def _timestamp_cursor(self, records: list[dict], field: str, current: Cursor | None) -> Cursor | None:
        """从批内记录的最大时间戳构造下一个时间戳游标；无时间戳字段时不推进。"""

        stamps = []
        for item in records:
            value = item.get(field)
            if isinstance(value, str):
                try:
                    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                except ValueError:
                    continue
                if parsed.tzinfo is None:  # NVD 等接口的时间戳无偏移，语义为 UTC
                    parsed = parsed.replace(tzinfo=timezone.utc)
                stamps.append(parsed)
        if not stamps:
            return current
        newest = max(stamps).astimezone(timezone.utc)  # 游标值统一 UTC，跨机一致
        if current is not None and current.kind == "timestamp":
            try:
                if datetime.fromisoformat(current.value) >= newest:
                    return current
            except ValueError:
                pass
        return Cursor(source=self.name, system=self.cursor_system, kind="timestamp", value=newest.isoformat())

    # -- NetBox -----------------------------------------------------------------------
    def _fetch_netbox(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        path = str(self.config.get("path", "api/dcim/devices/"))
        params: dict = {"limit": min(limit, 200) if limit > 0 else 200, "ordering": "last_updated,id"}
        if cursor is not None:
            since = datetime.fromisoformat(cursor.value) - self._overlap()
            params["last_updated__gte"] = since.isoformat()
        # A timestamp alone cannot checkpoint a truncated window: equal timestamps and
        # the overlap window can otherwise starve the remaining devices indefinitely.
        # For NetBox, limit controls page size; commit only after the whole window.
        maximum = int(self.config.get("max_window_records", 100000))
        if maximum < 1:
            raise AdapterError("NetBox max_window_records 必须为正整数")
        rows = self.paginate(path, params=params, limit=maximum + 1)
        if len(rows) > maximum:
            raise AdapterError("NetBox 增量窗口超过 max_window_records，拒绝截断推进游标")
        records = []
        for row in rows:
            device_type = row.get("device_type") or {}
            site = row.get("site") or {}
            role = row.get("role") or {}
            status = row.get("status")
            primary_ip4 = row.get("primary_ip4")
            custom = row.get("custom_fields") or {}
            records.append({
                "kind": "ledger",
                "source_system": "netbox",
                "asset_id": row.get("id"),
                "device_uuid": custom.get("device_uuid") if isinstance(custom, dict) else None,
                "name": row.get("name"),
                "type": device_type.get("model") if isinstance(device_type, dict) else None,
                "status": status.get("value") if isinstance(status, dict) else status,
                "site": site.get("name") if isinstance(site, dict) else None,
                "role": role.get("name") if isinstance(role, dict) else None,
                "primary_ip4": str(primary_ip4.get("address")) if isinstance(primary_ip4, dict) else None,
                "last_updated": row.get("last_updated"),
                "sync_cursor": row.get("last_updated"),
                "ledger_status": "registered",
            })
        next_cursor = self._timestamp_cursor(records, "last_updated", cursor)
        return records, next_cursor

    # -- ITSM -------------------------------------------------------------------------
    def _fetch_netbox_deletions(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        """Read authoritative delete change records, never infer deletions from absence.

        This stream has its own cursor_system=netbox_deletions. Changelog retention
        and ObjectChange view permission must be configured at the source.
        """
        params = {"action": "delete", "changed_object_type": "dcim.device",
                  "ordering": "time,id", "limit": min(limit, 200) if limit > 0 else 200}
        if cursor is not None:
            params["time_after"] = (datetime.fromisoformat(cursor.value) - self._overlap()).isoformat()
        maximum = int(self.config.get("max_window_records", 100000))
        if maximum < 1:
            raise AdapterError("NetBox max_window_records 必须为正整数")
        rows = self.paginate("api/core/object-changes/", params=params, limit=maximum + 1,
                             require_complete=True)
        if len(rows) > maximum:
            raise AdapterError("NetBox 删除窗口超过 max_window_records")
        records = []
        for row in rows:
            action = row.get("action")
            if isinstance(action, dict):
                action = action.get("value")
            if action != "delete" or row.get("changed_object_type") != "dcim.device":
                raise AdapterError("NetBox 删除日志筛选未生效，拒绝处理")
            if not row.get("changed_object_id") or not row.get("time"):
                raise AdapterError("NetBox 删除日志缺少对象 ID 或时间")
            parsed_time = datetime.fromisoformat(str(row["time"]).replace("Z", "+00:00"))
            if parsed_time.tzinfo is None:
                raise AdapterError("NetBox 删除日志时间必须带时区")
            records.append({"kind": "ledger_deletion", "source_system": "netbox",
                "asset_id": row["changed_object_id"], "source_change_id": row["id"],
                "name": row.get("object_repr"), "ledger_status": "deleted",
                "last_updated": row["time"], "sync_cursor": row["time"]})
        return records, self._timestamp_cursor(records, "last_updated", cursor)

    def _fetch_itsm(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        path = str(self.config.get("path", "api/v1/changes"))
        updated_field = str(self.config.get("updated_field", "updated_at"))
        if self.config.get("paged", True):
            params: dict = {}
            if cursor is not None:
                params[updated_field + "__gte"] = (
                    datetime.fromisoformat(cursor.value) - self._overlap()).isoformat()
            rows = self.paginate(path, params=params, limit=limit)
        else:
            rows = self.request_json("GET", path)
            rows = [r for r in rows if isinstance(r, dict)][: limit if limit > 0 else None]
        records = [{
            "kind": "change_ticket",
            "source_system": "itsm",
            "ticket_id": row.get("id") or row.get("ticket_id"),
            "asset_id": row.get("asset_id") or row.get("device_id"),
            "name": row.get("title") or row.get("summary"),
            "status": row.get("status"),
            "last_updated": row.get(updated_field),
            "sync_cursor": row.get(updated_field),
        } for row in rows]
        next_cursor = self._timestamp_cursor(records, "last_updated", cursor)
        return records, next_cursor

    # -- FIRST EPSS -------------------------------------------------------------------
    def _fetch_epss(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        """EPSS 按日期全量快照（FIRST API）：``date=YYYY-MM-DD``；省略 date 表示最新快照。

        游标记录**实际返回的数据日期**（opaque），同日重拉幂等（游标不推进）。
        """

        path = str(self.config.get("path", "data/v1/epss"))
        date_value = cursor.value if cursor is not None else str(self.config.get("date", "")).strip()
        params = {"date": date_value} if date_value and date_value.lower() != "latest" else None
        data = self.request_json("GET", path, params=params)
        rows = data.get("data") if isinstance(data, dict) else []
        records = []
        for item in rows[: limit if limit > 0 else len(rows)]:
            records.append({
                "kind": "epss",
                "source_system": "epss",
                "cve": item.get("cve"),
                "epss": item.get("epss"),
                "percentile": item.get("percentile"),
                "sync_cursor": item.get("date"),
            })
        response_date = None
        if isinstance(data, dict):
            response_date = data.get("date") or (rows[0].get("date") if rows else None)
        next_cursor = cursor
        if response_date:
            next_cursor = Cursor(source=self.name, system=self.cursor_system, kind="opaque", value=str(response_date))
        return records, next_cursor

    # -- NVD CVE 2.0 API ---------------------------------------------------------------
    def _fetch_nvd(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        """NVD CVE 2.0 API：按 ``lastModStartDate`` 增量拉取，游标为批内最大 ``lastModified``。

        无 API Key 时官方限速较严（约 5 次/30 秒），本连接器默认每次轮询只发 1 个请求；
        可通过配置 ``api_key``（请求头 apiKey）提升配额。``resultsPerPage`` ≤2000。
        """

        path = str(self.config.get("path", "rest/json/cves/2.0"))
        page_size = max(1, min(limit if limit > 0 else 100, 2000))
        # NVD 要求 lastMod 窗口 ≤120 天，且不提供 end 时默认到当前时刻；
        # 因此始终发送有界窗口 [start, now]，start 取游标（含重叠）但不早于 now-120d。
        now = datetime.now(timezone.utc)
        start = (datetime.fromisoformat(cursor.value) - self._overlap()) if cursor is not None else (now - timedelta(days=120))
        floor = now - timedelta(days=120)
        if start < floor:
            start = floor
        params: dict = {
            "resultsPerPage": page_size,
            "lastModStartDate": start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
        }
        data = self.request_json("GET", path, params=params)
        vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else []
        records = []
        for entry in vulnerabilities[:page_size]:
            cve = (entry or {}).get("cve") or {}
            metrics = cve.get("metrics") or {}
            score, severity = None, None
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                items = metrics.get(key) or []
                if items:
                    cvss = (items[0] or {}).get("cvssData") or {}
                    score = cvss.get("baseScore")
                    severity = (items[0] or {}).get("baseSeverity") or cvss.get("baseSeverity")
                    break
            descriptions = cve.get("descriptions") or []
            description = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
            records.append({
                "kind": "cve",
                "source_system": "nvd",
                "cve": cve.get("id"),
                "cvss": score,
                "severity": severity,
                "published": cve.get("published"),
                "last_updated": cve.get("lastModified"),
                "description": (description or "")[:500],
                "sync_cursor": cve.get("lastModified"),
            })
        records = [r for r in records if r["cve"]]
        next_cursor = self._timestamp_cursor(records, "last_updated", cursor)
        return records, next_cursor

    # -- TAXII 2.1 --------------------------------------------------------------------
    def _fetch_taxii(self, cursor: Cursor | None, limit: int) -> tuple[list[dict], Cursor | None]:
        import json as _json

        discovery = self.config.get("discovery_url")
        if not discovery:
            raise AdapterError("taxii 需要配置 discovery_url")
        headers = {"Accept": TAXII_MEDIA_TYPE}
        client = self._get_client()
        timeout = float(self.config.get("timeout_s", 10))

        def _taxii_get(url: str) -> dict:
            response = client.get(url, headers=headers, timeout=timeout)
            if response.status_code != 200:
                raise AdapterError(f"TAXII HTTP {response.status_code}: {response.text[:200]}")
            try:
                return _json.loads(response.content)
            except _json.JSONDecodeError as exc:
                raise AdapterError("TAXII 响应不是合法 JSON") from exc

        discovery_doc = _taxii_get(discovery)
        collections_url = (
            discovery_doc.get("default")
            or discovery_doc.get("collections")
            or (discovery_doc.get("api_roots") or [None])[0]
        )
        if not collections_url:
            raise AdapterError("TAXII discovery 未提供 collections URL")
        collections_doc = _taxii_get(collections_url)
        collections = collections_doc.get("collections", [])
        target_id = self.config.get("collection_id")
        if target_id:
            collection = next((c for c in collections if c.get("id") == target_id), None)
        else:
            collection = collections[0] if collections else None
        if collection is None:
            raise AdapterError("TAXII 未找到目标 collection")
        objects_url = str(collection.get("objects_url") or collection.get("url"))
        params: dict = {}
        if cursor is not None:
            params["added_after"] = cursor.value
        query = "&".join(f"{k}={v}" for k, v in params.items())
        objects_doc = _taxii_get(objects_url + (f"?{query}" if query else ""))
        objects = objects_doc.get("objects", [])
        records = [{
            "kind": "intel",
            "source_system": "taxii",
            "stix_id": obj.get("id"),
            "ioc_type": obj.get("type"),
            "ioc_value": obj.get("name") if isinstance(obj.get("name"), str) else obj.get("value"),
            "last_updated": obj.get("modified"),
            "sync_cursor": obj.get("modified"),
        } for obj in objects[: limit if limit > 0 else len(objects)]]
        next_cursor = self._timestamp_cursor(records, "last_updated", cursor)
        return records, next_cursor
