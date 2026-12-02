"""#11 主动测绘与漏扫结果（设计方案 §4.4 #11；主动指纹与漏洞证据）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s11_active_scan_results")
class ActiveScanResultAdapter(SourceAdapter):
    """Naabu / Httpx / Nuclei JSON Stream（含 fingerprintx / nerva / ObserverWard）。"""

    source_index = 11
    name = "s11_active_scan_results"
    title = "主动测绘与漏扫结果"
    protocols = ["JSON Stream", "HTTP(S)", "TCP/UDP"]
    components = ["Naabu", "Httpx", "Nuclei", "fingerprintx", "nerva", "ObserverWard", "Nmap"]
    core_fields = ["端口", "响应头", "Favicon Hash", "SSL 证书链", "DOM", "PoC 验证结果", "扫描档位"]
    purpose = "模态三 xprobe 主动指纹、T4 漏洞证据链、测绘覆盖率对账（M17）"
    design_ref = "§4.4 #11 / §5.1.1 模态三 / §5.4"
    default_event_type = EventType.ACTIVE_SCAN_RESULT

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "target_ip": raw.get("host") or raw.get("ip") or raw.get("target_ip"),
            "target_port": raw.get("port"),
            "protocol": raw.get("protocol"),
            "engine": raw.get("engine"),  # naabu / httpx / nuclei / fingerprintx
            "scan_profile": raw.get("scan_profile"),  # L0-L3（§5.2.1）
            "http_status": raw.get("status_code"),
            "http_headers": raw.get("headers"),
            "http_title": raw.get("title"),
            "favicon_hash": raw.get("favicon_hash"),
            "tls_cert_chain": raw.get("tls") or raw.get("cert_chain"),
            "dom_digest": raw.get("dom_digest"),
            "product": raw.get("product"),
            "version": raw.get("version"),
            "cpe": raw.get("cpe"),
            "nuclei_template": raw.get("template-id") or raw.get("template"),
            "nuclei_severity": raw.get("severity"),
            "matched_at": raw.get("matched-at"),
            "task_id": raw.get("task_id"),
        }
        return [
            self.make_event(
                record,
                payload={k: v for k, v in payload.items() if v is not None},
                key=payload.get("target_ip"),
            )
        ]