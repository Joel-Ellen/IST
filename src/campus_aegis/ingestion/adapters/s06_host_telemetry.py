"""#6 主机安全遥测（设计方案 §4.4 #6；溯源图与漏洞匹配数据源）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s06_host_telemetry")
class HostTelemetryAdapter(SourceAdapter):
    """Wazuh Agent / eBPF / Sysmon / osquery。"""

    source_index = 6
    name = "s06_host_telemetry"
    title = "主机安全遥测"
    protocols = ["Wazuh API", "eBPF", "Sysmon", "osquery"]
    components = ["Wazuh", "osquery", "Sysmon"]
    core_fields = ["execve", "文件/网络/注册表事件", "SCA 基线", "软件 CPE", "PID/PPID"]
    purpose = "溯源图（PROC_EXEC/FILE_WRITE）、被动 CVE 匹配、主机行为基线（L2）"
    design_ref = "§4.4 #6 / §5.4.1 / §5.5.1"
    default_event_type = EventType.PASSIVE_FLOW

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        event_type = {
            "proc_exec": EventType.PASSIVE_FLOW,
            "file_write": EventType.PASSIVE_FLOW,
            "registry": EventType.PASSIVE_FLOW,
            "sca": EventType.ACTIVE_SCAN_RESULT,
            "software": EventType.ACTIVE_SCAN_RESULT,
        }.get(str(raw.get("kind", "")).lower(), EventType.PASSIVE_FLOW)
        payload = {
            "kind": raw.get("kind"),
            "host": raw.get("host") or raw.get("agent_name"),
            "device_uuid": raw.get("device_uuid"),
            "pid": raw.get("pid"),
            "ppid": raw.get("ppid"),
            "cmdline": raw.get("cmdline"),
            "exe": raw.get("exe"),
            "file_path": raw.get("file_path"),
            "registry_key": raw.get("registry_key"),
            "sca_check_id": raw.get("sca_check_id"),
            "sca_result": raw.get("result"),
            "software_cpe": raw.get("cpe"),
            "kernel_version": raw.get("kernel_version"),
        }
        return [
            self.make_event(
                record,
                event_type=event_type,
                payload={k: v for k, v in payload.items() if v is not None},
                key=payload.get("device_uuid") or payload.get("host"),
            )
        ]