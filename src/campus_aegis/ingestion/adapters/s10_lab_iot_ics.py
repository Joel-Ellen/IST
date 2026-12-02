"""#10 实验室物联与工控（设计方案 §4.4 #10；科研设施未授权篡改防护）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s10_lab_iot_ics")
class LabIotIcsAdapter(SourceAdapter):
    """Modbus-TCP / BACnet / MQTT / OPC-UA（nDPI 识别）。"""

    source_index = 10
    name = "s10_lab_iot_ics"
    title = "实验室物联与工控"
    protocols = ["Modbus-TCP", "BACnet", "MQTT", "OPC-UA"]
    components = ["nDPI", "modbus-probe"]
    core_fields = ["功能码序列", "寄存器写入事件", "从站地址", "BACnet 对象类型", "MQTT 主题"]
    purpose = "工控/IoT 资产识别（模态二 xfreq 周期频谱）、未授权写入检测"
    design_ref = "§4.4 #10 / §5.1.1 模态二"
    default_event_type = EventType.ICS_EVENT

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "protocol": raw.get("protocol"),
            "device_uuid": raw.get("device_uuid"),
            "src_ip": raw.get("src_ip"),
            "dst_ip": raw.get("dst_ip"),
            "unit_id": raw.get("unit_id") or raw.get("slave_id"),
            "function_code": raw.get("function_code"),
            "function_code_sequence": raw.get("fc_seq"),
            "register_address": raw.get("register"),
            "register_write": raw.get("write", False),
            "register_value": raw.get("value"),
            "bacnet_object": raw.get("bacnet_object"),
            "mqtt_topic": raw.get("topic"),
            "lab_id": raw.get("lab_id"),
        }
        return [
            self.make_event(
                record,
                payload={k: v for k, v in payload.items() if v is not None},
                key=payload.get("device_uuid") or payload.get("dst_ip"),
            )
        ]