"""#8 视频监控专网（设计方案 §4.4 #8；摄像头劫持/跳板检测）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s08_video_surveillance")
class VideoSurveillanceAdapter(SourceAdapter):
    """ONVIF / RTSP / GB/T 28181 信令探针。"""

    source_index = 8
    name = "s08_video_surveillance"
    title = "视频监控专网"
    protocols = ["ONVIF", "RTSP", "GB/T 28181"]
    components = ["onvif-probe", "gb28181-sip-parser"]
    core_fields = ["型号/固件", "拉流源 IP", "PTZ 指令", "断流告警", "通道号"]
    purpose = "摄像头资产识别（模态三 xprobe）、劫持/跳板检测、物理域跨域互验"
    design_ref = "§4.4 #8 / §5.5.4"
    default_event_type = EventType.PASSIVE_FLOW

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "device_uuid": raw.get("device_uuid"),
            "camera_ip": raw.get("camera_ip") or raw.get("src_ip"),
            "stream_client_ip": raw.get("stream_client_ip"),
            "model": raw.get("model"),
            "firmware": raw.get("firmware"),
            "vendor": raw.get("vendor"),
            "channel": raw.get("channel"),
            "ptz_command": raw.get("ptz_command"),
            "stream_lost": raw.get("stream_lost", False),
            "gb28181_device_id": raw.get("gb_device_id"),
            "room_id": raw.get("room_id"),
        }
        return [
            self.make_event(record, payload={k: v for k, v in payload.items() if v is not None}, key=payload.get("camera_ip"))
        ]