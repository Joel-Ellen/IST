"""#1 核心/汇聚镜像流量（设计方案 §4.4 #1；模态一 xstat 数据源，§5.1.1）。

P1-1c 真实接入链路：`poll()` 从 ``config["path"]`` 指向的本地 Zeek JSONL 文件
（单文件或目录）主动拉取原始记录，经 `ingestion.file_source` 容错读取（坏行跳过计数），
`parse()` 兼容真实 Zeek JSON 点号字段（``id.orig_h``）与扁平字段（``id_orig_h``）两种写法。
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from campus_aegis.core.errors import AdapterError
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.file_source import JsonFileSource
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s01_mirror_traffic")
class MirrorTrafficAdapter(SourceAdapter):
    """SPAN/ERSPAN + NetFlow/IPFIX：Zeek + Cisco Mercury + nDPI。"""

    source_index = 1
    name = "s01_mirror_traffic"
    title = "核心/汇聚镜像流量"
    protocols = ["SPAN", "ERSPAN", "NetFlow v9", "IPFIX"]
    components = ["Zeek", "Cisco Mercury", "nDPI"]
    core_fields = [
        "五元组",
        "包长序列",
        "流时长",
        "JA4+",
        "TCP 初始窗口与 Option 序列",
    ]
    purpose = "被动多模态指纹（xstat）、加密流量建模、会话实体入图"
    design_ref = "§4.4 #1 / §5.1.1 模态一"
    default_event_type = EventType.PASSIVE_FLOW
    default_topic = EventBusTopic.RAW_INGEST.value

    #: 最近一次 poll() 使用的文件源（暴露 lines_read/bad_lines/files_seen 统计）
    last_file_source: JsonFileSource | None = None

    def poll(self, *, since: datetime | None = None, limit: int = 1000) -> Iterator[RawRecord]:
        """主动拉取本地 Zeek JSONL 文件（§4.4 #1；基类语义见 ingestion/base.py）。

        需配置 ``config["path"]``（单文件或目录，目录递归匹配 ``*.jsonl/*.log/*.json``）。
        ``since`` 暂忽略（离线文件回放不做时间窗过滤）；``limit<=0`` 表示不限。
        """

        path = self.config.get("path")
        if not path:
            raise AdapterError(
                "s01_mirror_traffic.poll 缺少 config['path']：请指定本地 Zeek JSONL 文件或目录，"
                "例如 `aegis ingest file --path datasets/raw/sample-zeek/conn.log.jsonl`"
                "（设计方案 §4.4 #1 镜像流量）",
                detail={"config_keys": sorted(self.config)},
            )
        source = JsonFileSource(path, source=self.name, limit=limit if limit > 0 else 0)
        self.last_file_source = source
        return source.records()

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "ts": raw.get("ts"),
            "uid": raw.get("uid"),
            "src_ip": raw.get("id_orig_h") or raw.get("id.orig_h") or raw.get("src_ip"),
            "src_port": raw.get("id_orig_p") or raw.get("id.orig_p") or raw.get("src_port"),
            "dst_ip": raw.get("id_resp_h") or raw.get("id.resp_h") or raw.get("dst_ip"),
            "dst_port": raw.get("id_resp_p") or raw.get("id.resp_p") or raw.get("dst_port"),
            "protocol": raw.get("proto") or raw.get("protocol") or "tcp",
            "service": raw.get("service"),
            "conn_state": raw.get("conn_state"),
            "ja4": raw.get("ja4") or raw.get("ja4_plus"),
            "duration_s": raw.get("duration"),
            "packet_length_sequence": raw.get("pkt_len_seq") or raw.get("packet_length_sequence"),
            "tcp_init_window": raw.get("tcp_init_window"),
            "tcp_options": raw.get("tcp_options"),
            "bytes_up": raw.get("orig_bytes"),
            "bytes_down": raw.get("resp_bytes"),
            "device_uuid": raw.get("device_uuid"),
            "campus_zone": raw.get("zone"),
        }
        key = payload.get("device_uuid") or payload.get("src_ip")
        return [self.make_event(record, payload=_clean(payload), key=key)]


def _clean(data: dict) -> dict:
    return {k: v for k, v in data.items() if v is not None}
