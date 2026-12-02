"""Syslog 接收器（真实 UDP/TCP socket，§4.4 #1 镜像流量 / #7 入侵检测告警的被动接入）。

真实系统对接点：监听本地 UDP/TCP 端口接收 RFC3164（BSD）与 RFC5424（IETF）报文，
做基础解析（facility/severity/hostname/appname/msg/timestamp/structured data），
把原始报文与解析结果一起封装为 `RawRecord` 交给适配器 `receive()`。**不解析业务语义**
（业务解析由对应适配器的 `parse()` 完成，如 Suricata 告警格式）。

边界与诚实声明：
- 本接收器是真实 socket 实现，可在真实交换机/防火墙/IDS 上对接（回环联调已实测）；
- RFC3164 无年份、时区隐含本地——解析结果中 ``timestamp`` 对 3164 报文是尽力而为，
  入库以 `received_at` 为准；
- TLS syslog（RFC5425）、RELP 与结构化内容完整校验不在本组件范围。
"""

from __future__ import annotations

import contextlib
import re
import socket
import threading
from datetime import datetime
from typing import Any

from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.ingestion.base import RawRecord

logger = get_logger(__name__)

#: RFC5424 头：<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
RFC5424_HEADER = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d{1,2}) (?P<ts>\S+) (?P<host>\S+) "
    r"(?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) (?P<structured>-|\[[^\]]*\]) ?(?P<msg>.*)$",
    re.DOTALL,
)
RFC3164_HEADER = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<tag>[^:\s\[\]]{1,32})"
    r"(?:\[(?P<pid>\d+)\])?:? ?(?P<msg>.*)$",
    re.DOTALL,
)

FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
              "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
              "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7")
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def parse_pri(pri: int) -> dict[str, Any]:
    return {
        "facility": FACILITIES[(pri >> 3) & 0x1F] if (pri >> 3) <= 23 else str(pri >> 3),
        "severity": SEVERITIES[pri & 0x07],
    }


def parse_syslog_message(raw: bytes) -> dict[str, Any]:
    """解析单条 syslog 报文（RFC5424 优先，回退 RFC3164）；失败返回仅含原始文本的字典。"""

    text = raw.decode("utf-8", errors="replace").rstrip("\x00\r\n")
    match = RFC5424_HEADER.match(text)
    if match:
        pri = int(match.group("pri"))
        parsed: dict[str, Any] = {
            "format": "rfc5424",
            "raw": text,
            "message": match.group("msg"),
            "hostname": match.group("host"),
            "app_name": match.group("app"),
            "procid": match.group("procid"),
            "msgid": match.group("msgid"),
            "structured_data": match.group("structured"),
            "version": int(match.group("version")),
            **parse_pri(pri),
        }
        ts = match.group("ts")
        if ts and ts != "-":
            try:
                parsed["timestamp"] = datetime.fromisoformat(ts.replace("Z", "+00:00")).isoformat()
            except ValueError:
                parsed["timestamp_raw"] = ts
        return parsed
    match = RFC3164_HEADER.match(text)
    if match:
        pri = int(match.group("pri"))
        return {
            "format": "rfc3164",
            "raw": text,
            "message": match.group("msg"),
            "hostname": match.group("host"),
            "app_name": match.group("tag"),
            "procid": match.group("pid"),
            "timestamp_raw": match.group("ts"),
            **parse_pri(pri),
        }
    return {"format": "unknown", "raw": text, "message": text}


class SyslogReceiver:
    """UDP/TCP syslog 接收器（后台线程 + 真实 socket，回环可实测）。"""

    def __init__(self, adapter=None, *, host: str = "127.0.0.1", port: int = 0,
                 proto: str = "udp", source: str = "syslog", max_payload: int = 65535) -> None:
        if proto not in {"udp", "tcp"}:
            raise ConfigurationError(f"syslog proto 仅支持 udp/tcp: {proto}")
        self.adapter = adapter
        self.host = host
        self.port = port
        self.proto = proto
        self.source = source
        self.max_payload = max_payload
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._stats = {"received": 0, "parse_failed": 0, "truncated": 0, "connections": 0}

    # -- 生命周期 ---------------------------------------------------------------------
    def start(self) -> SyslogReceiver:
        if self._thread is not None and self._thread.is_alive():
            return self
        kind = socket.SOCK_DGRAM if self.proto == "udp" else socket.SOCK_STREAM
        sock = socket.socket(socket.AF_INET, kind)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        if self.proto == "tcp":
            sock.listen(16)
            sock.settimeout(0.5)
        else:
            sock.settimeout(0.5)
        with self._lock:
            self._socket = sock
            self.port = sock.getsockname()[1]
        self._stopping.clear()
        self._thread = threading.Thread(target=self._run, name="aegis-syslog", daemon=True)
        self._thread.start()
        logger.info("syslog 接收器启动: %s://%s:%d source=%s", self.proto, self.host, self.port, self.source)
        return self

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            sock, self._socket = self._socket, None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()
        if self._thread is not None:
            self._thread.join(timeout=3)

    @property
    def bound_port(self) -> int:
        return self.port

    # -- 接收循环 ---------------------------------------------------------------------
    def _run(self) -> None:
        while not self._stopping.is_set():
            with self._lock:
                sock = self._socket
            if sock is None:
                return
            try:
                if self.proto == "udp":
                    data, _addr = sock.recvfrom(self.max_payload)
                    self._ingest(data)
                else:
                    conn, _addr = sock.accept()
                    try:
                        self._stats["connections"] += 1
                        self._serve_tcp(conn)
                    finally:
                        conn.close()
            except TimeoutError:
                continue
            except OSError:
                if not self._stopping.is_set():
                    logger.exception("syslog socket 错误")
                    self._stopping.wait(1.0)

    def _serve_tcp(self, conn: socket.socket) -> None:
        buffer = b""
        while not self._stopping.is_set():
            try:
                chunk = conn.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            if not chunk:
                break
            buffer += chunk
            # RFC6587：以换行或 NUL 分帧
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                self._ingest(line)
            if len(buffer) > self.max_payload:
                self._stats["truncated"] += 1
                buffer = b""
        if buffer.strip():
            self._ingest(buffer)

    def _ingest(self, data: bytes) -> None:
        if len(data) > self.max_payload:
            self._stats["truncated"] += 1
            return
        self._stats["received"] += 1
        parsed = parse_syslog_message(data)
        if parsed.get("format") == "unknown":
            self._stats["parse_failed"] += 1
        record = RawRecord(source=self.source, payload={"syslog": parsed, "received_at": utcnow().isoformat()})
        if self.adapter is not None:
            try:
                self.adapter.receive(record.payload)
            except Exception:  # noqa: BLE001 - 接收侧异常不得中断 socket 循环
                logger.exception("syslog 适配器 receive 失败 source=%s", self.source)

    def stats(self) -> dict[str, int]:
        return dict(self._stats)
