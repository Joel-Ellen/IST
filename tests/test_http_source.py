"""HTTP 采集基类：真实回环 HTTP 服务器（threading.HTTPServer，真实 TCP）验证重试/限流/认证/分页。"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from campus_aegis.core.errors import AdapterError
from campus_aegis.ingestion.http_source import HttpSourceAdapter


class WireServer:
    """可编程回环 HTTP 服务器（真实 TCP）；handler 函数签名 (method, path, params, body) -> (status, payload)。"""

    def __init__(self, handler):
        self._handler = handler

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self._route("GET")

            def log_message(self, *args):  # 静默访问日志
                pass

            def _route(self, method):
                from urllib.parse import parse_qs, urlparse

                parsed = urlparse(self.path)
                status, payload = self.server.wire(method, parsed.path, parse_qs(parsed.query), b"")
                body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.wire = handler  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> WireServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class Probe(HttpSourceAdapter):
    name = "probe"
    cursor_system = "probe"

    def parse(self, record):  # 本测试不关注解析，返回空列表即可
        return []


def make_adapter(base_url: str, **config):
    return Probe(config={"base_url": base_url, **config})


def test_request_json_and_retry_on_500(tmp_path):
    attempts = []

    def wire(method, path, params, body):
        attempts.append(path)
        if len(attempts) == 1:
            return 500, {"error": "boom"}
        return 200, {"ok": True}

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, max_retries=2, min_interval_s=0)
        assert adapter.request_json("GET", "api/x") == {"ok": True}
        assert len(attempts) == 2 and adapter.stats()["retries"] == 1
    finally:
        server.stop()


def test_4xx_does_not_retry():
    attempts = []

    def wire(method, path, params, body):
        attempts.append(path)
        return 404, {"error": "missing"}

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, max_retries=3, min_interval_s=0)
        with pytest.raises(AdapterError, match="404"):
            adapter.request_json("GET", "api/x")
        assert len(attempts) == 1
    finally:
        server.stop()


def test_retries_exhausted_raises():
    attempts = []

    def wire(method, path, params, body):
        attempts.append(1)
        return 503, {"error": "unavailable"}

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, max_retries=2, min_interval_s=0)
        with pytest.raises(AdapterError, match="503"):
            adapter.request_json("GET", "api/x")
        assert len(attempts) == 3 and adapter.stats()["retries"] == 2
    finally:
        server.stop()


def test_rate_limit_rejects_without_queueing():
    seen = []

    def wire(method, path, params, body):
        seen.append(time.monotonic())
        return 200, []

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, min_interval_s=0.3, max_retries=0)
        adapter.request_json("GET", "api/a")
        with pytest.raises(AdapterError, match="限流"):
            adapter.request_json("GET", "api/b")
        assert len(seen) == 1 and adapter.stats()["rate_limited"] == 1
    finally:
        server.stop()


def test_bearer_token_sent():
    seen: dict[str, str | None] = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen["auth"] = self.headers.get("Authorization")
            body = b"[]"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # 静默访问日志
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address
        Probe(config={"base_url": f"http://{host}:{port}", "token": "s3cret-token", "min_interval_s": 0}).request_json(
            "GET", "api/x"
        )
        assert seen.get("auth") == "Bearer s3cret-token"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_pagination_follows_next_link_until_limit():
    state = {"page": 0}

    def wire(method, path, params, body):
        state["page"] += 1
        if state["page"] == 1:
            return 200, {"results": [{"id": 1}, {"id": 2}], "next": "/api/x?page=2"}
        return 200, {"results": [{"id": 3}, {"id": 4}], "next": None}

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, min_interval_s=0)
        rows = adapter.paginate("api/x", limit=3)
        assert [r["id"] for r in rows] == [1, 2, 3]
        assert adapter.stats()["pages"] == 2
    finally:
        server.stop()


def test_pagination_rejects_foreign_origin_before_forwarding_credentials():
    foreign_calls = []

    def foreign_wire(method, path, params, body):
        foreign_calls.append(path)
        return 200, {"results": [], "next": None}

    foreign = WireServer(foreign_wire).start()
    server = WireServer(lambda *args: (200, {"results": [{"id": 1}],
                                             "next": foreign.url + "/api/x"})).start()
    adapter = make_adapter(server.url, token="private-test-token")
    try:
        with pytest.raises(AdapterError, match="同源"):
            adapter.paginate("api/x")
        assert foreign_calls == []
    finally:
        adapter.close()
        server.stop()
        foreign.stop()


def test_plain_list_single_page():
    def wire(method, path, params, body):
        return 200, [{"id": 1}]

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, min_interval_s=0)
        assert adapter.paginate("api/x") == [{"id": 1}]
    finally:
        server.stop()


def test_missing_base_url_is_configuration_error():
    with pytest.raises(Exception) as exc:
        Probe(config={}).request_json("GET", "api/x")
    assert "base_url" in str(exc.value)


def test_close_idempotent(tmp_path):
    adapter = make_adapter("http://127.0.0.1:1")
    adapter.close()
    adapter.close()  # 幂等不抛
