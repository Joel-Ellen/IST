"""真实 HTTP 采集基类（设计方案 §4.6：REST 类数据源的连接、重连、限流、认证）。

基于 ``httpx`` 同步客户端，语义：
- **重试退避**：连接错误与 429/5xx 指数退避重试（``max_retries``，上限 3 次后转熔断失败）；
  4xx（429 除外）不重试——客户端错误重试无意义；
- **限流**：请求最小间隔（``min_interval_s``，线程安全），超过立即失败不排队；
- **认证**：Bearer token 或 Basic（user/password），凭据来自配置（Secret 注入），
  TLS 校验可配置 ``verify`` 与自定义 ``ca_cert``；
- **超时**：连接/读写超时统一 ``timeout_s``；
- 所有失败抛 `AdapterError`（http 502 语义），由基类熔断器与轮询编排处理。

配置键（``adapter.config``，经 ``ingestion.sources.<name>`` 注入）：
``base_url``（必填）、``path``、``token``、``username``/``password``、``verify``、
``ca_cert``、``timeout_s``、``max_retries``、``min_interval_s``、``params``（附加查询参数）、
``headers``（附加请求头）。
"""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from campus_aegis.core.errors import AdapterError, ConfigurationError
from campus_aegis.core.logging import get_logger
from campus_aegis.ingestion.base import SourceAdapter

logger = get_logger(__name__)

#: 429 以外的 4xx 不重试
_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}


class HttpSourceAdapter(SourceAdapter):
    """HTTP 类南向数据源的真实客户端基类（§4.4 #12 REST/TAXII、#6 主机遥测等）。"""

    supports_polling = True

    def __init__(self, *, enabled: bool = True, config: dict[str, Any] | None = None, **kwargs: Any) -> None:
        super().__init__(enabled=enabled, config=config, **kwargs)
        self._client = None
        self._client_lock = threading.Lock()
        self._last_request_at = 0.0
        self._rate_lock = threading.Lock()
        self._stats: dict[str, int] = {"requests": 0, "retries": 0, "rate_limited": 0, "pages": 0}

    # -- 配置与客户端 ------------------------------------------------------------------
    @property
    def base_url(self) -> str:
        base = self.config.get("base_url")
        if not base or not isinstance(base, str):
            raise ConfigurationError(f"{self.name} 需要配置 base_url（ingestion.sources.{self.name}）")
        return base.rstrip("/")

    def _build_client(self):
        import httpx

        verify: Any = self.config.get("verify", True)
        if isinstance(verify, str):
            verify = verify.lower() in {"1", "true", "yes"}
        timeout = float(self.config.get("timeout_s", 10))
        headers = dict(self.config.get("headers") or {})
        if self.config.get("token"):
            scheme = str(self.config.get("token_scheme", "Bearer"))
            headers.setdefault("Authorization", f"{scheme} {self.config['token']}")
        # 非 Bearer 类 API Key（如 NVD 的 apiKey 请求头）：显式配置头名，密钥经 env 注入
        if self.config.get("api_key") and self.config.get("api_key_header"):
            headers.setdefault(str(self.config["api_key_header"]), str(self.config["api_key"]))
        auth = None
        if self.config.get("username"):
            auth = (str(self.config["username"]), str(self.config.get("password", "")))
        kwargs: dict[str, Any] = {
            "timeout": timeout,
            "verify": verify,
            "headers": headers,
            # 安全平台默认不信任环境/系统代理（httpx 在 Windows 会读注册表系统代理）：
            # 内网采集端点被系统代理拦截会得到 502/重定向，且凭据不得经隐式代理外泄。
            # 需要代理的部署显式配置 proxy / no_proxy。
            "trust_env": False,
        }
        if auth is not None:
            kwargs["auth"] = auth
        ca = self.config.get("ca_cert")
        if ca:
            kwargs["verify"] = str(ca)
        if self.config.get("proxy"):
            kwargs["proxy"] = str(self.config["proxy"])
        return httpx.Client(**kwargs)

    def _get_client(self):
        if self._client is None:
            with self._client_lock:
                if self._client is None:
                    self._client = self._build_client()
        return self._client

    def close(self) -> None:
        with self._client_lock:
            client, self._client = self._client, None
        if client is not None:
            client.close()

    # -- 限流与请求 --------------------------------------------------------------------
    def _throttle(self) -> None:
        interval = float(self.config.get("min_interval_s", 0.0))
        if interval <= 0:
            return
        with self._rate_lock:
            elapsed = time.monotonic() - self._last_request_at
            if elapsed < interval:
                self._stats["rate_limited"] += 1
                raise AdapterError(
                    f"{self.name} 请求间隔小于限流窗口 {interval:.3f}s（已拒绝，不排队）"
                )
            self._last_request_at = time.monotonic()

    def request_json(self, method: str, path: str, *, params: dict[str, Any] | None = None, max_retries: int | None = None) -> Any:
        """单次 JSON 请求（带重试退避与限流）；非 2xx/3xx 或 JSON 解析失败抛 `AdapterError`。"""

        retries = self.config.get("max_retries", 3) if max_retries is None else max_retries
        client = self._get_client()
        url = urljoin(self.base_url + "/", path)
        target, origin = urlsplit(url), urlsplit(self.base_url)
        if (target.scheme, target.hostname, target.port) != (origin.scheme, origin.hostname, origin.port):
            raise AdapterError(f"{self.name} 分页链接必须与配置端点同源")
        merged_params = {**dict(self.config.get("params") or {}), **(params or {})}
        # httpx 在 params={} 时会丢弃 URL 中自带的查询串（next 链接场景），空字典必须归一为 None
        if not merged_params:
            merged_params = None
        last_error: Exception | None = None
        for attempt in range(int(retries) + 1):
            self._throttle()
            self._stats["requests"] += 1
            try:
                response = client.request(method, url, params=merged_params)
                if response.status_code in (200, 201, 206, 301, 302):
                    return response.json()
                if response.status_code in _RETRYABLE_STATUS and attempt < retries:
                    last_error = AdapterError(f"{self.name} HTTP {response.status_code}（重试 {attempt + 1}/{retries}）")
                else:
                    raise AdapterError(
                        f"{self.name} HTTP {response.status_code} {response.text[:200]}"
                    )
            except AdapterError:
                raise
            except Exception as exc:  # 连接错误 / 超时 / JSON 解析失败
                if attempt >= retries:
                    raise AdapterError(f"{self.name} HTTP 请求失败（{type(exc).__name__}: {exc}）") from exc
                last_error = exc
            if attempt < retries:
                self._stats["retries"] += 1
                delay = min(2.0 ** attempt, 8.0)
                logger.warning("HTTP 重试等待 %.1fs: %s %s (%s)", delay, method, path, last_error)
                time.sleep(delay)
        raise AdapterError(f"{self.name} HTTP 请求在 {retries} 次重试后仍失败") from last_error

    def paginate(self, path: str, *, params: dict[str, Any] | None = None, limit: int = 1000,
                 require_complete: bool = False) -> list[dict[str, Any]]:
        """分页拉取（DRF/NetBox 风格 ``{results, next}`` 或纯列表），返回合并后的记录列表。

        分页只支持 ``next`` 链接风格（NetBox/DRF 标准）：无 ``next`` 即视为最后一页，
        不做 page/offset 猜测翻页（避免服务端忽略参数导致的死循环）。单页即达到
        ``limit`` 提前停止；``limit<=0`` 表示不设上限（慎用）。
        """

        collected: list[dict[str, Any]] = []
        next_url: str | None = None
        expected = None
        seen_links = set()
        while True:
            if next_url in seen_links:
                raise AdapterError(f"{self.name} 分页链接循环")
            seen_links.add(next_url)
            self._stats["pages"] += 1
            data = self.request_json("GET", next_url or path, params=None if next_url else params)
            if isinstance(data, dict) and "results" in data:
                rows = data.get("results") or []
                next_link = data.get("next")
                next_url = next_link if isinstance(next_link, str) and next_link else None
                if require_complete:
                    total = data.get("count")
                    if type(total) is not int or total < 0 or (expected is not None and expected != total):
                        raise AdapterError(f"{self.name} 分页总数缺失或变化")
                    expected = total
            elif isinstance(data, list):
                rows = data
                next_url = None
            else:
                raise AdapterError(f"{self.name} 分页响应格式非法: 期望 {{\"results\": [...], \"next\": ...}} 或列表")
            if not rows:
                break
            collected.extend(rows)
            if 0 < limit <= len(collected):
                collected = collected[:limit]
                break
            if next_url is None:
                break
        if require_complete:
            ids = [row.get("id") for row in collected]
            if len(collected) != expected or None in ids or len(set(ids)) != len(ids):
                raise AdapterError(f"{self.name} 分页记录不完整或 ID 重复，拒绝推进游标")
        return collected

    def stats(self) -> dict[str, int]:
        return dict(self._stats)
