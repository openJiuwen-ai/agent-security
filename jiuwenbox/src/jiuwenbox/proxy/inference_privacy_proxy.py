"""HTTP-aware inference privacy proxy with path-based routing.

Supports multiple target endpoints through path prefix routing:
- POST http://127.0.0.1:8080/openai/v1/chat/completions
  -> forwards to https://api.openai.com/v1/chat/completions
  -> injects API key for openai route

Features:
- Path-based routing to multiple targets
- API key injection via Authorization header
- Request/response logging
- HTTPS target support
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import re
import ssl
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlparse, urlsplit

from jiuwenbox.logging_config import configure_logging

configure_logging()
logger = logging.getLogger(__name__)


PLACEHOLDER = "<placeholder>"
HEADER_READ_TIMEOUT_SECONDS = 10.0


def _prefix_matches_path(prefix: str, path: str) -> bool:
    """Whether ``path`` falls under ``prefix`` on a segment boundary.

    ``/api`` matches ``/api`` and ``/api/chat`` but *not* ``/api-v2/chat``.
    """
    if not prefix:
        return True
    if path == prefix:
        return True
    return path.startswith(prefix + "/")


@dataclass
class ProxyRoute:
    path_prefix: str
    target_endpoint: str
    api_key: str = field(default="", repr=False)
    api_key_file: str = ""
    skip_cert_verify: bool = False
    basic_username: str = ""
    basic_password: str = field(default="", repr=False)
    basic_password_file: str = ""
    _target_host: str = ""
    _target_port: int = 0
    _use_tls: bool = False
    _target_base_path: str = ""

    def __post_init__(self):
        (
            self._target_host,
            self._target_port,
            self._use_tls,
            self._target_base_path,
        ) = self._parse_endpoint(self.target_endpoint)
        if not self.path_prefix.startswith("/"):
            self.path_prefix = "/" + self.path_prefix
        self.path_prefix = self.path_prefix.rstrip("/")

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int, bool, str]:
        """Parse endpoint URL to extract host, port, TLS, and base path."""
        endpoint = endpoint.strip()
        
        if endpoint.startswith("http://") or endpoint.startswith("https://"):
            parsed = urlparse(endpoint)
            host = parsed.hostname or "localhost"
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            use_tls = parsed.scheme == "https"
            base_path = parsed.path.rstrip("/") or ""
            return host, port, use_tls, base_path
        
        if ":" in endpoint:
            parts = endpoint.rsplit(":", 1)
            host = parts[0]
            try:
                port = int(parts[1])
                use_tls = port == 443
            except ValueError:
                host = endpoint
                port = 443
                use_tls = True
            return host, port, use_tls, ""
        
        return endpoint, 443, True, ""

    @property
    def target_host(self) -> str:
        return self._target_host

    @property
    def target_port(self) -> int:
        return self._target_port

    @property
    def use_tls(self) -> bool:
        return self._use_tls

    @property
    def target_base_path(self) -> str:
        return self._target_base_path


@dataclass
class InferencePrivacyProxyConfig:
    listen_port: int = 0
    listen_host: str = "127.0.0.1"
    routes: list[ProxyRoute] = field(default_factory=list)
    auth_token: str = field(default="", repr=False)


class InferencePrivacyProxy:
    def __init__(
        self,
        config: InferencePrivacyProxyConfig,
        log_callback: Callable[[str], None] | None = None,
    ) -> None:
        self.config = config
        self._server: asyncio.Server | None = None
        self._serve_task: asyncio.Task[None] | None = None
        self._running = False
        self._log_callback = log_callback
        self._ssl_contexts: dict[str, ssl.SSLContext] = {}
        self._enabled_routes: set[str] = set()

    @property
    def is_running(self) -> bool:
        """Return whether the proxy accept loop is active."""
        return self._running

    @property
    def server(self) -> asyncio.Server | None:
        """Expose the listener for tests and management code."""
        return self._server

    def enable_route(self, path_prefix: str) -> None:
        """Enable a route for routing."""
        normalized = path_prefix.rstrip("/")
        self._enabled_routes.add(normalized)
        self._log(f"Route '{normalized}' enabled")

    def disable_route(self, path_prefix: str) -> None:
        """Disable a route (requests will return 404)."""
        normalized = path_prefix.rstrip("/")
        self._enabled_routes.discard(normalized)
        self._log(f"Route '{normalized}' disabled")

    def is_route_enabled(self, path_prefix: str) -> bool:
        """Check if a route is enabled."""
        normalized = path_prefix.rstrip("/")
        return normalized in self._enabled_routes

    def _log(self, message: str) -> None:
        logger.info(message)
        if self._log_callback:
            self._log_callback(message)

    def _get_ssl_context(self, route: ProxyRoute) -> ssl.SSLContext:
        """Get or create SSL context for a route."""
        if route.path_prefix not in self._ssl_contexts:
            ctx = ssl.create_default_context()
            if route.skip_cert_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._ssl_contexts[route.path_prefix] = ctx
        return self._ssl_contexts[route.path_prefix]

    def _match_route(self, path: str) -> ProxyRoute | None:
        """Match request path to the longest matching enabled route.

        Matching is done on **path-segment boundaries**, not on raw string
        prefixes. A plain ``str.startswith`` lets ``/api`` claim
        ``/api-v2/chat``: the request is then rewritten to ``-v2/chat`` and
        forwarded to the wrong upstream with the wrong API key. Treating
        ``/api`` and ``/api/chat`` as matches while rejecting ``/api-v2``
        is what callers expect from a "path prefix".

        Longest-prefix wins, so ``/api-v2`` beats ``/api`` when both are
        registered and the request is ``/api-v2/chat``.

        Query strings and fragments are not part of the path: ``/api?x=1``
        must match the ``/api`` route just like ``/api`` does, and
        ``/api/chat?x=1`` must match ``/api`` (never 404 on a route root).

        Args:
            path: Request path to match

        Returns:
            ProxyRoute with longest matching prefix, or None if no match

        """
        path = urlsplit(path).path.rstrip("/")
        best_match = None
        best_length = 0

        for route in self.config.routes:
            prefix = route.path_prefix
            if not self.is_route_enabled(prefix):
                continue
            if not _prefix_matches_path(prefix, path):
                continue
            prefix_len = len(prefix)
            if prefix_len > best_length:
                best_match = route
                best_length = prefix_len

        return best_match

    def match_route(self, path: str) -> ProxyRoute | None:
        """Public wrapper for route matching."""
        return self._match_route(path)

    @staticmethod
    def _rewrite_path(path: str, route: ProxyRoute) -> str:
        """Rewrite request path by stripping prefix and adding target base path.

        The query string / fragment travel with the request and are appended
        back after the prefix swap, so ``/openai?version=1`` against a route
        with target base path ``/v1`` becomes ``/v1?version=1`` rather than
        losing the query.
        """
        parsed = urlsplit(path)
        suffix = parsed.path.rstrip("/")
        if parsed.query:
            suffix += "?" + parsed.query
        if parsed.fragment:
            suffix += "#" + parsed.fragment

        stripped = suffix[len(route.path_prefix):]

        if not stripped:
            return route.target_base_path or "/"

        if route.target_base_path:
            return route.target_base_path + stripped
        return stripped

    def rewrite_path(self, path: str, route: ProxyRoute) -> str:
        """Public wrapper for request path rewriting."""
        return self._rewrite_path(path, route)

    def _inject_api_key(self, headers: bytes, route: ProxyRoute) -> bytes:
        """Inject auth credentials into headers.

        Dispatches by route auth scheme:
        - Basic route (``basic_username`` set): overwrite any existing
          ``Authorization`` (case-insensitive) with the configured Basic header,
          adding it when absent. ``X-Api-Key`` and other headers are untouched.
        - api_key route: wildcard-replace ``Authorization: Bearer <any>`` and
          ``X-Api-Key: <any>`` (existing behavior, unchanged).
        - Neither configured: pass through unchanged.
        """
        if route.basic_username:
            return self._inject_basic_auth(headers, route)

        if not route.api_key:
            return headers

        headers_str = headers.decode(errors="replace")

        patterns = [
            (r'Authorization:\s*Bearer\s+\S+', f'Authorization: Bearer {route.api_key}'),
            (r'X-Api-Key:\s*\S+', f'X-Api-Key: {route.api_key}'),
        ]

        result = headers_str
        injected = False

        for pattern, replacement in patterns:
            new_result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)
            if new_result != result:
                injected = True
                result = new_result

        if injected:
            self._log(f"Injected API key for route '{route.path_prefix}'")

        return result.encode()

    def _inject_basic_auth(self, headers: bytes, route: ProxyRoute) -> bytes:
        """Inject HTTP Basic ``Authorization`` header for a Basic route.

        Removes any existing ``Authorization`` header (case-insensitive, any
        scheme — Bearer / Basic / other) and appends a single
        ``Authorization: Basic <base64(user:pass)>`` header. If no
        ``Authorization`` is present the header is added. Other headers (e.g.
        ``X-Api-Key``) are preserved untouched. The credential value is never
        logged.
        """
        credential = base64.b64encode(
            f"{route.basic_username}:{route.basic_password}".encode("utf-8")
        ).decode("ascii")

        lines = headers.decode(errors="replace").split("\r\n")
        # Drop every existing Authorization header (case-insensitive) so the
        # upstream receives exactly one, regardless of what the client sent.
        filtered = [line for line in lines if not line.lower().startswith("authorization:")]
        filtered.append(f"Authorization: Basic {credential}")

        self._log(f"Injected Basic auth for route '{route.path_prefix}'")
        return "\r\n".join(filtered).encode()

    def inject_api_key(self, headers: bytes, route: ProxyRoute) -> bytes:
        """Public wrapper for API key header injection."""
        return self._inject_api_key(headers, route)

    @staticmethod
    def _extract_proxy_auth_token(header_block: bytes) -> bytes:
        """Extract caller proxy credentials from X-Proxy-Auth or Authorization Bearer."""
        supplied = b""
        for line in header_block.split(b"\r\n")[1:]:
            name, sep, value = line.partition(b":")
            if not sep:
                continue
            header_name = name.strip().lower()
            header_value = value.strip()
            if header_name == b"x-proxy-auth":
                return header_value
            if header_name == b"authorization" and header_value.lower().startswith(b"bearer "):
                supplied = header_value[7:].strip()
        return supplied

    @staticmethod
    def _build_upstream_headers(
        header_lines: list[str],
        route: ProxyRoute,
        new_request_line: str,
        proxy_token: bytes,
    ) -> list[str]:
        """Rewrite Host, strip consumed proxy credentials, and inject route API key if needed."""
        new_headers = [new_request_line]
        consumed_bearer_proxy_token = False
        has_upstream_api_auth = False

        for line in header_lines[1:]:
            header_name, _, value = line.partition(":")
            header_name = header_name.strip().lower()
            if header_name == "host":
                new_headers.append(f"Host: {route.target_host}")
                continue
            if proxy_token and header_name == "x-proxy-auth":
                continue
            if proxy_token and header_name == "authorization":
                scheme, _, token = value.strip().partition(" ")
                if scheme.lower() == "bearer" and hmac.compare_digest(
                    token.strip().encode("utf-8"),
                    proxy_token,
                ):
                    consumed_bearer_proxy_token = True
                    continue
            if header_name in ("authorization", "x-api-key"):
                has_upstream_api_auth = True
            new_headers.append(line)

        if (
            consumed_bearer_proxy_token
            and route.api_key
            and not route.basic_username
            and not has_upstream_api_auth
        ):
            new_headers.append(f"Authorization: Bearer {route.api_key}")
        return new_headers

    async def _authenticate_proxy_request(
        self,
        header_block: bytes,
        client_writer: asyncio.StreamWriter,
    ) -> bytes | None:
        """Verify optional proxy auth token; write 401 and return None on failure."""
        if not self.config.auth_token:
            return b""
        proxy_token = self.config.auth_token.encode("utf-8")
        supplied = self._extract_proxy_auth_token(header_block)
        if supplied and hmac.compare_digest(supplied, proxy_token):
            return proxy_token
        body = b"Unauthorized"
        resp = (
            b"HTTP/1.1 401 Unauthorized\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        client_writer.write(resp)
        await client_writer.drain()
        return None

    async def _handle_connection(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        conn_id = id(client_writer)
        peer_addr = client_writer.get_extra_info('peername')
        self._log(f"[{conn_id}] New HTTP connection from {peer_addr or 'unknown'}")

        target_writer: asyncio.StreamWriter | None = None
        try:
            request_data = b""
            loop = asyncio.get_running_loop()
            deadline = loop.time() + HEADER_READ_TIMEOUT_SECONDS
            while b"\r\n\r\n" not in request_data and len(request_data) < 65536:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    chunk = await asyncio.wait_for(
                        client_reader.read(65536 - len(request_data)),
                        timeout=remaining,
                    )
                except asyncio.TimeoutError:
                    break
                if not chunk:
                    break
                request_data += chunk
            if not request_data:
                self._log(f"[{conn_id}] No data received")
                return

            header_sep = b"\r\n\r\n"
            headers_end = request_data.find(header_sep)
            if headers_end == -1:
                self._log(f"[{conn_id}] Invalid HTTP request: no headers end")
                error_response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                client_writer.write(error_response.encode())
                await client_writer.drain()
                return

            proxy_token = await self._authenticate_proxy_request(
                request_data[:headers_end],
                client_writer,
            )
            if proxy_token is None:
                return

            headers_raw = request_data[:headers_end].decode(errors="replace")
            body_bytes = request_data[headers_end + len(header_sep):]
            header_lines = headers_raw.split("\r\n")
            
            request_line = header_lines[0]
            parts = request_line.split(" ")
            if len(parts) < 3:
                self._log(f"[{conn_id}] Invalid HTTP request line")
                error_response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                client_writer.write(error_response.encode())
                await client_writer.drain()
                return

            method = parts[0]
            original_path = parts[1]
            version = parts[2]

            route = self._match_route(original_path)
            if route is None:
                self._log(f"[{conn_id}] No route matched for path: {original_path}")
                # Content-Length 必须与实际写出的字节数一致:路径长度不定,且
                # original_path 可含非 ASCII(decode(errors="replace") 的产物),
                # len() 数的是码点、encode() 写的是 UTF-8 字节,二者不等会让
                # keep-alive 连接的后续字节被错切成下一条响应。
                error_body = f"No route matched: {original_path}"
                error_body_bytes = error_body.encode()
                error_response = (
                    "HTTP/1.1 404 Not Found\r\n"
                    "Content-Type: text/plain\r\n"
                    f"Content-Length: {len(error_body_bytes)}\r\n"
                    "\r\n"
                ).encode() + error_body_bytes
                client_writer.write(error_response)
                await client_writer.drain()
                return

            self._log(f"[{conn_id}] Route '{route.path_prefix}' matched for {method} {original_path}")

            new_path = self._rewrite_path(original_path, route)
            new_request_line = f"{method} {new_path} {version}"

            new_headers = self._build_upstream_headers(
                header_lines,
                route,
                new_request_line,
                proxy_token,
            )

            new_headers_raw = "\r\n".join(new_headers)
            new_headers_bytes = self._inject_api_key(new_headers_raw.encode(), route)
            
            new_request = new_headers_bytes + b"\r\n\r\n" + body_bytes

            ssl_ctx = self._get_ssl_context(route) if route.use_tls else None
            
            target_reader, target_writer = await asyncio.open_connection(
                route.target_host,
                route.target_port,
                ssl=ssl_ctx,
            )
            self._log(f"[{conn_id}] Connected to {route.target_host}:{route.target_port}")

            target_writer.write(new_request)
            await target_writer.drain()

            request_bytes = len(new_request)
            response_bytes = 0

            async def forward_remaining_request():
                nonlocal request_bytes
                try:
                    while True:
                        data = await client_reader.read(8192)
                        if not data:
                            break
                        target_writer.write(data)
                        await target_writer.drain()
                        request_bytes += len(data)
                except Exception as exc:
                    logger.debug("[%s] Request forwarding stopped: %s", conn_id, exc)

            async def forward_response():
                nonlocal response_bytes
                try:
                    while True:
                        data = await target_reader.read(8192)
                        if not data:
                            break
                        client_writer.write(data)
                        await client_writer.drain()
                        response_bytes += len(data)
                except Exception as exc:
                    logger.debug("[%s] Response forwarding stopped: %s", conn_id, exc)

            request_task = asyncio.create_task(forward_remaining_request())
            response_task = asyncio.create_task(forward_response())

            _, pending = await asyncio.wait(
                [request_task, response_task],
                return_when=asyncio.ALL_COMPLETED,
            )

            for task in pending:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    logger.debug("[%s] Cancelled pending proxy task", conn_id)
            self._log(f"[{conn_id}] Complete: {request_bytes} bytes sent, {response_bytes} bytes received")

        except Exception as e:
            self._log(f"[{conn_id}] Error: {e}")
            try:
                # Content-Length 是字节数：异常文本常含非 ASCII（本地化系统消息、
                # 目标主机名），按字符数写会截断/污染后续帧。
                error_body = f"{e}".encode("utf-8", "replace")
                error_head = (
                    "HTTP/1.1 502 Bad Gateway\r\n"
                    "Content-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(error_body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                )
                client_writer.write(error_head.encode("ascii") + error_body)
                await client_writer.drain()
            except Exception as exc:
                logger.debug("[%s] Failed to send error response: %s", conn_id, exc)
        finally:
            self._log(f"[{conn_id}] Connection closed")
            # 先对两端都发起 close()，再分别等待收尾。
            # 如果先 await 一端的 wait_closed() 再关另一端，
            # 等待期间被取消会导致另一端的 close() 被跳过。
            if target_writer is not None:
                try:
                    target_writer.close()
                except Exception as exc:
                    logger.debug("[%s] Failed to close target writer: %s", conn_id, exc)
            try:
                client_writer.close()
            except Exception as exc:
                logger.debug("[%s] Failed to close client writer: %s", conn_id, exc)
            if target_writer is not None:
                try:
                    await target_writer.wait_closed()
                except Exception as exc:
                    logger.debug("[%s] Failed to await target writer close: %s", conn_id, exc)
            try:
                await client_writer.wait_closed()
            except Exception as exc:
                logger.debug("[%s] Failed to await client writer close: %s", conn_id, exc)

    async def start(self) -> None:
        if self._running:
            return

        self._running = True

        self._server = await asyncio.start_server(
            self._handle_connection,
            self.config.listen_host,
            self.config.listen_port,
        )

        addr = self._server.sockets[0].getsockname()
        routes_info = ", ".join(f"{r.path_prefix}->{r.target_endpoint}" for r in self.config.routes)
        self._log(f"HTTP proxy listening on {addr[0]}:{addr[1]} with routes: {routes_info}")

        async def serve():
            while self._running:
                await asyncio.sleep(1)

        self._serve_task = asyncio.create_task(serve())

    async def stop(self) -> None:
        if not self._running:
            return

        self._running = False

        if self._server:
            self._server.close()
            await self._server.wait_closed()

        if self._serve_task:
            self._serve_task.cancel()
            try:
                await self._serve_task
            except asyncio.CancelledError:
                logger.debug("Proxy serve task cancelled")
            self._serve_task = None

        self._log("HTTP proxy stopped")
