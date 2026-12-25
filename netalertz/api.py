"""Local API and MCP-compatible JSON-RPC endpoint.

Runs a threaded HTTP server bound to 127.0.0.1 only. Every ``/api/*`` and
``/mcp`` request must present the configured bearer token. The same data the
TUI shows is available here for scripts, shortcuts and AI agents.

REST
----
GET  /api/status
GET  /api/devices?network_id=&status=&search=
GET  /api/events?limit=&network_id=
GET  /api/alerts?limit=&network_id=&unread=1
GET  /api/networks
GET  /api/reports
GET  /api/speedtests
GET  /api/audits
GET  /api/outages

POST /api/scan            {"network_id": 1}
POST /api/block           {"device": "aa:bb:cc:dd:ee:ff"}
POST /api/unblock         {"device": "aa:bb:cc:dd:ee:ff"}
POST /api/report          {"kind": "markdown", "network_id": 1}
POST /api/alerts/read     {"id": 3}            (omit id = mark all read)

POST /mcp                 JSON-RPC 2.0 (initialize, tools/list, tools/call)
"""

from __future__ import annotations

import hmac
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .config import VERSION

MAX_BODY = 1_000_000


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_status",
        "description": "Network overview: active network, device counts, unread alerts, latest speed test and security posture.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_devices",
        "description": "List discovered devices with IP, MAC, vendor, type, status, owner and open ports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "network_id": {"type": "integer"},
                "status": {"type": "string", "enum": ["all", "online", "offline", "blocked", "new", "favorite", "cameras"]},
                "search": {"type": "string"},
            },
        },
    },
    {
        "name": "list_networks",
        "description": "List configured networks/workspaces.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_events",
        "description": "Recent timeline events (joins, departures, scans, alerts).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}, "network_id": {"type": "integer"}}},
    },
    {
        "name": "list_alerts",
        "description": "Recent alerts from the notification inbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer"},
                "network_id": {"type": "integer"},
                "unread_only": {"type": "boolean"},
            },
        },
    },
    {
        "name": "scan_network",
        "description": "Start a background device discovery scan.",
        "inputSchema": {"type": "object", "properties": {"network_id": {"type": "integer"}}},
    },
    {
        "name": "block_device",
        "description": "Block a device by MAC, database id, IP or name. Uses the OS firewall adapter or simulates in demo mode.",
        "inputSchema": {
            "type": "object",
            "properties": {"device": {"type": "string"}},
            "required": ["device"],
        },
    },
    {
        "name": "unblock_device",
        "description": "Remove a block rule for a device.",
        "inputSchema": {
            "type": "object",
            "properties": {"device": {"type": "string"}},
            "required": ["device"],
        },
    },
    {
        "name": "generate_report",
        "description": "Generate a local report (markdown, html, csv or json) and return its path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["markdown", "html", "csv", "json"]},
                "network_id": {"type": "integer"},
            },
        },
    },
    {
        "name": "run_speedtest",
        "description": "Run an internet speed test and store the result.",
        "inputSchema": {"type": "object", "properties": {"network_id": {"type": "integer"}}},
    },
    {
        "name": "security_audit",
        "description": "Audit the router/gateway for risky exposed services and weak configuration.",
        "inputSchema": {"type": "object", "properties": {"network_id": {"type": "integer"}}},
    },
]


class APIServer:
    """Manage the lifetime of the local HTTP API server."""

    def __init__(self, engine, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.engine = engine
        self.host = host
        self.port = int(port)
        self._httpd: _Server | None = None
        self._thread: threading.Thread | None = None
        self.error = ""
        self.running = False

    def start(self) -> tuple[bool, str]:
        """Start serving in a daemon thread. Returns ``(ok, message)``."""
        if self.running:
            return True, f"API already running on http://{self.host}:{self.port}"
        token = str(self.engine.settings.get("api_token") or "").strip()
        if not token:
            token = self.engine.ensure_api_token()
        engine = self.engine
        host = self.host
        port = self.port

        class Handler(BaseHTTPRequestHandler):
            server_version = f"FingTUI/{VERSION}"
            protocol_version = "HTTP/1.1"

            # --------------------------------------------------------- helpers
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                """Silence default stderr access logging."""
                return

            def _json(self, status: int, payload: Any) -> None:
                body = json.dumps(payload, default=str).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass
                try:
                    engine.log_api(self.command, urllib.parse.urlsplit(self.path).path, status)
                except Exception:
                    pass

            def _body(self) -> dict[str, Any]:
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                if length <= 0:
                    return {}
                if length > MAX_BODY:
                    return {}
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:
                    return {}
                return data if isinstance(data, dict) else {}

            def _authorized(self) -> bool:
                expected = str(engine.settings.get("api_token") or "")
                if not expected:
                    return False
                header = str(self.headers.get("Authorization") or "")
                supplied = ""
                if header.lower().startswith("bearer "):
                    supplied = header[7:].strip()
                if not supplied:
                    supplied = str(self.headers.get("X-API-Token") or "").strip()
                if not supplied:
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                    supplied = (query.get("token") or [""])[0]
                return hmac.compare_digest(supplied.encode(), expected.encode())

            # ------------------------------------------------------- GET routes
            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                query = urllib.parse.parse_qs(parsed.query)
                if path == "/" or path == "/api":
                    self._json(
                        200,
                        {
                            "name": "FingTUI local API",
                            "version": VERSION,
                            "auth": "Bearer token required for /api/* and /mcp",
                            "endpoints": [
                                "GET /api/status", "GET /api/devices", "GET /api/events",
                                "GET /api/alerts", "GET /api/networks", "GET /api/reports",
                                "GET /api/speedtests", "GET /api/audits", "GET /api/outages",
                                "POST /api/scan", "POST /api/block", "POST /api/unblock",
                                "POST /api/report", "POST /api/alerts/read", "POST /mcp",
                            ],
                        },
                    )
                    return
                if path == "/mcp":
                    self._json(
                        200,
                        {
                            "name": "FingTUI MCP",
                            "transport": "streamable-http (JSON-RPC 2.0 over POST /mcp)",
                            "version": VERSION,
                            "auth": "Bearer token required",
                        },
                    )
                    return
                if not path.startswith("/api"):
                    self._json(404, {"error": "not found"})
                    return
                if not self._authorized():
                    self._json(401, {"error": "unauthorized: send Authorization: Bearer <api_token>"})
                    return
                try:
                    params: dict[str, Any] = {key: values[0] for key, values in query.items() if values}
                    network_id = _opt_int(params.get("network_id"))
                    if path == "/api/status":
                        self._json(200, engine.status_payload())
                    elif path == "/api/devices":
                        self._json(
                            200,
                            {
                                "devices": engine.list_devices(
                                    network_id=network_id,
                                    status=str(params.get("status") or "all"),
                                    search=str(params.get("search") or ""),
                                )
                            },
                        )
                    elif path == "/api/networks":
                        self._json(200, {"networks": engine.networks()})
                    elif path == "/api/events":
                        self._json(
                            200,
                            {
                                "events": engine.events(
                                    limit=_clamp_int(params.get("limit"), 50, 1, 500),
                                    network_id=network_id,
                                )
                            },
                        )
                    elif path == "/api/alerts":
                        self._json(
                            200,
                            {
                                "alerts": engine.alerts(
                                    limit=_clamp_int(params.get("limit"), 50, 1, 500),
                                    network_id=network_id,
                                    unread_only=str(params.get("unread") or "") in {"1", "true", "yes"},
                                )
                            },
                        )
                    elif path == "/api/reports":
                        self._json(200, {"reports": engine.reports(limit=30)})
                    elif path == "/api/speedtests":
                        self._json(200, {"speed_tests": engine.speed_tests(limit=20, network_id=network_id)})
                    elif path == "/api/audits":
                        self._json(200, {"audits": engine.security_audits(limit=20, network_id=network_id)})
                    elif path == "/api/outages":
                        self._json(200, {"outages": engine.outages(limit=30, network_id=network_id)})
                    else:
                        self._json(404, {"error": "unknown endpoint"})
                except Exception as exc:
                    self._json(500, {"error": str(exc)[:300]})

            # ------------------------------------------------------ POST routes
            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                if not path.startswith("/api") and path != "/mcp":
                    self._json(404, {"error": "not found"})
                    return
                if not self._authorized():
                    self._json(401, {"error": "unauthorized: send Authorization: Bearer <api_token>"})
                    return
                body = self._body()
                try:
                    if path == "/mcp":
                        self._json(200, _mcp_dispatch(engine, body))
                        return
                    if path == "/api/scan":
                        network_id = _opt_int(body.get("network_id"))
                        started = engine.scan_async(network_id=network_id, trigger="api")
                        self._json(202 if started else 409, {"started": started})
                    elif path == "/api/block":
                        ref = str(body.get("device") or body.get("mac") or "").strip()
                        if not ref:
                            self._json(400, {"error": "field 'device' is required"})
                            return
                        result = engine.block_device(ref, source="api")
                        self._json(200 if result.get("ok") else 400, result)
                    elif path == "/api/unblock":
                        ref = str(body.get("device") or body.get("mac") or "").strip()
                        if not ref:
                            self._json(400, {"error": "field 'device' is required"})
                            return
                        result = engine.unblock_device(ref)
                        self._json(200 if result.get("ok") else 400, result)
                    elif path == "/api/report":
                        kind = str(body.get("kind") or "markdown").lower()
                        network_id = _opt_int(body.get("network_id"))
                        report = engine.generate_report(kind=kind, network_id=network_id)
                        self._json(200, report)
                    elif path == "/api/alerts/read":
                        alert_id = _opt_int(body.get("id"))
                        if alert_id:
                            engine.mark_alert_read(alert_id)
                        else:
                            engine.mark_all_alerts_read(_opt_int(body.get("network_id")))
                        self._json(200, {"ok": True})
                    elif path == "/api/speedtest":
                        network_id = _opt_int(body.get("network_id"))
                        self._json(200, engine.run_speedtest(trigger="api", network_id=network_id))
                    else:
                        self._json(404, {"error": "unknown endpoint"})
                except Exception as exc:
                    self._json(500, {"error": str(exc)[:300]})

        try:
            httpd = _Server((host, port), Handler)
        except OSError as exc:
            self.error = f"Could not bind {host}:{port}: {exc}"
            self.running = False
            return False, self.error
        self._httpd = httpd
        self.error = ""
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="fingtu-api",
            daemon=True,
        )
        self._thread.start()
        self.running = True
        return True, f"API listening on http://{host}:{port} (token protected)"

    def stop(self) -> None:
        """Shut the HTTP server down."""
        httpd = self._httpd
        self._httpd = None
        self.running = False
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        self._thread = None


# ----------------------------------------------------------------- MCP logic
def _mcp_dispatch(engine, body: dict[str, Any]) -> dict[str, Any]:
    """Handle one JSON-RPC request for the MCP endpoint."""
    req_id = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") if isinstance(body.get("params"), dict) else {}

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def fail(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    if method == "initialize":
        return ok(
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "FingTUI", "version": VERSION},
                "instructions": "Local network discovery, monitoring, access control and reporting. Demo mode may simulate privileged actions.",
            }
        )
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return {"jsonrpc": "2.0", "id": req_id, "result": {}} if req_id is not None else {}
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": MCP_TOOLS})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            data, is_error = _mcp_call(engine, name, args)
        except Exception as exc:
            data, is_error = {"error": str(exc)[:400]}, True
        text = json.dumps(data, indent=2, default=str)
        return ok({"content": [{"type": "text", "text": text}], "isError": is_error})
    if method == "resources/list":
        return ok({"resources": []})
    if method == "prompts/list":
        return ok({"prompts": []})
    return fail(-32601, f"Method not found: {method}")


def _mcp_call(engine, name: str, args: dict[str, Any]) -> tuple[Any, bool]:
    """Execute one MCP tool, returning ``(data, is_error)``."""
    network_id = _opt_int(args.get("network_id"))
    if name == "get_status":
        return engine.status_payload(), False
    if name == "list_devices":
        return (
            {
                "devices": engine.list_devices(
                    network_id=network_id,
                    status=str(args.get("status") or "all"),
                    search=str(args.get("search") or ""),
                )
            },
            False,
        )
    if name == "list_networks":
        return {"networks": engine.networks()}, False
    if name == "list_events":
        return {"events": engine.events(limit=_clamp_int(args.get("limit"), 50, 1, 500), network_id=network_id)}, False
    if name == "list_alerts":
        return (
            {
                "alerts": engine.alerts(
                    limit=_clamp_int(args.get("limit"), 50, 1, 500),
                    network_id=network_id,
                    unread_only=bool(args.get("unread_only")),
                )
            },
            False,
        )
    if name == "scan_network":
        started = engine.scan_async(network_id=network_id, trigger="mcp")
        return {"started": bool(started)}, not started
    if name == "block_device":
        return engine.block_device(str(args.get("device") or ""), source="mcp"), False
    if name == "unblock_device":
        return engine.unblock_device(str(args.get("device") or "")), False
    if name == "generate_report":
        kind = str(args.get("kind") or "markdown").lower()
        return engine.generate_report(kind=kind, network_id=network_id), False
    if name == "run_speedtest":
        return engine.run_speedtest(trigger="mcp", network_id=network_id), False
    if name == "security_audit":
        return engine.run_security_audit(network_id=network_id, trigger="mcp"), False
    return {"error": f"Unknown tool: {name}"}, True


# ---------------------------------------------------------------- utilities
def _opt_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))
