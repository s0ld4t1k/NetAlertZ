"""Network diagnostics: ping, traceroute, DNS, port scanning, speed tests.

All helpers are cross-platform (Windows / macOS / Linux), use only the Python
standard library for their core paths and return plain dictionaries so they can
be rendered by the TUI, exposed through the local API and stored in SQLite.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .scanner import (
    EXTRA_HIGH_PORTS,
    scan_ports,
)
from .utils import (
    MACOS,
    WINDOWS,
    is_ip,
    normalize_mac,
    run_command,
    which,
)

PING_TIMEOUT = 12.0


# ----------------------------------------------------------------------- ping
def ping(target: str, count: int = 4, timeout: float = 1.0) -> dict[str, Any]:
    """Ping a host using the OS utility and parse latency/loss statistics."""
    target = str(target or "").strip()
    result: dict[str, Any] = {
        "target": target,
        "ok": False,
        "sent": count,
        "received": 0,
        "loss_pct": 100.0,
        "min_ms": None,
        "avg_ms": None,
        "max_ms": None,
        "ttl": "",
        "raw": "",
        "error": "",
    }
    if not target:
        result["error"] = "No target given."
        return result
    # Resolve hostname to IPv4 when possible so ping flags behave consistently.
    ip = target
    if not is_ip(target):
        try:
            ip = socket.gethostbyname(target)
        except OSError:
            result["error"] = f"Could not resolve {target}"
            return result
    result["ip"] = ip

    if WINDOWS:
        args = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), ip]
    elif MACOS:
        args = ["ping", "-c", str(count), "-W", str(int(timeout * 1000)), ip]
    else:
        args = ["ping", "-c", str(count), "-W", str(int(timeout)), ip]
    code, out, err = run_command(args, timeout=PING_TIMEOUT + count)
    result["raw"] = out + (("\n" + err) if err.strip() else "")
    if code == 127:
        result["error"] = "ping utility not found on this system"
        return result

    times = [float(x) for x in re.findall(r"time[=<]\s*([\d.]+)\s*ms", out, flags=re.I)]
    ttls = re.findall(r"ttl[=:]\s*(\d+)", out, flags=re.I)
    if ttls:
        result["ttl"] = ttls[-1]
    received = len(times)

    # Parse summary lines for sent/received when there were replies without
    # parseable latencies (localised Windows output etc.).
    sent = count
    m = re.search(r"(\d+)\s+packets?\s+transmitted[,;]?\s*(\d+)\s+(?:packets?\s+)?received", out, re.I)
    if m:
        sent, summary_received = int(m.group(1)), int(m.group(2))
        received = max(received, summary_received)
    else:
        m = re.search(r"Sent\s*=\s*(\d+).*?Received\s*=\s*(\d+)", out, re.I)
        if m:
            sent, summary_received = int(m.group(1)), int(m.group(2))
            received = max(received, summary_received)
        else:
            m = re.search(r"(\d+)\s+(?:пакетов\s+)?отправлено.*?(\d+)\s+(?:пакетов\s+)?получено", out, re.I)
            if m:
                sent, summary_received = int(m.group(1)), int(m.group(2))
                received = max(received, summary_received)

    if received and not times:
        # Successful replies but latencies unparsed.
        times = []
    result["sent"] = sent
    result["received"] = min(received, sent) if sent else received
    result["loss_pct"] = round(100.0 * (1 - (result["received"] / sent)), 1) if sent else 100.0
    if times:
        result["min_ms"] = round(min(times), 2)
        result["avg_ms"] = round(sum(times) / len(times), 2)
        result["max_ms"] = round(max(times), 2)
    elif result["received"]:
        result["avg_ms"] = 0.0
    result["ok"] = result["received"] > 0
    if not result["ok"] and not result["error"]:
        result["error"] = (err.strip() or "No reply")[:300]
    return result


# ----------------------------------------------------------------- traceroute
def traceroute(target: str, max_hops: int = 20, timeout: float = 1.0) -> dict[str, Any]:
    """Trace the network path to ``target``."""
    target = str(target or "").strip()
    result: dict[str, Any] = {
        "target": target,
        "ok": False,
        "hops": [],
        "raw": "",
        "error": "",
    }
    if not target:
        result["error"] = "No target given."
        return result
    if WINDOWS:
        args = ["tracert", "-d", "-h", str(max_hops), "-w", str(int(timeout * 1000)), target]
    elif MACOS:
        args = ["traceroute", "-n", "-m", str(max_hops), "-w", str(int(timeout + 1)), target]
    else:
        args = ["traceroute", "-n", "-m", str(max_hops), "-w", str(int(timeout + 1)), target]
    code, out, err = run_command(args, timeout=max(25, max_hops * 2))
    result["raw"] = out + (("\n" + err) if err.strip() else "")
    if code == 127:
        # Windows uses tracert; Unix tools may be absent.
        result["error"] = "traceroute utility not found (install traceroute or use Windows tracert)"
        return result

    lines = out.splitlines()
    for line in lines:
        if line.lstrip().lower().startswith("tracing route") or "over a maximum" in line.lower():
            continue
        m = re.match(r"^\s*(\d{1,2})\s+(.+)$", line)
        if not m:
            continue
        hop_no = int(m.group(1))
        rest = m.group(2)
        if not (re.search(r"\d+\s*ms", rest, re.I) or "*" in rest):
            continue
        ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", rest)
        hop_ip = ip_match.group(1) if ip_match else ""
        if not hop_ip:
            # Hostname (when -n was ignored / Windows).
            host_match = re.search(r"([A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*$", rest)
            hop_ip = host_match.group(1) if host_match else "*"
        times = [round(float(x), 1) for x in re.findall(r"([\d.]+)\s*ms", rest, re.I)]
        if not times and "<1" in rest:
            times = [1.0]
        result["hops"].append(
            {
                "hop": hop_no,
                "host": hop_ip or "*",
                "times_ms": times[:3],
                "timeout": not times,
            }
        )
        if hop_ip == target or (ip_match and hop_ip == target):
            break
    result["ok"] = bool(result["hops"]) and any(not h["timeout"] for h in result["hops"])
    if not result["ok"] and not result["error"]:
        result["error"] = (err.strip() or "No hops discovered")[:300]
    result["raw"] = "\n".join(lines[:80])[:8000]
    return result


# ------------------------------------------------------------------------ DNS
def dns_lookup(name: str, record: str = "A") -> dict[str, Any]:
    """Resolve a hostname or IP. Supports A, AAAA, PTR, MX, TXT, CNAME, NS."""
    name = str(name or "").strip()
    record = str(record or "A").strip().upper()
    result: dict[str, Any] = {
        "target": name,
        "record": record,
        "answers": [],
        "canonical": "",
        "ptr": "",
        "raw": "",
        "error": "",
    }
    if not name:
        result["error"] = "No name given."
        return result

    # Reverse lookups for IP inputs regardless of selected record A/PTR.
    if record == "PTR" or is_ip(name):
        try:
            host, aliases, addrs = socket.gethostbyaddr(name)
            result["ptr"] = host
            result["answers"] = [host]
            result["canonical"] = host
            result["aliases"] = aliases
            result["addresses"] = addrs
            if record == "PTR":
                return result
        except OSError as exc:
            result["error"] = f"No PTR record: {exc.strerror or exc}"
            if record == "PTR":
                return result

    if record in {"A", "AAAA"}:
        family = socket.AF_INET if record == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM, 0, socket.AI_CANONNAME)
        except OSError as exc:
            result["error"] = f"Resolution failed: {exc.strerror or exc}"
            return result
        seen: list[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.append(addr)
            if info[3] and not result["canonical"]:
                result["canonical"] = info[3]
        result["answers"] = seen
        if not seen:
            result["error"] = "No records returned"
        # Resolve canonical hostname to PTR when it adds context.
        if seen and not result["ptr"]:
            try:
                result["ptr"] = socket.gethostbyaddr(seen[0])[0]
            except OSError:
                pass
        return result

    # MX / TXT / CNAME / NS: use dig or nslookup when installed.
    raw = ""
    if which("dig"):
        code, out, err = run_command(["dig", "+short", record, name], timeout=6)
        raw = (out + err).strip()
        if code == 0:
            answers = [line.strip().rstrip(".") for line in out.splitlines() if line.strip()]
            result["answers"] = answers
            result["raw"] = raw
            if answers:
                return result
            result["error"] = "No records returned"
            return result
    # nslookup fallback: print raw output and parse Address lines for A-ish
    if which("nslookup"):
        args = ["nslookup"]
        if record in {"MX", "TXT", "CNAME", "NS"}:
            args += ["-type=" + record.lower()]
        args.append(name)
        code, out, err = run_command(args, timeout=6)
        raw = (out + err).strip()
        result["raw"] = raw
        if code == 0:
            answers: list[str] = []
            for line in out.splitlines():
                line = line.strip()
                if record == "MX" and "mail exchanger" in line.lower():
                    answers.append(line.split("=", 1)[-1].strip().rstrip("."))
                elif record in {"TXT", "CNAME", "NS"} and ("text =" in line.lower() or line.lower().startswith(name.lower()) or "canonical name" in line.lower() or "nameserver" in line.lower()):
                    answers.append(line)
            if answers:
                result["answers"] = answers
                return result
            result["error"] = "No records parsed"
            return result
    result["error"] = f"Record type {record} requires dig or nslookup (not installed)"
    result["raw"] = raw
    return result


# ----------------------------------------------------------------- port scan
BASIC_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 161, 443, 445, 515, 554, 587, 631,
    993, 995, 1433, 1883, 1900, 3306, 3389, 5000, 5432, 5900, 6379, 7547,
    8000, 8008, 8009, 8080, 8443, 8554, 8888, 9100,
]


def port_scan(
    ip: str,
    mode: str = "basic",
    custom_ports: list[int] | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """TCP connect scan of a host. ``mode`` is basic, advanced or custom."""
    ip = str(ip or "").strip()
    result: dict[str, Any] = {
        "target": ip,
        "mode": mode,
        "ports": [],
        "open_ports": {},
        "duration_ms": 0,
        "ok": False,
        "error": "",
    }
    if not is_ip(ip):
        result["error"] = "Target must be an IPv4 address"
        return result
    if mode == "advanced":
        ports = list(EXTRA_HIGH_PORTS)
    elif mode == "custom":
        ports = [int(p) for p in (custom_ports or []) if 1 <= int(p) <= 65535]
        if not ports:
            result["error"] = "No valid ports supplied"
            return result
    else:
        ports = list(BASIC_PORTS)
    if progress:
        progress(f"Scanning {len(ports)} TCP ports on {ip}…")
    t0 = time.monotonic()
    open_ports = scan_ports(ip, ports, timeout=0.35 if mode != "advanced" else 0.25)
    result["duration_ms"] = int((time.monotonic() - t0) * 1000)
    result["ports"] = [
        {"port": port, "service": service} for port, service in sorted(open_ports.items())
    ]
    result["open_ports"] = {str(k): v for k, v in sorted(open_ports.items())}
    result["scanned"] = len(ports)
    result["ok"] = True
    return result


# --------------------------------------------------------------- wake on LAN
def wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> tuple[bool, str]:
    """Send a Wake-on-LAN magic packet."""
    norm = normalize_mac(mac)
    if not norm:
        return False, "Device has no valid MAC address for Wake-on-LAN"
    raw = bytes(int(part, 16) for part in norm.split(":"))
    packet = b"\xff" * 6 + raw * 16
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (broadcast, port))
        return True, f"Magic packet sent to {norm} via {broadcast}:{port}"
    except OSError as exc:
        return False, f"Wake-on-LAN failed: {exc}"


# --------------------------------------------------------------- speed tests
SPEED_META_URL = "https://speed.cloudflare.com/meta"
SPEED_DOWN_URL = "https://speed.cloudflare.com/__down?bytes={bytes}"
SPEED_UP_URL = "https://speed.cloudflare.com/__up"
SPEED_UA = "FingTUI/2.0 (+local speed test)"


def _speed_size(default: int, env: str) -> int:
    override = os.environ.get(env)
    if override:
        try:
            return max(100_000, int(override))
        except ValueError:
            pass
    return default


def _http_json(url: str, timeout: float = 6) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": SPEED_UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(500_000)
    try:
        payload = json.loads(data.decode("utf-8", "replace"))
        return payload if isinstance(payload, dict) else {}
    except (ValueError, TypeError):
        return {}


def _measure_latency(samples: int = 5, timeout: float = 5) -> tuple[float, float]:
    values: list[float] = []
    url = urllib.parse.urlsplit(SPEED_DOWN_URL.format(bytes=0))
    # One kept-alive connection: DNS, TCP and TLS setup are not latency.
    conn = http.client.HTTPSConnection(url.netloc, timeout=timeout)
    try:
        for index in range(samples + 1):
            t0 = time.perf_counter()
            conn.request("GET", f"{url.path}?{url.query}", headers={"User-Agent": SPEED_UA})
            conn.getresponse().read()
            if index:  # the first request pays for the handshake
                values.append((time.perf_counter() - t0) * 1000)
    except (OSError, http.client.HTTPException) as exc:
        if not values:
            raise RuntimeError(f"Latency probe failed: {exc}") from exc
    finally:
        conn.close()
    avg = sum(values) / len(values)
    jitter = 0.0
    if len(values) > 1:
        jitter = sum(abs(b - a) for a, b in zip(values, values[1:])) / (len(values) - 1)
    return avg, jitter


def speedtest(progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Measure down/up throughput and latency against Cloudflare's speed edge."""
    result: dict[str, Any] = {
        "ok": False,
        "download_mbps": 0.0,
        "upload_mbps": 0.0,
        "ping_ms": 0.0,
        "jitter_ms": 0.0,
        "server": "",
        "isp": "",
        "rating": "",
        "grade": "",
        "status": "error",
        "error": "",
        "meta": {},
    }

    def note(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    try:
        note("Collecting connection metadata…")
        try:
            meta = _http_json(SPEED_META_URL, timeout=5)
        except Exception:
            meta = {}
        result["meta"] = meta
        as_org = str(meta.get("asOrganization") or "").strip()
        city = str(meta.get("city") or "").strip()
        country = str(meta.get("country") or "").strip()
        colo = str(meta.get("colo") or "").strip()
        result["isp"] = as_org or "Unknown ISP"
        server_bits = [part for part in (colo, city, country) if part]
        result["server"] = "Cloudflare" + (f" · {' / '.join(server_bits)}" if server_bits else "")

        note("Measuring latency…")
        ping_ms, jitter_ms = _measure_latency()
        result["ping_ms"] = round(ping_ms, 1)
        result["jitter_ms"] = round(jitter_ms, 1)

        warnings: list[str] = []
        note("Measuring download…")
        down_bytes = _speed_size(25_000_000, "FINGTUI_SPEEDTEST_DOWN")
        url = SPEED_DOWN_URL.format(bytes=down_bytes)
        req = urllib.request.Request(url, headers={"User-Agent": SPEED_UA, "Cache-Control": "no-cache"})
        received = 0
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                while True:
                    chunk = resp.read(65_536)
                    if not chunk:
                        break
                    received += len(chunk)
                    elapsed = time.perf_counter() - t0
                    if elapsed >= 12.0:
                        break
        except Exception as exc:
            warnings.append(f"Download: {exc}")
        elapsed = max(time.perf_counter() - t0, 0.001)
        if received > 200_000:
            result["download_mbps"] = round(received * 8 / elapsed / 1_000_000, 2)
        else:
            result["download_mbps"] = 0.0
        result["downloaded_bytes"] = received

        note("Measuring upload…")
        up_size = _speed_size(8_000_000, "FINGTUI_SPEEDTEST_UP")
        payload = b"\x00" * up_size
        req = urllib.request.Request(
            SPEED_UP_URL,
            data=payload,
            method="POST",
            headers={
                "User-Agent": SPEED_UA,
                "Content-Type": "application/octet-stream",
            },
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                resp.read(1024)
            elapsed = max(time.perf_counter() - t0, 0.001)
            result["upload_mbps"] = round(up_size * 8 / elapsed / 1_000_000, 2)
            result["uploaded_bytes"] = up_size
        except Exception as exc:
            warnings.append(f"Upload: {exc}")
            result["upload_mbps"] = 0.0

        down, up, ping = result["download_mbps"], result["upload_mbps"], result["ping_ms"]
        if down <= 0 and up <= 0:
            result["status"] = "error"
            result["error"] = "; ".join(warnings) or "No throughput could be measured"
            return result
        # Grade: blending download speed, upload speed and latency.
        score = 0
        if down >= 500:
            score += 3
        elif down >= 200:
            score += 2.5
        elif down >= 75:
            score += 2
        elif down >= 25:
            score += 1
        elif down >= 8:
            score += 0.5
        if up >= 100:
            score += 2
        elif up >= 30:
            score += 1.5
        elif up >= 10:
            score += 1
        elif up >= 3:
            score += 0.5
        if ping <= 10:
            score += 1.5
        elif ping <= 25:
            score += 1
        elif ping <= 60:
            score += 0.5
        if score >= 5.8:
            grade, rating = "S", "Excellent"
        elif score >= 4.8:
            grade, rating = "A", "Great"
        elif score >= 3.6:
            grade, rating = "B", "Good"
        elif score >= 2.2:
            grade, rating = "C", "Fair"
        else:
            grade, rating = "D", "Slow"
        result["grade"] = grade
        result["rating"] = rating
        result["ok"] = True
        result["status"] = "partial" if warnings else "ok"
        if warnings:
            result["error"] = "; ".join(warnings)
        return result
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)
        return result


# ----------------------------------------------------- gateway / router probe
GATEWAY_PORTS: list[int] = [
    21, 22, 23, 53, 80, 139, 161, 443, 445, 515, 631, 1900, 3389, 5000, 7547,
    8000, 8080, 8443, 8888, 49152,
]


def _fetch_http_info(ip: str, port: int, timeout: float = 2.5) -> dict[str, Any]:
    """Fetch response headers and title from an HTTP(S) admin page."""
    info: dict[str, Any] = {"port": port, "status": 0, "server": "", "title": "", "error": ""}
    try:
        if port in (443, 8443):
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        try:
            conn.request("GET", "/", headers={"User-Agent": "FingTUI-audit/2.0", "Connection": "close"})
            resp = conn.getresponse()
            info["status"] = resp.status
            info["server"] = resp.getheader("Server", "") or ""
            body = resp.read(12_000).decode("utf-8", "replace")
            title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if title:
                info["title"] = re.sub(r"\s+", " ", title.group(1)).strip()[:90]
        finally:
            conn.close()
    except Exception as exc:
        info["error"] = str(exc)[:160]
    return info


def system_dns_servers() -> list[str]:
    """Best-effort list of configured DNS resolvers."""
    servers: list[str] = []
    if WINDOWS:
        code, out, _ = run_command(["ipconfig", "/all"], timeout=8)
        if code == 0:
            collecting = False
            for line in out.splitlines():
                if re.search(r"DNS\s+Servers?", line, re.I) or "DNS-серверы" in line:
                    collecting = True
                    candidate = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if candidate:
                        servers.append(candidate.group(1))
                    continue
                if collecting:
                    candidate = re.match(r"^\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$", line)
                    if candidate:
                        servers.append(candidate.group(1))
                    elif line.strip():
                        collecting = False
        return list(dict.fromkeys(servers))
    if MACOS:
        code, out, _ = run_command(["scutil", "--dns"], timeout=5)
        if code == 0:
            for line in out.splitlines():
                m = re.search(r"nameserver\[\d+\\?\]\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m:
                    servers.append(m.group(1))
    if not servers:
        try:
            for line in Path("/etc/resolv.conf").read_text(errors="ignore").splitlines():
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1 and is_ip(parts[1]):
                        servers.append(parts[1])
        except OSError:
            pass
    return list(dict.fromkeys(servers))


def probe_gateway(gateway: str, timeout: float = 0.35) -> dict[str, Any]:
    """Probe the router for common management services."""
    result: dict[str, Any] = {
        "gateway": gateway,
        "reachable": False,
        "ports": {},
        "http": [],
        "dns_servers": system_dns_servers(),
    }
    if not gateway or not is_ip(gateway):
        return result
    open_ports = scan_ports(gateway, GATEWAY_PORTS, timeout=timeout)
    result["ports"] = {str(k): v for k, v in open_ports.items()}
    result["reachable"] = bool(open_ports)
    for port in (80, 443, 8080, 8443):
        if port in open_ports:
            result["http"].append(_fetch_http_info(gateway, port))
    return result


# ----------------------------------------------------------- small utilities
def local_ip_for(target: str = "1.1.1.1") -> str:
    """Return the source IP used to reach ``target`` (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target, 80))
            return sock.getsockname()[0]
    except OSError:
        return ""


def connectivity_ok(timeout: float = 2.0, gateway: str = "") -> tuple[bool, bool]:
    """Return ``(internet_ok, gateway_ok)`` using quick TCP/ping probes."""
    gate_ok = False
    if gateway and is_ip(gateway):
        for port in (80, 443, 53, 22, 0):
            if port == 0:
                p = ping(gateway, count=1, timeout=1.0)
                gate_ok = bool(p.get("ok"))
            else:
                try:
                    with socket.create_connection((gateway, port), timeout=min(timeout, 0.6)):
                        gate_ok = True
                except OSError:
                    pass
            if gate_ok:
                break
    internet_ok = False
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("speed.cloudflare.com", 443)):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                internet_ok = True
                break
        except OSError:
            continue
    return internet_ok, gate_ok
