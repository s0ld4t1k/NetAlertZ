"""Cross-platform helpers: shelling out, network detection, formatting and validation."""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Sequence

WINDOWS = os.name == "nt"
MACOS = platform.system() == "Darwin"
LINUX = platform.system() == "Linux"

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


# --------------------------------------------------------------------- time
def now() -> datetime:
    """Current local time (naive, second precision)."""
    return datetime.now().replace(microsecond=0)


def now_str() -> str:
    """Timestamp string used throughout the database."""
    return now().isoformat(timespec="seconds")


def parse_ts(value: Any) -> datetime | None:
    """Parse stored timestamps defensively."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return datetime.strptime(text[:19], fmt)
            except ValueError:
                continue
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed.replace(microsecond=0)


def ago(value: Any) -> str:
    """Human relative time such as ``4m ago``."""
    ts = parse_ts(value)
    if ts is None:
        return "never"
    delta = int((now() - ts).total_seconds())
    future = delta < 0
    delta = abs(delta)
    if delta < 10:
        text = "just now"
    elif delta < 60:
        text = f"{delta}s ago"
    elif delta < 3600:
        text = f"{delta // 60}m ago"
    elif delta < 86400:
        text = f"{delta // 3600}h ago"
    elif delta < 86400 * 30:
        text = f"{delta // 86400}d ago"
    else:
        text = ts.strftime("%d %b")
    if future and delta >= 10:
        return "in " + text.replace(" ago", "")
    return text


def local_ts(value: Any) -> str:
    """Compact absolute timestamp: time today, date + time otherwise."""
    ts = parse_ts(value)
    if ts is None:
        return "—"
    today = now().date()
    if ts.date() == today:
        return ts.strftime("%H:%M:%S")
    if ts.year == today.year:
        return ts.strftime("%d %b %H:%M")
    return ts.strftime("%Y-%m-%d %H:%M")


def human_duration(seconds: float | int | None) -> str:
    """Compact duration such as ``2h 14m``."""
    if seconds is None:
        return "—"
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m" if sec == 0 else f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h"


def human_bytes(value: float | int | None) -> str:
    """Byte count in IEC units."""
    size = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


# ------------------------------------------------------------- validation
def normalize_mac(value: Any) -> str:
    """Normalise a MAC address to lower-case colon form, or return ``''``."""
    if not value:
        return ""
    text = str(value).strip().lower().replace("-", ":").replace(".", "")
    if ":" not in text and len(text) == 12 and all(c in "0123456789abcdef" for c in text):
        text = ":".join(text[i : i + 2] for i in range(0, 12, 2))
    text = ":".join(part.zfill(2) for part in text.split(":"))
    if not MAC_RE.match(text):
        return ""
    if text in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return ""
    return text


def is_mac(value: Any) -> bool:
    """Whether the value is a valid unicast MAC address."""
    return bool(normalize_mac(value))


def is_ip(value: Any) -> bool:
    """Whether the value is a bare IPv4 address."""
    try:
        ipaddress.IPv4Address(str(value).strip())
        return True
    except (ValueError, ipaddress.AddressValueError):
        return False


def is_ipv6(value: Any) -> bool:
    """Whether the value is an IPv6 address."""
    try:
        ipaddress.IPv6Address(str(value).strip())
        return True
    except (ValueError, ipaddress.AddressValueError):
        return False


def parse_cidr(value: Any) -> list[str]:
    """Return IPv4 addresses represented by a CIDR, range, IP or comma list."""
    text = str(value or "").strip()
    if not text:
        return []
    addresses: list[str] = []
    for chunk in re.split(r"[,\s]+", text):
        if not chunk:
            continue
        if "/" in chunk:
            try:
                network = ipaddress.ip_network(chunk, strict=False)
                if network.version != 4 or network.num_addresses > 65536:
                    continue
                addresses.extend(str(host) for host in network.hosts())
            except ValueError:
                continue
        elif "-" in chunk:
            try:
                start_s, end_s = chunk.split("-", 1)
                start = ipaddress.IPv4Address(start_s)
                end = ipaddress.IPv4Address(end_s)
                if int(end) - int(start) > 65536 or int(end) < int(start):
                    continue
                addresses.extend(str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1))
            except (ValueError, ipaddress.AddressValueError):
                continue
        else:
            try:
                addresses.append(str(ipaddress.IPv4Address(chunk)))
            except (ValueError, ipaddress.AddressValueError):
                continue
    # Stable de-duplication.
    return list(dict.fromkeys(addresses))


def valid_cidr(value: Any) -> bool:
    """Whether a value is a valid IPv4 CIDR (a bare IP is accepted as /32)."""
    text = str(value or "").strip()
    if not text:
        return False
    try:
        network = ipaddress.ip_network(text, strict=False)
        return network.version == 4
    except ValueError:
        return False


def in_network(ip: str, cidr: str) -> bool:
    """Whether ``ip`` falls inside ``cidr``; invalid input returns False."""
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.ip_network(cidr, strict=False)
    except (ValueError, ipaddress.AddressValueError):
        return False


# --------------------------------------------------------------- processes
def run_command(
    args: Sequence[str] | str,
    timeout: float = 20,
    *,
    shell: bool = False,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run a command, returning ``(returncode, stdout, stderr)`` without raising.

    A missing binary yields return code 127. Timeouts yield 124. All text is
    decoded defensively because Windows consoles and network tools are not
    consistent about encodings.
    """
    command: Sequence[str] | str = args
    if isinstance(args, (list, tuple)) and WINDOWS:
        # .bat/.cmd shims (npm, some vendor tools) need shell resolution, but
        # built-in executables such as ping/netsh/tracert work directly.
        pass
    creationflags = 0
    if WINDOWS:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            command,
            shell=shell,
            capture_output=True,
            timeout=timeout,
            input=(input_text.encode() if input_text is not None else None),
            env={**os.environ, **(env or {})},
            creationflags=creationflags,
        )
    except FileNotFoundError:
        return 127, "", f"command not found: {args if isinstance(args, str) else args[0]}"
    except subprocess.TimeoutExpired as exc:
        out = _decode_bytes(exc.stdout)
        err = _decode_bytes(exc.stderr) or "timed out"
        return 124, out, err
    except Exception as exc:  # pragma: no cover - defensive around odd shells
        return 1, "", str(exc)
    return proc.returncode, _decode_bytes(proc.stdout), _decode_bytes(proc.stderr)


def _decode_bytes(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    for encoding in ("utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from tool output."""
    return ANSI_RE.sub("", text or "")


def which(name: str) -> str | None:
    """Locate an executable."""
    return shutil.which(name)


# --------------------------------------------------------- network detection
def _dedupe_interfaces(interfaces: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    result: list[dict] = []
    for item in interfaces:
        key = (str(item.get("iface", "")), str(item.get("ip", "")))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _parse_ifconfig(text: str) -> list[dict]:
    """Parse Unix ``ifconfig`` output (Linux net-tools, macOS, BSD)."""
    interfaces: list[dict] = []
    current = ""
    flags = ""
    mac = ""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        header = re.match(r"^([A-Za-z0-9_.:@-]+):?\s+flags=\d+<([^>]*)>", line)
        if header:
            current = header.group(1).split("@")[0]
            flags = header.group(2)
            mac = ""
            continue
        if line and not line[0].isspace() and ":" in line and not line.startswith("\t"):
            # macOS style: en0: flags=8863<...>
            macos_header = re.match(r"^([A-Za-z0-9_.-]+):\s+flags=\d+<([^>]*)>", line)
            if macos_header:
                current = macos_header.group(1)
                flags = macos_header.group(2)
                mac = ""
                continue
        if not current:
            continue
        mac_match = re.search(r"(?:ether|HWaddr|lladdr)\s+([0-9a-fA-F:]{17})", line)
        if mac_match:
            mac = normalize_mac(mac_match.group(1))
            continue
        inet = re.search(r"\binet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)", line)
        if inet and "127.0.0.1" not in inet.group(1):
            ip = inet.group(1)
            prefix = None
            mask_match = re.search(r"(?:netmask|Mask:)\s*(0x[0-9a-fA-F]{8}|\d+\.\d+\.\d+\.\d+)", line)
            if mask_match:
                raw = mask_match.group(1)
                try:
                    if raw.startswith("0x"):
                        prefix = bin(int(raw, 16)).count("1")
                    else:
                        prefix = ipaddress.IPv4Network(f"0.0.0.0/{raw}").prefixlen
                except ValueError:
                    prefix = None
            cidr_match = re.search(r"/(\d{1,2})\b", line)
            if cidr_match and prefix is None:
                prefix = int(cidr_match.group(1))
            if prefix is None:
                prefix = 24
            if ip.startswith("169.254."):
                continue
            interfaces.append(
                {
                    "iface": current,
                    "ip": ip,
                    "prefix": prefix,
                    "cidr": str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)),
                    "mac": mac,
                    "up": "UP" in flags,
                }
            )
    return _dedupe_interfaces(interfaces)


def _parse_linux_ip_addr(text: str) -> list[dict]:
    interfaces: list[dict] = []
    for line in text.splitlines():
        match = re.match(r"^\d+:\s+([^:\s]+?)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if not match:
            continue
        iface, ip, prefix = match.group(1), match.group(2), int(match.group(3))
        if ip.startswith("127.") or ip.startswith("169.254."):
            continue
        interfaces.append(
            {
                "iface": iface,
                "ip": ip,
                "prefix": prefix,
                "cidr": str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)),
                "mac": "",
                "up": True,
            }
        )
    # Fill MAC addresses from /sys when available.
    for item in interfaces:
        try:
            mac = Path(f"/sys/class/net/{item['iface']}/address").read_text().strip()
            item["mac"] = normalize_mac(mac)
        except OSError:
            pass
    return _dedupe_interfaces(interfaces)


def _parse_windows_ipconfig(text: str) -> list[dict]:
    interfaces: list[dict] = []
    current = ""
    mac = ""
    ip = ""
    prefix = 24
    lines = text.splitlines()
    for line in lines:
        if line and not line[0].isspace() and ":" in line:
            current = line.rsplit(":", 1)[0].strip()
            mac = ""
            continue
        if not current:
            continue
        lower = line.lower()
        if "physical address" in lower or "физический адрес" in lower:
            found = re.search(r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}", line)
            if found:
                mac = normalize_mac(found.group(0))
        elif "ipv4 address" in lower or "ipv4-адрес" in lower or "ip address" in lower:
            found = re.search(r"(\d+\.\d+\.\d+\.\d+)(?:\([^)]*\))?", line)
            if found and not found.group(1).startswith(("127.", "169.254.")):
                ip = found.group(1)
        elif "subnet mask" in lower or "маска подсети" in lower:
            found = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if found:
                try:
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{found.group(1)}").prefixlen
                except ValueError:
                    prefix = 24
            if ip:
                iface = re.sub(r"\s+", "_", current.lower())[:24]
                interfaces.append(
                    {
                        "iface": iface,
                        "ip": ip,
                        "prefix": prefix,
                        "cidr": str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)),
                        "mac": mac,
                        "up": True,
                        "label": current,
                    }
                )
                ip = ""
    return _dedupe_interfaces(interfaces)


def _parse_windows_powershell_json(text: str) -> list[dict]:
    import json

    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return []
    if isinstance(payload, dict):
        payload = [payload]
    interfaces: list[dict] = []
    for item in payload if isinstance(payload, list) else []:
        ipv4 = item.get("IPv4Address") or item.get("IPv4Addresses") or []
        if isinstance(ipv4, str):
            ipv4 = [ipv4]
        if isinstance(ipv4, dict):
            ipv4 = [ipv4]
        iface_obj = item.get("InterfaceAlias") or ""
        if isinstance(iface_obj, dict):
            iface_obj = iface_obj.get("value", "")
        for addr in ipv4 or []:
            ip = str(addr.get("IPAddress") if isinstance(addr, dict) else addr or "")
            if not is_ip(ip) or ip.startswith(("127.", "169.254.")):
                continue
            prefix = 24
            try:
                prefix = int(addr.get("PrefixLength", 24)) if isinstance(addr, dict) else 24
            except (TypeError, ValueError):
                prefix = 24
            interfaces.append(
                {
                    "iface": str(iface_obj)[:24],
                    "ip": ip,
                    "prefix": prefix,
                    "cidr": str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)),
                    "mac": "",
                    "up": True,
                    "label": str(iface_obj),
                }
            )
    return _dedupe_interfaces(interfaces)


def list_interfaces() -> list[dict]:
    """Enumerate usable IPv4 interfaces on Linux, macOS and Windows."""
    interfaces: list[dict] = []
    if WINDOWS:
        ps = (
            "Get-NetIPConfiguration | Select-Object InterfaceAlias,"
            "@{n='IPv4Address';e={$_.IPv4Address.IPAddress}},"
            "@{n='PrefixLength';e={$_.IPv4Address.PrefixLength}} | ConvertTo-Json -Compress"
        )
        code, out, _ = run_command(["powershell", "-NoProfile", "-Command", ps], timeout=10)
        if code == 0 and out.strip():
            # Our simple JSON schema normaliser accepts the custom shape below.
            try:
                import json

                payload = json.loads(out)
                if isinstance(payload, dict):
                    payload = [payload]
                for item in payload if isinstance(payload, list) else []:
                    ip = str(item.get("IPv4Address") or "")
                    if not is_ip(ip) or ip.startswith(("127.", "169.254.")):
                        continue
                    prefix = int(item.get("PrefixLength") or 24)
                    label = str(item.get("InterfaceAlias") or "ethernet")
                    interfaces.append(
                        {
                            "iface": re.sub(r"\s+", "_", label.lower())[:24],
                            "ip": ip,
                            "prefix": prefix,
                            "cidr": str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)),
                            "mac": "",
                            "up": True,
                            "label": label,
                        }
                    )
            except (ValueError, TypeError):
                interfaces = []
        if not interfaces:
            code, out, _ = run_command(["ipconfig"], timeout=10)
            if code == 0:
                interfaces = _parse_windows_ipconfig(out)
        return _dedupe_interfaces(interfaces)

    if LINUX and which("ip"):
        code, out, _ = run_command(["ip", "-4", "-o", "addr", "show"], timeout=8)
        if code == 0:
            interfaces = _parse_linux_ip_addr(out)
    if not interfaces and which("ifconfig"):
        code, out, _ = run_command(["ifconfig", "-a"], timeout=8)
        if code == 0:
            interfaces = _parse_ifconfig(out)
    if not interfaces and MACOS:
        code, out, _ = run_command(["networksetup", "-listallhardwareports"], timeout=8)
        if code == 0:
            # Last resort: ask each interface directly.
            for line in out.splitlines():
                match = re.match(r"Device:\s+(\S+)", line)
                if not match:
                    continue
                dev = match.group(1)
                code, info, _ = run_command(["ifconfig", dev], timeout=4)
                if code == 0:
                    interfaces.extend(_parse_ifconfig(info))
            interfaces = _dedupe_interfaces(interfaces)
    return interfaces


def default_gateway() -> tuple[str, str]:
    """Return ``(gateway_ip, interface)`` or ``('', '')``."""
    if WINDOWS:
        code, out, _ = run_command(["ipconfig"], timeout=10)
        if code == 0:
            gateway = ""
            for line in out.splitlines():
                lower = line.lower()
                if "default gateway" in lower or "основной шлюз" in lower:
                    found = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if found:
                        gateway = found.group(1)
                        break
            if gateway:
                # Find the interface name owning that gateway via route print.
                return gateway, ""
        code, out, _ = run_command(["route", "print", "-4"], timeout=10)
        if code == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    if is_ip(parts[2]):
                        return parts[2], ""
        return "", ""

    if LINUX:
        code, out, _ = run_command(["ip", "route", "show", "default"], timeout=6)
        if code == 0 and out.strip():
            match = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)(?:\s+dev\s+(\S+))?", out)
            if match:
                return match.group(1), match.group(2) or ""
        # /proc/net/route fallback (no external tools required).
        try:
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) >= 2 and fields[1] == "00000000":
                    packed = bytes.fromhex(fields[2])
                    ip = ".".join(str(b) for b in packed[::-1])
                    if is_ip(ip) and ip != "0.0.0.0":
                        return ip, fields[0]
        except OSError:
            pass
        code, out, _ = run_command(["route", "-n"], timeout=6)
        if code == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "0.0.0.0" and is_ip(parts[1]):
                    return parts[1], parts[-1] if len(parts) > 7 else ""
        return "", ""

    # macOS / BSD
    code, out, _ = run_command(["route", "-n", "get", "default"], timeout=6)
    if code == 0:
        gateway, iface = "", ""
        for line in out.splitlines():
            if "gateway:" in line:
                found = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if found:
                    gateway = found.group(1)
            elif "interface:" in line:
                iface = line.split(":", 1)[1].strip()
        if gateway:
            return gateway, iface
    code, out, _ = run_command(["netstat", "-rn"], timeout=6)
    if code == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "default" and is_ip(parts[1]):
                return parts[1], parts[-1]
    return "", ""


def primary_network() -> dict[str, Any]:
    """Best-effort description of the active local network.

    Returns keys ``iface``, ``ip``, ``prefix``, ``cidr``, ``gateway``, ``mac``,
    ``ssid``. Empty strings are used when detection fails; the app remains
    fully usable with a manual CIDR.
    """
    gateway, gw_iface = default_gateway()
    interfaces = list_interfaces()
    chosen: dict | None = None
    if gw_iface:
        for item in interfaces:
            if item.get("iface") == gw_iface:
                chosen = item
                break
    if chosen is None and gateway:
        for item in interfaces:
            if in_network(gateway, item.get("cidr", "")):
                chosen = item
                break
    if chosen is None:
        for item in interfaces:
            if "/32" not in str(item.get("cidr", "")) and item.get("prefix", 24) <= 30:
                chosen = item
                break
    if chosen is None and interfaces:
        chosen = interfaces[0]
    if chosen is None:
        return {
            "iface": "",
            "ip": "",
            "prefix": 24,
            "cidr": "",
            "gateway": gateway,
            "mac": "",
            "ssid": "",
        }
    iface = str(chosen.get("iface", ""))
    return {
        "iface": iface,
        "ip": str(chosen.get("ip", "")),
        "prefix": int(chosen.get("prefix", 24)),
        "cidr": str(chosen.get("cidr", "")),
        "gateway": gateway,
        "mac": str(chosen.get("mac", "")),
        "ssid": wifi_ssid(iface),
    }


def wifi_ssid(iface: str = "") -> str:
    """Return the current Wi-Fi SSID when the OS exposes it."""
    if WINDOWS:
        code, out, _ = run_command(["netsh", "wlan", "show", "interfaces"], timeout=6)
        if code == 0:
            for line in out.splitlines():
                lower = line.lower().strip()
                if lower.startswith("ssid") and "bssid" not in lower:
                    return line.split(":", 1)[-1].strip()
        return ""
    if MACOS:
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        if Path(airport).exists():
            code, out, _ = run_command([airport, "-I"], timeout=4)
            if code == 0:
                for line in out.splitlines():
                    if " SSID:" in line:
                        return line.split("SSID:", 1)[1].strip()
        code, out, _ = run_command(["networksetup", "-getairportnetwork", iface or "en0"], timeout=4)
        if code == 0 and "Current Wi-Fi Network:" in out:
            return out.split("Current Wi-Fi Network:", 1)[1].strip()
        return ""
    if which("iwgetid"):
        code, out, _ = run_command(["iwgetid", "-r", iface] if iface else ["iwgetid", "-r"], timeout=4)
        if code == 0 and out.strip():
            return out.strip()
    if which("nmcli"):
        args = ["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]
        code, out, _ = run_command(args, timeout=5)
        if code == 0:
            for line in out.splitlines():
                if line.startswith("yes:"):
                    return line.split(":", 1)[1].strip()
    return ""


def parse_arp_table() -> dict[str, str]:
    """Return ``{ip: mac}`` from the OS neighbour cache."""
    result: dict[str, str] = {}
    if WINDOWS:
        code, out, _ = run_command(["arp", "-a"], timeout=6)
        for line in out.splitlines():
            match = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+", line)
            if match:
                mac = normalize_mac(match.group(2))
                if mac:
                    result[match.group(1)] = mac
        return result

    if LINUX and which("ip"):
        code, out, _ = run_command(["ip", "neigh", "show"], timeout=6)
        if code == 0:
            for line in out.splitlines():
                match = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+.*lladdr\s+([0-9a-fA-F:]{17})", line)
                if match and "FAILED" not in line and "INCOMPLETE" not in line:
                    mac = normalize_mac(match.group(2))
                    if mac:
                        result[match.group(1)] = mac
    if not result:
        try:
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) >= 4:
                    mac = normalize_mac(fields[3])
                    if mac and fields[2] != "0x0":
                        result[fields[0]] = mac
        except OSError:
            pass
    if not result:
        code, out, _ = run_command(["arp", "-an"], timeout=6)
        if code == 0:
            for line in out.splitlines():
                ip_match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", line)
                mac_match = re.search(r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", line)
                if ip_match and mac_match:
                    mac = normalize_mac(mac_match.group(1))
                    if mac:
                        result[ip_match.group(1)] = mac
        if not result and MACOS:
            code, out, _ = run_command(["arp", "-a"], timeout=6)
            if code == 0:
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and is_ip(parts[1].strip("()")):
                        mac = normalize_mac(parts[3])
                        if mac:
                            result[parts[1].strip("()")] = mac
    return result


def broadcast_for(cidr: str) -> str:
    """Broadcast address for a CIDR, or 255.255.255.255 on failure."""
    try:
        return str(ipaddress.ip_network(cidr, strict=False).broadcast_address)
    except ValueError:
        return "255.255.255.255"
