"""Ask LAN devices who they are over mDNS and SSDP, using only the stdlib.

Replies come from untrusted devices: names are stripped of control characters
and capped, and a UPnP description is fetched only from the device that sent it.
"""

from __future__ import annotations

import html
import http.client
import re
import socket
import struct
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
PTR, TXT = 12, 16
# Service type -> device type; "" still yields a name or model.
SERVICES = {
    "_googlecast._tcp.local": "tv",
    "_ipp._tcp.local": "printer",
    "_printer._tcp.local": "printer",
    "_airplay._tcp.local": "",
    "_device-info._tcp.local": "",
    "_hap._tcp.local": "smart-home",
}
UPNP_KINDS = {"InternetGatewayDevice": "router", "MediaRenderer": "tv", "Printer": "printer"}


def _clean(text: str) -> str:
    return "".join(ch for ch in text if ch.isprintable()).strip()[:80]


def build_query(names: list[str]) -> bytes:
    """Encode PTR questions that request a unicast reply."""
    packet = struct.pack("!6H", 0, 0, len(names), 0, 0, 0)
    for name in names:
        for label in name.split("."):
            packet += bytes([len(label)]) + label.encode()
        packet += b"\0" + struct.pack("!2H", PTR, 0x8001)
    return packet


def _read_name(data: bytes, pos: int) -> tuple[list[str], int]:
    """Decode a possibly compressed DNS name; raises on malformed input."""
    labels: list[str] = []
    end = 0
    for _ in range(128):  # bounds compression loops
        length = data[pos]
        if length >= 0xC0:
            end = end or pos + 2
            pos = (length & 0x3F) << 8 | data[pos + 1]
        elif length:
            labels.append(data[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
            pos += 1 + length
        else:
            return labels, end or pos + 1
    raise ValueError("DNS name too long")


def parse_mdns(data: bytes) -> dict[str, str]:
    """Extract name, model and kind from one mDNS reply."""
    info: dict[str, str] = {}
    try:
        questions, *counts = struct.unpack("!4H", data[4:12])
        pos = 12
        for _ in range(questions):
            pos = _read_name(data, pos)[1] + 4
        for _ in range(sum(counts)):
            owner, pos = _read_name(data, pos)
            rtype, _, _, size = struct.unpack("!2HIH", data[pos:pos + 10])
            pos += 10
            service = ".".join(owner[-3:]).lower()
            if rtype == PTR:
                target = _read_name(data, pos)[0]
                if service.endswith("in-addr.arpa"):
                    info["host"] = _clean(target[0])
                elif service in SERVICES and len(target) > 3:
                    info.setdefault("instance", _clean(target[0]))
                    if SERVICES[service]:
                        info.setdefault("kind", SERVICES[service])
            elif rtype == TXT:
                offset = pos
                while offset < pos + size:
                    length = data[offset]
                    entry = data[offset + 1:offset + 1 + length].decode("utf-8", "replace")
                    offset += 1 + length
                    key, _, value = entry.partition("=")
                    if key.lower() == "fn":
                        info["friendly"] = _clean(value)
                    elif key.lower() in {"md", "model", "ty"}:
                        info.setdefault("model", _clean(value))
            pos += size
    except (IndexError, ValueError, struct.error):
        pass  # keep whatever was decoded before the malformed part
    name = info.pop("friendly", "") or info.get("host", "") or info.get("instance", "")
    info.pop("host", None)
    info.pop("instance", None)
    if name:
        info["name"] = name
    return info


def parse_upnp(text: str) -> dict[str, str]:
    """Extract identity from a UPnP device description."""
    def tag(name: str) -> str:
        match = re.search(rf"<{name}>([^<]*)</{name}>", text)
        return _clean(html.unescape(match.group(1))) if match else ""

    device = tag("deviceType")
    kind = next((value for key, value in UPNP_KINDS.items() if key in device), "")
    found = {"name": tag("friendlyName"), "vendor": tag("manufacturer"), "model": tag("modelName"), "kind": kind}
    return {key: value for key, value in found.items() if value}


def _exchange(packets: list[bytes], address: tuple[str, int], local_ip: str, wait: float) -> list[tuple[str, bytes]]:
    """Multicast packets from the LAN interface and collect replies."""
    replies: list[tuple[str, bytes]] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            sock.bind((local_ip, 0))
            for packet in packets:
                sock.sendto(packet, address)
            deadline = time.monotonic() + wait
            while (left := deadline - time.monotonic()) > 0 and len(replies) < 2000:
                sock.settimeout(left)
                data, (ip, _) = sock.recvfrom(9000)
                replies.append((ip, data))
    except OSError:
        pass  # timeout, or multicast is unavailable here
    return replies


def _fetch_upnp(ip: str, reply: bytes) -> dict[str, str]:
    match = re.search(rb"^location:\s*(\S+)", reply, re.I | re.M)
    if not match:
        return {}
    try:
        url = urllib.parse.urlsplit(match.group(1).decode("ascii"))
        if url.scheme != "http" or url.hostname != ip:
            return {}  # never let a device point us at another host
        conn = http.client.HTTPConnection(ip, url.port or 80, timeout=2)
        try:
            conn.request("GET", url.path or "/")
            return parse_upnp(conn.getresponse().read(64_000).decode("utf-8", "replace"))
        finally:
            conn.close()
    except (OSError, ValueError, http.client.HTTPException):
        return {}


def discover_names(ips: list[str], local_ip: str, wait: float = 2.0) -> dict[str, dict[str, str]]:
    """Return ``{ip: {name, model, vendor, kind}}`` for devices that answer."""
    reverse = [".".join(reversed(ip.split("."))) + ".in-addr.arpa" for ip in ips]
    queries = [build_query(list(SERVICES))]
    queries += [build_query(reverse[i:i + 30]) for i in range(0, len(reverse), 30)]
    search = (
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n'
    ).encode()
    found: dict[str, dict[str, str]] = {}
    with ThreadPoolExecutor(max_workers=16) as pool:
        mdns = pool.submit(_exchange, queries, MDNS, local_ip, wait)
        ssdp = pool.submit(_exchange, [search], SSDP, local_ip, wait)
        for ip, data in mdns.result():
            for key, value in parse_mdns(data).items():
                found.setdefault(ip, {}).setdefault(key, value)
        replies = {ip: data for ip, data in ssdp.result() if ip in ips}
        for ip, info in zip(replies, pool.map(_fetch_upnp, replies, replies.values())):
            for key, value in info.items():
                found.setdefault(ip, {}).setdefault(key, value)
    return found
