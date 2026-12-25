"""Demo dataset for FingTUI.

``seed_demo(engine)`` fills a fresh database with two realistic workspaces so
every screen has something to show offline. All seeded block rules live only
in the ``block_rules`` table and demo mode is enabled, so block/unblock
actions are simulated rather than touching the host firewall.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from .utils import now

ICONS = {
    "router": "▤", "laptop": "▭", "desktop": "▣", "phone": "▯", "tablet": "▭",
    "tv": "▬", "camera": "◉", "printer": "⎙", "console": "◘", "speaker": "♪",
    "smart-home": "◈", "iot": "◈", "nas": "▥", "server": "▤", "wearable": "◌",
    "unknown": "▪",
}


def _ts(minutes: float = 0, hours: float = 0, days: float = 0) -> str:
    """Timestamp string for a moment in the past."""
    return (now() - timedelta(minutes=minutes, hours=hours, days=days)).isoformat(timespec="seconds")


def _j(value: Any) -> str:
    return json.dumps(value, default=str)


# ------------------------------------------------------------------ datasets
HOME_DEVICES: list[dict[str, Any]] = [
    {
        "name": "Fiber Gateway", "hostname": "fritz.box", "ip": "192.168.1.1",
        "mac": "3C:A6:2F:11:22:33", "vendor": "AVM", "brand": "AVM",
        "model": "FRITZ!Box 7590", "os_name": "FRITZ!OS 8.0", "device_type": "router",
        "owner": "Network", "group_name": "Infrastructure",
        "notes": "Primary gateway · Wi-Fi 6", "ports": {53: "dns", 80: "http", 443: "https", 5000: "upnp"},
        "status": "online", "favorite": 1, "authorized": 1, "risk": (12, "low"),
        "first_days": 180, "last_min": 0,
    },
    {
        "name": "Maya's MacBook Pro", "hostname": "Maya-MBP.lan", "ip": "192.168.1.24",
        "mac": "A4:83:E7:24:8C:11", "vendor": "Apple", "brand": "Apple",
        "model": "MacBook Pro 16 (2023)", "os_name": "macOS 15.2", "device_type": "laptop",
        "owner": "Maya", "group_name": "Family", "notes": "Work + personal",
        "ports": {22: "ssh", 5000: "airplay"}, "status": "online", "favorite": 1,
        "authorized": 1, "risk": (18, "low"), "first_days": 90, "last_min": 0,
    },
    {
        "name": "Anna's Pixel 9", "hostname": "Pixel-9.lan", "ip": "192.168.1.31",
        "mac": "D8:3A:DD:31:9F:02", "vendor": "Google", "brand": "Google",
        "model": "Pixel 9 Pro", "os_name": "Android 15", "device_type": "phone",
        "owner": "Anna", "group_name": "Family", "notes": "",
        "ports": {}, "status": "online", "favorite": 1, "authorized": 1,
        "risk": (5, "low"), "first_days": 45, "last_min": 0,
    },
    {
        "name": "Work ThinkPad", "hostname": "thinkpad-win.lan", "ip": "192.168.1.27",
        "mac": "54:E1:AD:27:6B:90", "vendor": "Lenovo", "brand": "Lenovo",
        "model": "ThinkPad T14 Gen 4", "os_name": "Windows 11 Pro", "device_type": "laptop",
        "owner": "Alex", "group_name": "Work", "notes": "RDP enabled — restrict to VPN",
        "ports": {135: "msrpc", 445: "smb", 3389: "rdp"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (52, "medium"), "first_days": 120, "last_min": 0,
    },
    {
        "name": "Living Room TV", "hostname": "bravia.lan", "ip": "192.168.1.42",
        "mac": "F8:4E:17:42:AA:10", "vendor": "Sony", "brand": "Sony",
        "model": "BRAVIA XR A80L", "os_name": "Android TV", "device_type": "tv",
        "owner": "Alex", "group_name": "Family", "notes": "",
        "ports": {80: "http", 8008: "chromecast", 8009: "chromecast"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (12, "low"), "first_days": 150, "last_min": 0,
    },
    {
        "name": "PlayStation 5", "hostname": "PS5-7F2A.lan", "ip": "192.168.1.55",
        "mac": "3C:52:82:55:7F:2A", "vendor": "Sony", "brand": "Sony",
        "model": "PlayStation 5", "os_name": "Orbis OS", "device_type": "console",
        "owner": "Sam", "group_name": "Family", "notes": "",
        "ports": {}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (4, "low"), "first_days": 210, "last_min": 0,
    },
    {
        "name": "HP LaserJet", "hostname": "HP-LaserJet.lan", "ip": "192.168.1.12",
        "mac": "9C:93:4E:12:0B:77", "vendor": "HP", "brand": "HP",
        "model": "LaserJet Pro M404", "os_name": "HP firmware", "device_type": "printer",
        "owner": "Alex", "group_name": "Work", "notes": "",
        "ports": {80: "http", 515: "lpd", 631: "ipp", 9100: "pdl-datastream"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (22, "low"), "first_days": 300, "last_min": 0,
    },
    {
        "name": "Sonos One", "hostname": "Sonos-1.lan", "ip": "192.168.1.38",
        "mac": "78:28:CA:38:16:D0", "vendor": "Sonos", "brand": "Sonos",
        "model": "Sonos One SL", "os_name": "SonosOS", "device_type": "speaker",
        "owner": "Maya", "group_name": "Family", "notes": "",
        "ports": {1400: "sonos"}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (8, "low"), "first_days": 200, "last_min": 0,
    },
    {
        "name": "Nest Thermostat", "hostname": "Nest-3A9C.lan", "ip": "192.168.1.47",
        "mac": "18:B4:30:47:3A:9C", "vendor": "Nest", "brand": "Google Nest",
        "model": "Thermostat E", "os_name": "Nest firmware", "device_type": "smart-home",
        "owner": "Alex", "group_name": "Home", "notes": "",
        "ports": {}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (10, "low"), "first_days": 260, "last_min": 0,
    },
    {
        "name": "Synology NAS", "hostname": "diskstation.lan", "ip": "192.168.1.10",
        "mac": "00:11:32:10:CA:FE", "vendor": "Synology", "brand": "Synology",
        "model": "DS920+", "os_name": "DSM 7.2", "device_type": "nas",
        "owner": "Alex", "group_name": "Home", "notes": "Backups + media · SMB/SSH exposed",
        "ports": {22: "ssh", 139: "netbios", 445: "smb", 5000: "http", 5001: "https"},
        "status": "online", "favorite": 1, "authorized": 1, "risk": (58, "medium"),
        "first_days": 400, "last_min": 0,
    },
    {
        "name": "Raspberry Pi", "hostname": "pi-hole.lan", "ip": "192.168.1.5",
        "mac": "B8:27:EB:05:12:9A", "vendor": "Raspberry Pi Foundation",
        "brand": "Raspberry Pi", "model": "Raspberry Pi 4B", "os_name": "Raspberry Pi OS",
        "device_type": "iot", "owner": "Alex", "group_name": "Home",
        "notes": "DNS filter + Pi-hole", "ports": {22: "ssh", 53: "dns", 80: "http"},
        "status": "online", "favorite": 0, "authorized": 1, "risk": (34, "medium"),
        "first_days": 365, "last_min": 0,
    },
    {
        "name": "Unknown ESP32", "hostname": "esp32-unknown.lan", "ip": "192.168.1.88",
        "mac": "24:6F:28:88:DE:AD", "vendor": "Espressif", "brand": "Espressif",
        "model": "ESP32-WROOM", "os_name": "ESP-IDF", "device_type": "unknown",
        "owner": "Unassigned", "group_name": "", "notes": "New device — unverified",
        "ports": {80: "http"}, "status": "online", "favorite": 0, "authorized": 0,
        "is_new": 1, "risk": (61, "high"), "first_days": 0, "first_min": 38, "last_min": 0,
    },
    {
        "name": "Front Door Cam", "hostname": "doorbell.lan", "ip": "192.168.1.61",
        "mac": "B0:4E:26:61:AA:01", "vendor": "Reolink", "brand": "Reolink",
        "model": "Video Doorbell WiFi", "os_name": "Camera firmware", "device_type": "camera",
        "owner": "Alex", "group_name": "Home", "notes": "",
        "ports": {80: "http", 554: "rtsp", 8000: "http-alt", 9000: "reolink"},
        "status": "online", "favorite": 0, "authorized": 1, "risk": (35, "medium"),
        "first_days": 75, "last_min": 0,
    },
    {
        "name": "Nursery Cam", "hostname": "wyze-cam.lan", "ip": "192.168.1.62",
        "mac": "2C:AA:8E:62:BB:02", "vendor": "Wyze", "brand": "Wyze",
        "model": "Cam Pan v3", "os_name": "Camera firmware", "device_type": "camera",
        "owner": "Maya", "group_name": "Family", "notes": "",
        "ports": {554: "rtsp"}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (28, "medium"), "first_days": 60, "last_min": 0,
    },
    {
        "name": "Garage Cam", "hostname": "hk-garage.lan", "ip": "192.168.1.63",
        "mac": "C0:56:E3:63:CC:03", "vendor": "Hikvision", "brand": "Hikvision",
        "model": "DS-2CD2143G2", "os_name": "Camera firmware", "device_type": "camera",
        "owner": "Unassigned", "group_name": "", "notes": "Unrecognized camera near garage",
        "ports": {80: "http", 554: "rtsp", 8000: "http-alt"}, "status": "online",
        "favorite": 0, "authorized": 0, "is_new": 1, "risk": (74, "high"),
        "first_days": 0, "first_min": 125, "last_min": 0,
    },
    {
        "name": "Sam's iPad Air", "hostname": "iPad-Air.lan", "ip": "192.168.1.29",
        "mac": "F0:18:98:29:D4:15", "vendor": "Apple", "brand": "Apple",
        "model": "iPad Air 5", "os_name": "iPadOS 18.2", "device_type": "tablet",
        "owner": "Sam", "group_name": "Family", "notes": "",
        "ports": {}, "status": "offline", "favorite": 0, "authorized": 1,
        "risk": (4, "low"), "first_days": 110, "last_min": 185,
    },
    {
        "name": "Guest iPhone", "hostname": "Guest-iPhone.lan", "ip": "192.168.1.77",
        "mac": "AC:BC:32:77:EE:44", "vendor": "Apple", "brand": "Apple",
        "model": "iPhone 13", "os_name": "iOS 18.2", "device_type": "phone",
        "owner": "Unassigned", "group_name": "Guests", "notes": "Blocked after suspicious traffic",
        "ports": {}, "status": "offline", "favorite": 0, "authorized": 0,
        "blocked": 1, "block_source": "manual", "risk": (44, "medium"),
        "first_days": 4, "last_min": 310,
    },
    {
        "name": "Galaxy A12", "hostname": "Galaxy-A12.lan", "ip": "192.168.1.78",
        "mac": "5C:0A:5B:78:13:57", "vendor": "Samsung", "brand": "Samsung",
        "model": "Galaxy A12", "os_name": "Android 13", "device_type": "phone",
        "owner": "Unassigned", "group_name": "Guests", "notes": "Auto Block quarantined unknown phone",
        "ports": {}, "status": "offline", "favorite": 0, "authorized": 0,
        "blocked": 1, "block_source": "auto", "risk": (38, "medium"),
        "first_days": 2, "last_min": 720,
    },
    {
        "name": "Maya's Apple Watch", "hostname": "Watch-Maya.lan", "ip": "192.168.1.33",
        "mac": "E0:5F:45:33:7A:88", "vendor": "Apple", "brand": "Apple",
        "model": "Watch Series 9", "os_name": "watchOS 11", "device_type": "wearable",
        "owner": "Maya", "group_name": "Family", "notes": "",
        "ports": {}, "status": "offline", "favorite": 0, "authorized": 1,
        "risk": (3, "low"), "first_days": 30, "last_min": 420,
    },
    {
        "name": "Kitchen Echo Dot", "hostname": "Echo-Dot.lan", "ip": "192.168.1.45",
        "mac": "44:65:0D:45:6E:20", "vendor": "Amazon", "brand": "Amazon",
        "model": "Echo Dot 5", "os_name": "Fire OS", "device_type": "speaker",
        "owner": "Maya", "group_name": "Family", "notes": "",
        "ports": {4070: "echo"}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (10, "low"), "first_days": 220, "last_min": 0,
    },
]

OFFICE_DEVICES: list[dict[str, Any]] = [
    {
        "name": "Office Firewall", "hostname": "udm-pro", "ip": "10.20.0.1",
        "mac": "B8:27:EB:FE:00:01", "vendor": "Ubiquiti", "brand": "Ubiquiti",
        "model": "UniFi Dream Machine Pro", "os_name": "UniFi OS 4.0", "device_type": "router",
        "owner": "Network", "group_name": "Infrastructure", "notes": "Gateway · VLAN aware",
        "ports": {22: "ssh", 53: "dns", 80: "http", 443: "https"}, "status": "online",
        "favorite": 1, "authorized": 1, "risk": (20, "low"), "first_days": 240, "last_min": 0,
    },
    {
        "name": "Build Server", "hostname": "build-01.studio.lan", "ip": "10.20.0.10",
        "mac": "00:1B:21:10:AB:CD", "vendor": "Supermicro", "brand": "Supermicro",
        "model": "SYS-5019A", "os_name": "Ubuntu 24.04 LTS", "device_type": "server",
        "owner": "Alex", "group_name": "Engineering", "notes": "CI runners + package cache",
        "ports": {22: "ssh", 80: "http", 443: "https", 8080: "http-alt", 9100: "pdl-datastream"},
        "status": "online", "favorite": 1, "authorized": 1, "risk": (42, "medium"),
        "first_days": 200, "last_min": 0,
    },
    {
        "name": "Studio Mac Mini", "hostname": "studio-mini.lan", "ip": "10.20.0.15",
        "mac": "F0:2F:4B:15:71:14", "vendor": "Apple", "brand": "Apple",
        "model": "Mac mini M2", "os_name": "macOS 15.2", "device_type": "desktop",
        "owner": "Sam", "group_name": "Design", "notes": "Screen sharing enabled",
        "ports": {22: "ssh", 5000: "airplay", 5900: "vnc"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (30, "medium"), "first_days": 130, "last_min": 0,
    },
    {
        "name": "Jordan's MacBook Air", "hostname": "jordan-mbp.lan", "ip": "10.20.0.21",
        "mac": "38:F9:D3:21:8C:66", "vendor": "Apple", "brand": "Apple",
        "model": "MacBook Air M3", "os_name": "macOS 15.2", "device_type": "laptop",
        "owner": "Jordan", "group_name": "Design", "notes": "",
        "ports": {}, "status": "online", "favorite": 0, "authorized": 1,
        "risk": (5, "low"), "first_days": 80, "last_min": 0,
    },
    {
        "name": "Office NAS", "hostname": "studio-nas.lan", "ip": "10.20.0.8",
        "mac": "00:11:32:20:DF:01", "vendor": "Synology", "brand": "Synology",
        "model": "DS1522+", "os_name": "DSM 7.2", "device_type": "nas",
        "owner": "Alex", "group_name": "Engineering", "notes": "Shared assets · SMB",
        "ports": {22: "ssh", 139: "netbios", 445: "smb", 5000: "http", 5001: "https"},
        "status": "online", "favorite": 1, "authorized": 1, "risk": (55, "medium"),
        "first_days": 190, "last_min": 0,
    },
    {
        "name": "Office Printer", "hostname": "printer-2f.lan", "ip": "10.20.0.16",
        "mac": "00:26:AB:16:2F:44", "vendor": "Brother", "brand": "Brother",
        "model": "HL-L8360CDW", "os_name": "Printer firmware", "device_type": "printer",
        "owner": "Studio", "group_name": "Office", "notes": "",
        "ports": {80: "http", 515: "lpd", 631: "ipp", 9100: "pdl-datastream"},
        "status": "online", "favorite": 0, "authorized": 1, "risk": (18, "low"),
        "first_days": 210, "last_min": 0,
    },
    {
        "name": "Reception Cam", "hostname": "reception-cam.lan", "ip": "10.20.0.40",
        "mac": "FC:6D:77:40:11:22", "vendor": "Axis", "brand": "Axis",
        "model": "M3116-LVE", "os_name": "AXIS OS 11", "device_type": "camera",
        "owner": "Studio", "group_name": "Security", "notes": "Entrance surveillance",
        "ports": {80: "http", 443: "https", 554: "rtsp"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (24, "low"), "first_days": 160, "last_min": 0,
    },
    {
        "name": "Meeting Room TV", "hostname": "meeting-tv.lan", "ip": "10.20.0.32",
        "mac": "70:8B:CD:32:90:11", "vendor": "LG", "brand": "LG",
        "model": "OLED C3", "os_name": "webOS 23", "device_type": "tv",
        "owner": "Studio", "group_name": "Meeting room", "notes": "",
        "ports": {80: "http", 3000: "http-alt", 8009: "chromecast"}, "status": "online",
        "favorite": 0, "authorized": 1, "risk": (12, "low"), "first_days": 90, "last_min": 0,
    },
    {
        "name": "Jordan's iPhone", "hostname": "jordan-iphone.lan", "ip": "10.20.0.35",
        "mac": "34:08:E1:35:7B:D9", "vendor": "Apple", "brand": "Apple",
        "model": "iPhone 15", "os_name": "iOS 18.2", "device_type": "phone",
        "owner": "Jordan", "group_name": "Design", "notes": "",
        "ports": {}, "status": "offline", "favorite": 0, "authorized": 1,
        "risk": (3, "low"), "first_days": 70, "last_min": 95,
    },
    {
        "name": "Greenhouse Sensor", "hostname": "sensor-greenhouse.lan", "ip": "10.20.0.50",
        "mac": "A4:CF:12:50:00:FE", "vendor": "Espressif", "brand": "Espressif",
        "model": "ESP32-C3", "os_name": "ESP-IDF", "device_type": "iot",
        "owner": "Studio", "group_name": "Facilities", "notes": "MQTT temperature sensor",
        "ports": {80: "http", 1883: "mqtt"}, "status": "online", "favorite": 0,
        "authorized": 1, "risk": (48, "medium"), "first_days": 50, "last_min": 0,
    },
]


def _insert_device(engine, network_id: int, spec: dict[str, Any], index: int) -> int:
    """Insert one demo device and return its row id."""
    ports = {int(k): str(v) for k, v in (spec.get("ports") or {}).items()}
    port_list = sorted(ports)
    services = {str(k): v for k, v in ports.items()}
    status = str(spec.get("status") or "offline")
    first_seen = _ts(days=float(spec.get("first_days") or 30))
    if spec.get("first_min") is not None:
        first_seen = _ts(minutes=float(spec["first_min"]))
    last_seen = _ts(minutes=float(spec.get("last_min") or 0)) if status == "online" else _ts(minutes=float(spec.get("last_min") or 120))
    risk_score, risk_level = spec.get("risk") or (0, "low")
    return int(engine.db.x(
        "INSERT INTO devices(network_id, mac, ip, hostname, name, vendor, brand, model, os_name, "
        "device_type, icon, first_seen, last_seen, status, is_new, is_favorite, is_blocked, "
        "block_source, is_authorized, is_archived, owner, group_name, notes, open_ports, services, "
        "risk_score, risk_level, last_scan_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,NULL)",
        (
            network_id, spec["mac"], spec["ip"], spec.get("hostname", ""), spec["name"],
            spec.get("vendor", ""), spec.get("brand", ""), spec.get("model", ""),
            spec.get("os_name", ""), spec.get("device_type", "unknown"),
            ICONS.get(spec.get("device_type", "unknown"), "▪"),
            first_seen, last_seen, status, int(spec.get("is_new", 0)), int(spec.get("favorite", 0)),
            int(spec.get("blocked", 0)), str(spec.get("block_source", "")),
            int(spec.get("authorized", 1)), spec.get("owner", "Unassigned"),
            spec.get("group_name", ""), spec.get("notes", ""), _j(port_list), _j(services),
            int(risk_score), risk_level,
        ),
    ))


def _clear_demo_data(engine) -> None:
    """Remove user/demo data while preserving settings and API token."""
    for table in (
        "presence_sessions", "events", "alerts", "scans", "schedules", "speed_tests",
        "security_audits", "camera_scans", "reports", "outages", "members", "block_rules",
        "devices", "people", "networks",
    ):
        try:
            engine.db.x(f"DELETE FROM {table}")
        except Exception:
            pass
    try:
        engine.db.x("DELETE FROM sqlite_sequence WHERE name IN "
                    "('presence_sessions','events','alerts','scans','schedules','speed_tests',"
                    "'security_audits','camera_scans','reports','outages','members','devices','people','networks')")
    except Exception:
        pass


def seed_demo(engine, force: bool = False) -> bool:
    """Seed the demo estate. Returns True when data was written."""
    already = bool(engine.settings.get_bool("demo_mode", False)) and str(engine.settings.get("demo_seeded") or "") == "1"
    if already and not force:
        return False
    if not force and engine.db.scalar("SELECT COUNT(*) FROM devices", default=0):
        return False  # never mix demo rows into a real inventory
    if force:
        _clear_demo_data(engine)

    existing = engine.db.q("SELECT * FROM networks ORDER BY id")
    reuse = None
    if len(existing) == 1 and not engine.db.scalar(
        "SELECT COUNT(*) FROM devices WHERE network_id=?", (existing[0]["id"],), default=0
    ):
        reuse = int(existing[0]["id"])
    engine.db.x("UPDATE networks SET is_active=0")
    if reuse is not None:
        engine.db.x(
            "UPDATE networks SET name=?, cidr=?, gateway=?, iface=?, ssid=?, icon=?, workspace=?, "
            "role=?, is_active=1, is_monitored=1, created_at=?, last_scan_at=? WHERE id=?",
            ("Home Fiber", "192.168.1.0/24", "192.168.1.1", "wlan0", "Casa Nova", "⌂",
             "Personal", "Owner", _ts(days=180), _ts(minutes=6), reuse),
        )
        home_net = reuse
    else:
        home_net = int(engine.db.x(
            "INSERT INTO networks(name, cidr, gateway, iface, ssid, icon, workspace, role, is_active, "
            "is_monitored, created_at, last_scan_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("Home Fiber", "192.168.1.0/24", "192.168.1.1", "wlan0", "Casa Nova", "⌂",
             "Personal", "Owner", 1, 1, _ts(days=180), _ts(minutes=6)),
        ))
    office_net = int(engine.db.x(
        "INSERT INTO networks(name, cidr, gateway, iface, ssid, icon, workspace, role, is_active, "
        "is_monitored, created_at, last_scan_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        ("Studio LAN", "10.20.0.0/24", "10.20.0.1", "eth0", "", "▤",
         "Studio", "Admin", 0, 1, _ts(days=240), _ts(minutes=28)),
    ))

    ids: dict[str, int] = {}
    nets: dict[str, int] = {"Fiber Gateway": home_net, "Office Firewall": office_net}
    home_ids: list[int] = []
    office_ids: list[int] = []
    for index, spec in enumerate(HOME_DEVICES):
        dev_id = _insert_device(engine, home_net, spec, index)
        ids[spec["name"]] = dev_id
        home_ids.append(dev_id)
    for index, spec in enumerate(OFFICE_DEVICES):
        dev_id = _insert_device(engine, office_net, spec, index)
        ids[spec["name"]] = dev_id
        nets[spec["name"]] = office_net
        office_ids.append(dev_id)
        if spec.get("blocked"):
            engine.db.x(
                "INSERT OR REPLACE INTO block_rules(mac, ip, backend, source, created_at) VALUES (?,?,?,?,?)",
                (spec["mac"], spec["ip"], "demo", spec.get("block_source", "manual"), _ts(minutes=300)),
            )
    for spec in HOME_DEVICES:
        if spec.get("blocked"):
            engine.db.x(
                "INSERT OR REPLACE INTO block_rules(mac, ip, backend, source, created_at) VALUES (?,?,?,?,?)",
                (spec["mac"], spec["ip"], "demo", spec.get("block_source", "manual"), _ts(minutes=300)),
            )

    seed_history(engine, home_net, office_net, ids, home_ids, office_ids)
    engine.emit("demo_seeded")
    return True


def seed_history(
    engine,
    home_net: int,
    office_net: int,
    ids: dict[str, int],
    home_ids: list[int],
    office_ids: list[int],
) -> None:
    """Seed scans, events, alerts, presence, people and all other records."""
    _seed_scans(engine, home_net, office_net)
    _seed_presence(engine, ids, home_ids, office_ids)
    _seed_people_schedules(engine, home_net, office_net, ids)
    _seed_speedtests_audits(engine, home_net, office_net, ids)
    _seed_outages(engine, home_net, office_net)
    _seed_members(engine, home_net, office_net)
    _seed_events_alerts(engine, home_net, office_net, ids)

    engine.settings.set("demo_mode", True)
    engine.settings.set("demo_seeded", "1")
    engine.settings.set("operator_name", "Demo operator")
    engine.settings.set("workspace_role", "Owner")
    engine.emit("networks_changed")
    engine.emit("devices_changed")


def _seed_scans(engine, home_net: int, office_net: int) -> None:
    scans = [
        (home_net, _ts(minutes=6, hours=0), _ts(minutes=6), "schedule", "nmap+arp", 18, 0, 8420, "ok", "Discovery finished"),
        (office_net, _ts(minutes=28), _ts(minutes=28), "schedule", "nmap+arp", 10, 0, 6120, "ok", "Discovery finished"),
        (home_net, _ts(hours=2), _ts(hours=2) if False else _ts(minutes=118), "manual", "nmap+arp", 18, 1, 9110, "ok", "Discovery finished"),
        (home_net, _ts(hours=6), _ts(minutes=358), "schedule", "nmap+arp", 17, 0, 8030, "ok", "Discovery finished"),
        (office_net, _ts(hours=9), _ts(minutes=539), "manual", "nmap+arp", 9, 0, 5890, "ok", "Discovery finished"),
        (home_net, _ts(days=1, hours=2), _ts(minutes=1558), "schedule", "nmap+arp", 16, 0, 7980, "ok", "Discovery finished"),
    ]
    for network_id, started, finished, trigger, method, found, new, duration, status, message in scans:
        engine.db.x(
            "INSERT INTO scans(network_id, started_at, finished_at, trigger, method, hosts_found, "
            "new_devices, duration_ms, status, message) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (network_id, started, finished, trigger, method, found, new, duration, status, message),
        )


def _seed_presence(engine, ids: dict[str, int], home_ids: list[int], office_ids: list[int]) -> None:
    specs = {
        "Maya's MacBook Pro": (0, [(1, 131, 250), (2, 109, 230), (3, 159, 271), (4, 90, 134)]),
        "Anna's Pixel 9": (0, [(1, 42, 96), (2, 133, 200), (3, 52, 128)]),
        "Work ThinkPad": (0, [(1, 119, 260), (2, 141, 282), (3, 202, 307)]),
        "Living Room TV": (0, [(1, 183, 720), (2, 203, 720), (3, 172, 720)]),
        "PlayStation 5": (0, [(2, 70, 190), (4, 110, 121)]),
        "Nest Thermostat": (1, [(1, 0, 20), (2, 0, 21)]),
        "Front Door Cam": (1, [(1, 0, 25), (2, 0, 26)]),
        "Nursery Cam": (1, [(1, 0, 24), (2, 0, 25)]),
        "Garage Cam": (1, [(3, 5, 45)]),
        "Synology NAS": (1, [(1, 0, 33), (2, 0, 34)]),
        "Office Printer": (0, [(1, 50, 90), (2, 67, 112)]),
        "Reception Cam": (1, [(1, 0, 25), (2, 0, 26)]),
        "Build Server": (1, [(1, 0, 35), (2, 0, 36)]),
    }
    for order, device_id in enumerate(home_ids):
        name = next((k for k, v in ids.items() if v == device_id), "")
        online = order < len(HOME_DEVICES) and HOME_DEVICES[order].get("status") == "online"
        current = specs.get(name)
        if online:
            start = now() - timedelta(minutes=35 + (order % 6) * 37)
            engine.db.x(
                "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                (device_id, start.isoformat(timespec="seconds"), "", 0),
            )
        elif current:
            ended = now() - timedelta(minutes=120 + order * 5)
            start = ended - timedelta(minutes=95)
            engine.db.x(
                "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                (device_id, start.isoformat(timespec="seconds"), ended.isoformat(timespec="seconds"), 95),
            )
        history = (current[1] if current else [])[:4]
        for days_ago, start_min, end_min in history:
            day = (now() - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
            start = day + timedelta(minutes=start_min)
            end = day + timedelta(minutes=end_min)
            engine.db.x(
                "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                (device_id, start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds"), int(end_min - start_min)),
            )
    # Open sessions for online office devices.
    for spec in OFFICE_DEVICES:
        device_id = ids.get(spec["name"])
        if device_id is None:
            continue
        if spec.get("status") == "online":
            start = now() - timedelta(minutes=70 + (device_id % 5) * 20)
            engine.db.x(
                "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                (device_id, start.isoformat(timespec="seconds"), "", 0),
            )
        history = specs.get(spec["name"])
        if history:
            for days_ago, start_min, end_min in history[1][:3]:
                day = (now() - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
                start = day + timedelta(minutes=start_min)
                end = day + timedelta(minutes=end_min)
                engine.db.x(
                    "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                    (device_id, start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds"), int(end_min - start_min)),
                )
    # Guarantee old devices have historical sessions too.
    for spec in HOME_DEVICES[16:]:
        device_id = ids.get(spec["name"])
        if not device_id:
            continue
        for days_ago in (2, 4, 6):
            day = (now() - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
            start = day + timedelta(hours=9, minutes=device_id % 50)
            end = start + timedelta(minutes=60 + device_id % 40)
            engine.db.x(
                "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,?)",
                (device_id, start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds"), int((end - start).total_seconds() // 60)),
            )


def _seed_people_schedules(engine, home_net: int, office_net: int, ids: dict[str, int]) -> None:
    people = [
        ("Alex", "Owner", "#7dd3fc"),
        ("Maya", "Resident", "#f5a97f"),
        ("Anna", "Resident", "#c4a7e7"),
        ("Sam", "Resident", "#a6e3a1"),
        ("Jordan", "Colleague", "#f9e2af"),
        ("Studio", "Guest", "#94e2d5"),
    ]
    for name, role, color in people:
        engine.db.x(
            "INSERT INTO people(name, role, color, created_at) VALUES (?,?,?,?)",
            (name, role, color, _ts(days=90)),
        )
    schedules = [
        (home_net, ids.get("PlayStation 5", 0), "School nights", "pause", "21:00", "07:00", "mon,tue,wed,thu,sun", 1),
        (home_net, ids.get("Sam's iPad Air", 0), "iPad downtime", "pause", "20:30", "07:00", "mon,tue,wed,thu,sun", 1),
        (home_net, ids.get("Guest iPhone", 0), "Guest curfew", "block", "23:00", "06:00", "mon,tue,wed,thu,fri,sat,sun", 1),
        (home_net, ids.get("Front Door Cam", 0), "Weekend camera check", "notify", "09:00", "21:00", "sat,sun", 0),
        (office_net, ids.get("Office Printer", 0), "Printer off-hours", "block", "19:00", "08:00", "mon,tue,wed,thu,fri", 1),
        (home_net, 0, "All-device quiet notice", "notify", "22:00", "06:00", "mon,tue,wed,thu,fri,sat,sun", 1),
    ]
    for network_id, device_id, name, action, start_time, end_time, days, enabled in schedules:
        engine.db.x(
            "INSERT INTO schedules(network_id, device_id, name, action, start_time, end_time, days, enabled, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (network_id, int(device_id or 0), name, action, start_time, end_time, days, enabled, _ts(days=30)),
        )


def _seed_speedtests_audits(engine, home_net: int, office_net: int, ids: dict[str, int]) -> None:
    speed = [
        (home_net, _ts(minutes=40), 541.2, 91.8, 11.0, 2.1, "Cloudflare · Frankfurt", "Deutsche Glasfaser", "Excellent", "A+", "ok", ""),
        (home_net, _ts(hours=6), 512.7, 88.4, 12.0, 2.8, "Cloudflare · Frankfurt", "Deutsche Glasfaser", "Excellent", "A", "ok", ""),
        (home_net, _ts(days=1, hours=3), 488.1, 84.0, 13.4, 3.4, "Cloudflare · Amsterdam", "Deutsche Glasfaser", "Excellent", "A", "ok", ""),
        (home_net, _ts(days=2, hours=1), 276.4, 62.1, 24.0, 8.7, "Cloudflare · Frankfurt", "Deutsche Glasfaser", "Good", "B", "partial", ""),
        (office_net, _ts(minutes=54), 931.5, 912.3, 4.2, 0.7, "Cloudflare · Frankfurt", "Business Fiber", "Excellent", "A+", "ok", ""),
        (office_net, _ts(days=1, hours=4), 902.0, 880.0, 4.6, 0.9, "Cloudflare · Frankfurt", "Business Fiber", "Excellent", "A+", "ok", ""),
    ]
    for network_id, started, down, up, ping, jitter, server, isp, rating, grade, status, error in speed:
        engine.db.x(
            "INSERT INTO speed_tests(network_id, started_at, download_mbps, upload_mbps, ping_ms, jitter_ms, "
            "server, isp, rating, grade, status, error, trigger) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (network_id, started, down, up, ping, jitter, server, isp, rating, grade, status, error,
             "manual" if started[:16] != _ts(days=1)[:16] else "schedule"),
        )

    home_findings = [
        {"severity": "high", "title": "TR-069 remote management exposed", "detail": "Port 7547 is reachable on the gateway. Verify this is expected and isolated from untrusted networks.", "weight": 30, "category": "router"},
        {"severity": "medium", "title": "Unencrypted HTTP admin page", "detail": "The router admin UI answers over HTTP on port 80. Prefer HTTPS and restrict management to trusted devices.", "weight": 15, "category": "router"},
        {"severity": "high", "title": "Risky device: Work ThinkPad", "detail": "192.168.1.27 exposes 135, 445, 3389. Restrict access or disable unused services.", "weight": 18, "category": "device"},
        {"severity": "low", "title": "SSH admin open", "detail": "SSH is reachable on the gateway. Use keys and a strong password, or disable remote SSH.", "weight": 8, "category": "router"},
        {"severity": "info", "title": "HTTPS admin page reachable", "detail": "Encrypted admin UI is reachable. Restrict admin access and use a strong password.", "weight": 0, "category": "router"},
    ]
    office_findings = [
        {"severity": "medium", "title": "Alternate HTTP admin interface", "detail": "An HTTP management interface is reachable on 8080. Prefer HTTPS and verify it is required.", "weight": 12, "category": "router"},
        {"severity": "low", "title": "SSH admin open", "detail": "SSH is reachable on the gateway. Use keys and a strong password, or disable remote SSH.", "weight": 8, "category": "router"},
    ]
    audits = [
        (home_net, _ts(hours=3), 71, "high", "F", home_findings,
         "4 finding(s) · router 192.168.1.1 ports: 22, 53, 80, 443, 5000, 7547 · 1 high-risk device(s)",
         {"gateway": "192.168.1.1", "reachable": True, "ports": {"53": "dns", "80": "http", "443": "https", "5000": "upnp", "7547": "tr069", "22": "ssh"}, "http": [{"port": 80, "status": 200, "server": "FRITZ!OS", "title": "FRITZ!Box"}], "dns_servers": ["192.168.1.1"]}),
        (home_net, _ts(days=2, hours=1), 28, "low", "B", [
            {"severity": "high", "title": "Risky device: Work ThinkPad", "detail": "192.168.1.27 exposes 135, 445, 3389. Restrict access or disable unused services.", "weight": 18, "category": "device"},
            {"severity": "low", "title": "SSH admin open", "detail": "SSH is reachable on the gateway. Use keys and a strong password, or disable remote SSH.", "weight": 8, "category": "router"},
        ], "1 finding(s) · router 192.168.1.1 ports: 22, 53, 80, 443, 5000 · 1 high-risk device(s)",
         {"gateway": "192.168.1.1", "reachable": True, "ports": {"53": "dns", "80": "http", "443": "https", "5000": "upnp", "22": "ssh"}, "http": [], "dns_servers": ["192.168.1.1"]}),
        (office_net, _ts(minutes=50), 20, "low", "B", office_findings,
         "2 finding(s) · router 10.20.0.1 ports: 22, 53, 80, 443 · 0 high-risk device(s)",
         {"gateway": "10.20.0.1", "reachable": True, "ports": {"22": "ssh", "53": "dns", "80": "http", "443": "https"}, "http": [{"port": 80, "status": 200, "server": "nginx", "title": "UniFi OS"}], "dns_servers": ["10.20.0.1"]}),
    ]
    for network_id, started, score, level, grade, findings, summary, router in audits:
        engine.db.x(
            "INSERT INTO security_audits(network_id, started_at, risk_score, risk_level, grade, findings, summary, router) VALUES (?,?,?,?,?,?,?,?)",
            (network_id, started, score, level, grade, _j(findings), summary, _j(router)),
        )

    home_cameras = [
        {"device_id": ids.get("Front Door Cam"), "name": "Front Door Cam", "ip": "192.168.1.61", "mac": "B0:4E:26:61:AA:01", "vendor": "Reolink", "device_type": "camera", "status": "online", "authorized": True, "owner": "Alex", "evidence": "device type identified as camera", "suspected": False, "confidence": "high"},
        {"device_id": ids.get("Nursery Cam"), "name": "Nursery Cam", "ip": "192.168.1.62", "mac": "2C:AA:8E:62:BB:02", "vendor": "Wyze", "device_type": "camera", "status": "online", "authorized": True, "owner": "Maya", "evidence": "device type identified as camera", "suspected": False, "confidence": "high"},
        {"device_id": ids.get("Garage Cam"), "name": "Garage Cam", "ip": "192.168.1.63", "mac": "C0:56:E3:63:CC:03", "vendor": "Hikvision", "device_type": "camera", "status": "online", "authorized": False, "owner": "Unassigned", "evidence": "device type identified as camera", "suspected": True, "confidence": "high"},
    ]
    office_cameras = [
        {"device_id": ids.get("Reception Cam"), "name": "Reception Cam", "ip": "10.20.0.40", "mac": "FC:6D:77:40:11:22", "vendor": "Axis", "device_type": "camera", "status": "online", "authorized": True, "owner": "Studio", "evidence": "device type identified as camera", "suspected": False, "confidence": "high"},
    ]
    engine.db.x(
        "INSERT INTO camera_scans(network_id, started_at, cameras_found, suspected, findings) VALUES (?,?,?,?,?)",
        (home_net, _ts(hours=3), 3, 1, _j(home_cameras)),
    )
    engine.db.x(
        "INSERT INTO camera_scans(network_id, started_at, cameras_found, suspected, findings) VALUES (?,?,?,?,?)",
        (home_net, _ts(days=2, hours=1), 2, 0, _j(home_cameras[:2])),
    )
    engine.db.x(
        "INSERT INTO camera_scans(network_id, started_at, cameras_found, suspected, findings) VALUES (?,?,?,?,?)",
        (office_net, _ts(minutes=50), 1, 0, _j(office_cameras)),
    )


def _seed_outages(engine, home_net: int, office_net: int) -> None:
    outages = [
        (home_net, "internet", _ts(days=1, hours=2), _ts(days=1, hours=1, minutes=48), 720, "Internet stopped responding"),
        (home_net, "gateway", _ts(days=3, hours=5), _ts(days=3, hours=4, minutes=54), 360, "Gateway 192.168.1.1 stopped responding"),
        (home_net, "internet", _ts(days=6, hours=1), _ts(days=6, minutes=38), 1320, "Internet stopped responding"),
        (office_net, "internet", _ts(days=2, hours=7), _ts(days=2, hours=6, minutes=42), 1080, "Internet stopped responding"),
        (office_net, "gateway", _ts(days=5, hours=4), _ts(days=5, hours=3, minutes=52), 480, "Gateway 10.20.0.1 stopped responding"),
    ]
    for network_id, kind, started, ended, seconds, detail in outages:
        engine.db.x(
            "INSERT INTO outages(network_id, kind, started_at, ended_at, duration_seconds, detail) VALUES (?,?,?,?,?,?)",
            (network_id, kind, started, ended, seconds, detail),
        )


def _seed_members(engine, home_net: int, office_net: int) -> None:
    members = [
        (home_net, "Alex", "alex@example.lan", "Owner"),
        (home_net, "Maya", "maya@example.lan", "Member"),
        (home_net, "Sam", "sam@example.lan", "Member"),
        (office_net, "Alex", "alex@studio.example", "Owner"),
        (office_net, "Jordan", "jordan@studio.example", "Admin"),
        (office_net, "Studio", "ops@studio.example", "Guest"),
    ]
    for network_id, name, email, role in members:
        engine.db.x(
            "INSERT INTO members(network_id, name, email, role, created_at) VALUES (?,?,?,?,?)",
            (network_id, name, email, role, _ts(days=120)),
        )


def _seed_events_alerts(engine, home_net: int, office_net: int, ids: dict[str, int]) -> None:
    def ev(net, device_name, kind, severity, title, detail, ts, read=0):
        engine.db.x(
            "INSERT INTO events(network_id, device_id, kind, severity, title, detail, created_at, read) VALUES (?,?,?,?,?,?,?,?)",
            (net, ids.get(device_name) if device_name else None, kind, severity, title, detail, ts, read),
        )

    events = [
        (home_net, None, "scan", "info", "Discovery finished: 18 hosts", "nmap+arp · 0 new devices · 8.4s", _ts(minutes=6), 0),
        (office_net, None, "scan", "info", "Discovery finished: 10 hosts", "nmap+arp · 0 new devices · 6.1s", _ts(minutes=28), 0),
        (home_net, "Garage Cam", "device_new", "warn", "New device joined: Garage Cam", "192.168.1.63 · Hikvision DS-2CD2143G2 · C0:56:E3:63:CC:03", _ts(minutes=125), 0),
        (home_net, "Unknown ESP32", "device_new", "warn", "New device joined: Unknown ESP32", "192.168.1.88 · Espressif ESP32-WROOM · 24:6F:28:88:DE:AD", _ts(minutes=38), 0),
        (home_net, None, "security_audit", "warn", "Security audit: high risk · grade F", "4 findings · router 192.168.1.1 exposes 22, 53, 80, 443, 5000, 7547", _ts(hours=3), 0),
        (home_net, None, "camera_scan", "warn", "Camera scan: 3 camera(s), 1 suspected", "Garage Cam (192.168.1.63) is unauthorized and near the garage", _ts(hours=3), 0),
        (home_net, None, "speedtest", "info", "Speed test: 541.2 ↓ / 91.8 ↑ Mbps", "Deutsche Glasfaser · Cloudflare Frankfurt · ping 11 ms · grade A+", _ts(minutes=40), 0),
        (home_net, "Guest iPhone", "block", "warn", "Device blocked: Guest iPhone", "192.168.1.77 · 192.168.1.1 · simulated firewall rule", _ts(minutes=310), 1),
        (home_net, "Galaxy A12", "block", "warn", "Device auto-blocked: Galaxy A12", "192.168.1.78 · unknown device quarantined", _ts(hours=12), 1),
        (home_net, None, "outage", "warn", "Internet restored", "Outage lasted 12m", _ts(days=1, hours=1, minutes=48), 1),
        (home_net, "Sam's iPad Air", "device_offline", "info", "Device went offline: Sam's iPad Air", "192.168.1.29", _ts(minutes=185), 1),
        (office_net, "Jordan's iPhone", "device_offline", "info", "Device went offline: Jordan's iPhone", "10.20.0.35", _ts(minutes=95), 1),
        (home_net, "Synology NAS", "risk", "warn", "Risk increased: Synology NAS", "SMB, SSH and DSM web UI exposed on the LAN", _ts(days=1, hours=5), 1),
        (home_net, "Living Room TV", "device_online", "info", "Device came online: Living Room TV", "192.168.1.42 · Sony BRAVIA XR A80L", _ts(minutes=15), 1),
        (office_net, None, "report", "info", "Report generated: studio-lan-markdown", "Markdown report · 10 devices", _ts(days=1, hours=2), 1),
    ]
    for net, device_name, kind, severity, title, detail, ts, read in events:
        ev(net, device_name, kind, severity, title, detail, ts, read)

    def alert(net, device_name, kind, severity, title, message, ts, read=0):
        engine.db.x(
            "INSERT INTO alerts(network_id, device_id, kind, severity, title, message, created_at, read, acknowledged) VALUES (?,?,?,?,?,?,?,?,?)",
            (net, ids.get(device_name) if device_name else None, kind, severity, title, message, ts, read, 1 if read else 0),
        )

    alerts = [
        (home_net, "Garage Cam", "camera", "warning", "Unrecognized camera on the network", "Garage Cam (192.168.1.63) joined 2h ago and is not authorized. Hikvision firmware, RTSP exposed. Check whether this camera belongs to you.", _ts(minutes=125), 0),
        (home_net, None, "security_audit", "error", "Security audit found high risk (grade F)", "4 findings. Top findings: TR-069 remote management exposed; Unencrypted HTTP admin page; Risky device: Work ThinkPad.", _ts(hours=3), 0),
        (home_net, "Unknown ESP32", "new_device", "warning", "New device joined: Unknown ESP32", "Espressif ESP32-WROOM at 192.168.1.88. Name it and assign an owner, or block it.", _ts(minutes=38), 0),
        (home_net, "Galaxy A12", "auto_block", "info", "Auto Block quarantined an unknown phone", "Galaxy A12 (192.168.1.78) was blocked after appearing without authorization.", _ts(hours=12), 1),
        (home_net, None, "speedtest", "info", "Speed test below usual", "Download dropped to 276.4 Mbps (grade B) during the evening.", _ts(days=2, hours=1), 1),
        (home_net, None, "outage", "error", "Internet outage detected", "Internet stopped responding. Monitoring continues and recovery will be recorded automatically.", _ts(days=1, hours=2), 1),
        (office_net, "Reception Cam", "camera", "info", "Camera inventory changed", "Reception Cam (10.20.0.40) is authorized and streaming over RTSP.", _ts(minutes=50), 1),
        (office_net, None, "security_audit", "info", "Office security audit: low risk (grade B)", "2 minor findings on the Studio LAN gateway.", _ts(minutes=50), 1),
    ]
    for net, device_name, kind, severity, title, message, ts, read in alerts:
        alert(net, device_name, kind, severity, title, message, ts, read)
