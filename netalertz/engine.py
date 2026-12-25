"""FingTUI core engine: discovery, monitoring, alerts, tools and reports.

The engine is UI-agnostic. The Textual front-end, the REST/MCP server and the
CLI all talk to this class. Long-running work (scans, speed tests, audits) can
be called synchronously or dispatched to background threads.
"""

from __future__ import annotations

import csv
import html
import json
import logging
import os
import queue
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from . import diagnostics
from .access import AccessControl
from .api import APIServer
from .config import (
    APP_NAME,
    SCHEDULE_INTERVALS,
    SETTING_META,
    VERSION,
    db_path as default_db_path,
    export_dir,
)
from .db import Database
from .notifications import Notifier
from . import routers
from .scanner import (
    DISCOVERY_PORTS,
    EXTRA_HIGH_PORTS,
    Scanner,
    camera_evidence,
    risk_from_ports,
    valid_network,
)
from .utils import (
    ago,
    default_gateway,
    human_duration,
    is_ip,
    local_ts,
    normalize_mac,
    now,
    now_str,
    parse_ts,
    primary_network,
)

log = logging.getLogger(__name__)

# Phones sleep through a scan or two; do not call that a departure.
OFFLINE_AFTER_MISSES = 3
# More than this many joins/departures in one scan become a single alert.
MAX_SINGLE_ALERTS = 3
# Ports a routine scan checks; others were found by a deeper scan and are kept.
ROUTINE_PORTS = set(DISCOVERY_PORTS)

DAY_ORDER = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
DAY_LABELS = {
    "mon": "Mon", "tue": "Tue", "wed": "Wed", "thu": "Thu",
    "fri": "Fri", "sat": "Sat", "sun": "Sun",
}
DEVICE_TYPES = [
    "router", "laptop", "desktop", "computer", "phone", "tablet", "tv", "camera",
    "printer", "console", "speaker", "iot", "smart-home", "nas", "server",
    "wearable", "network", "unknown",
]
PLACEHOLDER_MAC = "02:00:00:"  # devices added by hand without a MAC
SCHEDULE_ACTIONS = ["pause", "block", "unblock", "notify"]
EDITABLE_DEVICE_FIELDS = {
    "name", "owner", "group_name", "notes", "device_type", "icon",
    "is_favorite", "is_authorized", "is_archived",
}
NETWORK_FIELDS = {
    "name", "cidr", "gateway", "iface", "ssid", "icon", "workspace", "role",
    "is_active", "is_monitored",
}
ALERT_SEVERITIES = {"info", "warning", "error", "success"}
SEVERITY_TO_LEVEL = {
    "error": "alert", "alert": "alert", "high": "alert",
    "warning": "warn", "warn": "warn", "medium": "warn",
    "success": "success", "info": "info", "low": "info",
}
AUDIT_WEIGHT = {"high": 28, "medium": 14, "low": 5, "info": 0}
MAX_SCHEDULE_LOOP = 24 * 60

_JSON_DEFAULTS = {"json.loads": None}


def _loads(value: Any, fallback: Any) -> Any:
    """Parse JSON text, returning ``fallback`` for blank or broken values."""
    if isinstance(value, (list, dict)):
        return value
    if not value:
        return fallback
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return fallback
    return parsed if isinstance(parsed, type(fallback)) else fallback


def _json_text(value: Any) -> str:
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return "[]"


def _merge_ports(
    device: dict[str, Any], found: dict[Any, str], checked: set[int]
) -> tuple[list[int], dict[str, str]]:
    """Replace the ports that were checked and keep the ones that were not."""
    ports, services = device.get("open_ports"), device.get("services")
    ports = ports if isinstance(ports, list) else _loads(ports, [])
    services = services if isinstance(services, dict) else _loads(services, {})
    merged = {str(p): str(services.get(str(p), "open")) for p in ports if int(p) not in checked}
    merged.update({str(p): str(name) for p, name in found.items()})
    return sorted(int(p) for p in merged), merged


def _parse_hhmm(value: str) -> int | None:
    try:
        hour, minute = str(value or "").strip().split(":", 1)
        hour_i, minute_i = int(hour), int(minute)
    except (TypeError, ValueError):
        return None
    if 0 <= hour_i <= 23 and 0 <= minute_i <= 59:
        return hour_i * 60 + minute_i
    return None


def _norm_days(days: Any) -> str:
    if isinstance(days, (list, tuple, set)):
        parts = [str(day).strip().lower()[:3] for day in days]
    else:
        parts = [part.strip().lower()[:3] for part in str(days or "").split(",")]
    picked = [day for day in DAY_ORDER if day in parts]
    return ",".join(picked) or ",".join(DAY_ORDER)


def _severity_rank(severity: str) -> int:
    return {"error": 3, "warning": 2, "success": 1, "info": 0}.get(severity, 0)


class Engine:
    """Central state and operations for FingTUI."""

    def __init__(self, database_path: str | Path | None = None) -> None:
        self.db = Database(database_path or default_db_path())
        from .config import Settings

        self.settings = Settings(self.db)
        self.scanner = Scanner(self.settings)
        self.notifier = Notifier(self)
        self.access = AccessControl(self)
        self._events: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=5000)
        self._scan_lock = threading.Lock()
        self._scanning = False
        self.scan_progress = ""
        self._api: APIServer | None = None
        self._api_lock = threading.Lock()
        self._scheduler_stop = threading.Event()
        self._scheduler_thread: threading.Thread | None = None
        self._schedule_state: dict[int, bool] = {}
        self._schedule_applied: dict[int, set[int]] = {}
        self._scheduler_lock_file: Any = None
        self._router_cache: Any = None
        self._link_state: dict[str, bool | None] = {"internet": None, "gateway": None}
        self._ensure_default_network()

    # ------------------------------------------------------------------ events
    def emit(self, kind: str, **payload: Any) -> None:
        """Queue an internal UI event."""
        payload["type"] = kind
        payload["ts"] = time.time()
        try:
            self._events.put_nowait(payload)
        except queue.Full:
            pass

    def drain_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return up to ``limit`` queued events without blocking."""
        items: list[dict[str, Any]] = []
        for _ in range(max(1, limit)):
            try:
                items.append(self._events.get_nowait())
            except queue.Empty:
                break
        return items

    def emit_notice(self, message: str, level: str = "info") -> None:
        """Queue a toast-level notice for the TUI."""
        self.emit("notification", level=level, content=message)

    # ---------------------------------------------------------------- networks
    def _ensure_default_network(self) -> None:
        """Create a first network from auto-detection when the table is empty."""
        count = self.db.scalar("SELECT COUNT(*) FROM networks", default=0) or 0
        if count:
            return
        info = primary_network()
        cidr = str(info.get("cidr") or "")
        if cidr and not valid_network(cidr):
            cidr = ""
        ssid = str(info.get("ssid") or "")
        name = ssid or "Home network"
        try:
            self.add_network(
                name=name,
                cidr=cidr,
                gateway=str(info.get("gateway") or ""),
                iface=str(info.get("iface") or ""),
                ssid=ssid,
                icon="⌂",
                workspace="Personal",
                role=str(self.settings.get("workspace_role") or "Owner"),
                is_active=1,
                is_monitored=1,
            )
        except Exception:
            # Insert a minimal placeholder if detection returned bad data.
            self.db.x(
                "INSERT INTO networks(name, cidr, gateway, iface, ssid, icon, workspace, role, "
                "is_active, is_monitored, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("Home network", "", "", "", "", "⌂", "Personal", "Owner", 1, 1, now_str()),
            )

    def networks(self) -> list[dict[str, Any]]:
        """List networks with live device counts."""
        rows = self.db.q(
            "SELECT * FROM networks ORDER BY is_active DESC, id ASC"
        )
        for row in rows:
            stats = self.db.one(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) AS online, "
                "SUM(CASE WHEN is_blocked=1 THEN 1 ELSE 0 END) AS blocked "
                "FROM devices WHERE network_id=? AND is_archived=0",
                (row["id"],),
            ) or {}
            row["device_count"] = int(stats.get("total") or 0)
            row["online_count"] = int(stats.get("online") or 0)
            row["blocked_count"] = int(stats.get("blocked") or 0)
            row["created_ago"] = ago(row.get("created_at"))
            row["scanned_ago"] = ago(row.get("last_scan_at")) if row.get("last_scan_at") else "never"
        return rows

    def active_network(self) -> dict[str, Any] | None:
        """Return the active network row."""
        row = self.db.one("SELECT * FROM networks WHERE is_active=1 ORDER BY id LIMIT 1")
        if row is None:
            row = self.db.one("SELECT * FROM networks ORDER BY id LIMIT 1")
        return row

    def _network(self, network_id: int | None = None) -> dict[str, Any] | None:
        """Resolve a network by id, falling back to the active network."""
        if network_id is not None:
            try:
                row = self.db.one("SELECT * FROM networks WHERE id=?", (int(network_id),))
            except (TypeError, ValueError):
                row = None
            if row is not None:
                return row
        return self.active_network()

    def get_network(self, network_id: int) -> dict[str, Any] | None:
        """Fetch one network row by id."""
        try:
            return self.db.one("SELECT * FROM networks WHERE id=?", (int(network_id),))
        except (TypeError, ValueError):
            return None

    def add_network(
        self,
        name: str,
        cidr: str = "",
        gateway: str = "",
        iface: str = "",
        ssid: str = "",
        icon: str = "⌂",
        workspace: str = "Personal",
        role: str = "Owner",
        is_active: int = 0,
        is_monitored: int = 1,
    ) -> int:
        """Add a network/workspace. Validates the CIDR when supplied."""
        name = str(name or "").strip()
        if not name:
            raise ValueError("Network name is required")
        cidr = str(cidr or "").strip()
        if cidr and not valid_network(cidr):
            raise ValueError(f"Invalid CIDR: {cidr} (expected e.g. 192.168.1.0/24)")
        gateway = str(gateway or "").strip()
        if gateway and not is_ip(gateway):
            raise ValueError(f"Invalid gateway address: {gateway}")
        active = 1 if is_active else 0
        if active:
            self.db.x("UPDATE networks SET is_active=0")
        if not self.db.scalar("SELECT COUNT(*) FROM networks", default=0):
            active = 1
        new_id = self.db.x(
            "INSERT INTO networks(name, cidr, gateway, iface, ssid, icon, workspace, role, "
            "is_active, is_monitored, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                name[:80], cidr[:64], gateway[:64], str(iface or "")[:40],
                str(ssid or "")[:80], str(icon or "⌂")[:8], str(workspace or "Personal")[:60],
                str(role or "Owner")[:24], active, 1 if is_monitored else 0, now_str(),
            ),
        )
        self.emit("networks_changed", network_id=new_id)
        return new_id

    def update_network(self, network_id: int, **changes: Any) -> tuple[bool, str]:
        """Update allowed fields on a network."""
        row = self.get_network(network_id)
        if row is None:
            return False, "Network not found"
        updates: dict[str, Any] = {}
        for key, value in changes.items():
            if key not in NETWORK_FIELDS:
                continue
            if key == "name":
                value = str(value or "").strip()
                if not value:
                    return False, "Network name cannot be empty"
            elif key == "cidr":
                value = str(value or "").strip()
                if value and not valid_network(value):
                    return False, f"Invalid CIDR: {value}"
            elif key == "gateway":
                value = str(value or "").strip()
                if value and not is_ip(value):
                    return False, f"Invalid gateway: {value}"
            elif key in {"is_active", "is_monitored"}:
                value = 1 if value else 0
            else:
                value = str(value or "")[:80]
            updates[key] = value
        if not updates:
            return True, "No changes"
        if updates.get("is_active") == 1:
            self.db.x("UPDATE networks SET is_active=0")
        assignments = ", ".join(f"{key}=?" for key in updates)
        self.db.x(f"UPDATE networks SET {assignments} WHERE id=?", (*updates.values(), network_id))
        self.emit("networks_changed", network_id=network_id)
        return True, "Network updated"

    def delete_network(self, network_id: int) -> tuple[bool, str]:
        """Delete a network and its data. Keeps at least one active network."""
        row = self.get_network(network_id)
        if row is None:
            return False, "Network not found"
        total = int(self.db.scalar("SELECT COUNT(*) FROM networks", default=0) or 0)
        if total <= 1:
            return False, "Keep at least one network"
        for table in (
            "devices", "scans", "events", "alerts", "schedules", "speed_tests",
            "security_audits", "camera_scans", "reports", "outages", "members",
        ):
            try:
                self.db.x(f"DELETE FROM {table} WHERE network_id=?", (network_id,))
            except Exception:
                log.warning("ignored error", exc_info=True)
        self.db.x(
            "DELETE FROM presence_sessions WHERE device_id NOT IN (SELECT id FROM devices)"
        )
        self.db.x("DELETE FROM networks WHERE id=?", (network_id,))
        if int(row.get("is_active") or 0):
            first = self.db.one("SELECT id FROM networks ORDER BY id LIMIT 1")
            if first:
                self.db.x("UPDATE networks SET is_active=1 WHERE id=?", (first["id"],))
        self.emit("networks_changed", network_id=network_id)
        return True, "Network deleted"

    def set_active_network(self, network_id: int) -> bool:
        """Make one network the active workspace."""
        row = self.get_network(network_id)
        if row is None:
            return False
        self.db.x("UPDATE networks SET is_active=0")
        self.db.x("UPDATE networks SET is_active=1 WHERE id=?", (network_id,))
        self.emit("networks_changed", network_id=network_id)
        return True

    def set_network_monitored(self, network_id: int, monitored: bool) -> None:
        """Toggle monitoring for a network."""
        self.db.x(
            "UPDATE networks SET is_monitored=? WHERE id=?",
            (1 if monitored else 0, network_id),
        )
        self.emit("networks_changed", network_id=network_id)

    # --------------------------------------------------------------- settings
    def set_setting(self, key: str, value: Any) -> tuple[bool, str]:
        """Validate and persist one setting."""
        meta = SETTING_META.get(key)
        if meta is not None:
            kind = meta.get("type", "str")
            if kind == "bool":
                value = bool(value)
            elif kind == "int":
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    return False, f"{meta.get('label', key)} must be a whole number"
                low = meta.get("min")
                high = meta.get("max")
                if low is not None and value < low:
                    return False, f"{meta.get('label', key)} must be at least {low}"
                if high is not None and value > high:
                    return False, f"{meta.get('label', key)} must be at most {high}"
            elif kind == "choice":
                options = meta.get("options") or []
                if value not in options:
                    return False, f"Choose one of: {', '.join(map(str, options))}"
            elif kind == "secret":
                value = str(value or "")
            else:
                value = str(value or "").strip()
                if key == "scan_target" and value and not valid_network(value):
                    return False, "Override target must be a CIDR like 192.168.1.0/24"
                if key == "webhook_url" and value and not value.lower().startswith(("http://", "https://")):
                    return False, "Webhook URL must start with http:// or https://"
                if key == "theme" and not value:
                    return False, "Theme cannot be empty"
        self.settings.set(key, value)
        self.emit("settings_changed", key=key)
        return True, "Saved"

    def reset_settings(self) -> None:
        """Restore every setting to its default."""
        self.settings.reset()
        self.emit("settings_changed", key="*")

    # ----------------------------------------------------------------- devices
    def get_device(self, device_id: int | str) -> dict[str, Any] | None:
        """Return a decorated device row by database id."""
        try:
            row = self.db.one("SELECT * FROM devices WHERE id=?", (int(device_id),))
        except (TypeError, ValueError):
            row = None
        return self._decorate(row) if row else None

    def _decorate(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        device = dict(row)
        device["open_ports"] = _loads(device.get("open_ports"), [])
        device["services"] = _loads(device.get("services"), {})
        device["last_seen_ago"] = ago(device.get("last_seen")) if device.get("last_seen") else "never"
        device["first_seen_ago"] = ago(device.get("first_seen")) if device.get("first_seen") else "never"
        device["port_count"] = len(device["open_ports"])
        device["status_label"] = str(device.get("status") or "offline").title()
        device["network_name"] = str(
            self.db.scalar("SELECT name FROM networks WHERE id=?", (device.get("network_id"),), default="—") or "—"
        )
        return device

    def list_devices(
        self,
        network_id: int | None = None,
        status: str = "all",
        search: str = "",
        include_archived: bool = False,
    ) -> list[dict[str, Any]]:
        """List devices with status filter and free-text search."""
        where: list[str] = []
        params: list[Any] = []
        if network_id is not None:
            where.append("network_id=?")
            params.append(int(network_id))
        status = str(status or "all").strip().lower()
        if status == "online":
            where.append("status='online'")
        elif status == "offline":
            where.append("status!='online'")
            if not include_archived:
                where.append("is_archived=0")
        elif status == "blocked":
            where.append("is_blocked=1")
        elif status == "new":
            where.append("is_new=1")
        elif status == "favorite":
            where.append("is_favorite=1")
        elif status == "cameras":
            where.append("device_type='camera'")
        elif status == "archived":
            where.append("is_archived=1")
        elif status == "risk":
            where.append("risk_level IN ('high','medium')")
        if not include_archived and status not in {"archived"}:
            where.append("is_archived=0")
        search = str(search or "").strip().lower()
        if search:
            like = f"%{search}%"
            where.append(
                "(LOWER(name) LIKE ? OR LOWER(hostname) LIKE ? OR LOWER(ip) LIKE ? "
                "OR LOWER(mac) LIKE ? OR LOWER(vendor) LIKE ? OR LOWER(brand) LIKE ? "
                "OR LOWER(owner) LIKE ? OR LOWER(device_type) LIKE ? OR LOWER(model) LIKE ?)"
            )
            params.extend([like] * 9)
        sql = "SELECT * FROM devices"
        if where:
            sql += " WHERE " + " AND ".join(where)
        rows = [self._decorate(row) for row in self.db.q(sql, tuple(params))]
        devices = [row for row in rows if row is not None]
        order = {"online": 0, "sleeping": 1, "offline": 2, "down": 3}
        devices.sort(
            key=lambda d: (
                0 if d.get("is_favorite") else 1,
                order.get(str(d.get("status")), 4),
                -int(d.get("risk_score") or 0),
                str(d.get("name") or "").lower(),
            )
        )
        return devices

    def find_device(self, ref: Any) -> dict[str, Any] | None:
        """Resolve a device reference: database id, MAC, IP or fuzzy name."""
        if ref is None:
            return None
        text = str(ref).strip()
        if not text:
            return None
        if isinstance(ref, int) or text.isdigit():
            row = self.db.one("SELECT * FROM devices WHERE id=?", (int(text),))
            if row:
                return self._decorate(row)
        mac = normalize_mac(text)
        if mac:
            row = self.db.one(
                "SELECT * FROM devices WHERE mac=? ORDER BY (status='online') DESC, last_seen DESC LIMIT 1",
                (mac,),
            )
            if row:
                return self._decorate(row)
        if is_ip(text):
            row = self.db.one(
                "SELECT * FROM devices WHERE ip=? ORDER BY (status='online') DESC, last_seen DESC LIMIT 1",
                (text,),
            )
            if row:
                return self._decorate(row)
        row = self.db.one(
            "SELECT * FROM devices WHERE LOWER(name)=? OR LOWER(hostname)=? OR LOWER(mac)=? LIMIT 1",
            (text.lower(), text.lower(), text.lower()),
        )
        if row is None:
            like = f"%{text.lower()}%"
            row = self.db.one(
                "SELECT * FROM devices WHERE LOWER(name) LIKE ? OR LOWER(hostname) LIKE ? "
                "OR LOWER(vendor) LIKE ? OR LOWER(owner) LIKE ? ORDER BY last_seen DESC LIMIT 1",
                (like, like, like, like),
            )
        return self._decorate(row) if row else None

    def update_device(self, ref: Any, **changes: Any) -> tuple[bool, str]:
        """Update user-managed fields of a device."""
        device = self.find_device(ref)
        if not device:
            return False, "Device not found"
        updates: dict[str, Any] = {}
        for key, value in changes.items():
            if key not in EDITABLE_DEVICE_FIELDS:
                continue
            if key in {"is_favorite", "is_authorized", "is_archived"}:
                updates[key] = 1 if value else 0
            else:
                text = str(value or "").strip()
                if key == "name" and not text:
                    return False, "Device name cannot be empty"
                if key == "device_type" and text and text not in DEVICE_TYPES:
                    return False, f"Unknown device type: {text}"
                updates[key] = text[:160] if key == "notes" else text[:80]
        if not updates:
            return True, "No changes"
        # Remember what the user changed so scans stop overwriting it.
        custom = set(str(device.get("custom_fields") or "").split(",")) - {""}
        custom |= {key for key in ("name", "device_type", "icon") if key in updates and updates[key] != device.get(key)}
        updates["custom_fields"] = ",".join(sorted(custom))
        assignments = ", ".join(f"{key}=?" for key in updates)
        self.db.x(f"UPDATE devices SET {assignments} WHERE id=?", (*updates.values(), device["id"]))
        self.emit("devices_changed", device_id=device["id"])
        return True, "Device updated"

    def add_device(
        self,
        name: str,
        ip: str = "",
        mac: str = "",
        device_type: str = "unknown",
        owner: str = "Unassigned",
        notes: str = "",
        network_id: int | None = None,
    ) -> tuple[bool, str, int]:
        """Create a user-managed device entry in a network."""
        name = str(name or "").strip()
        if not name:
            return False, "Device name is required", 0
        ip = str(ip or "").strip()
        if ip and not is_ip(ip):
            return False, f"Invalid IP address: {ip}", 0
        net = self._network(network_id)
        if net is None:
            return False, "No network configured", 0
        net_id = int(net["id"])
        raw_mac = str(mac or "").strip()
        mac = normalize_mac(raw_mac) if raw_mac else ""
        if raw_mac and not mac:
            return False, f"Invalid MAC address: {raw_mac}", 0
        if mac:
            dup = self.db.one(
                "SELECT id FROM devices WHERE network_id=? AND mac=?", (net_id, mac)
            )
            if dup:
                return False, f"A device with MAC {mac} already exists", 0
        else:
            if ip:
                parts = ip.split(".")
                tail = ".".join(f"{int(part):02X}" for part in parts[-3:]) if len(parts) == 4 else ""
                seed = tail.replace(".", ":")
            else:
                seed = secrets.token_hex(3).upper()
                seed = ":".join(seed[i:i + 2] for i in range(0, 6, 2))
            if not seed:
                return False, "Invalid IP address", 0
            candidate = f"{PLACEHOLDER_MAC}{seed}".lower()
            while self.db.one(
                "SELECT id FROM devices WHERE network_id=? AND mac=?", (net_id, candidate)
            ):
                extra = secrets.token_hex(3).upper()
                candidate = (PLACEHOLDER_MAC + ":".join(extra[i:i + 2] for i in range(0, 6, 2))).lower()
            mac = candidate
        device_type = str(device_type or "unknown").strip().lower()
        if device_type not in DEVICE_TYPES:
            return False, f"Unknown device type: {device_type}", 0
        icon_default = {
            "router": "▤", "laptop": "▭", "desktop": "▣", "computer": "▣",
            "phone": "▯", "tablet": "▭", "tv": "▬", "camera": "◉",
            "printer": "⎙", "console": "◘", "speaker": "♪", "iot": "◈",
            "smart-home": "◈", "nas": "▥", "server": "▤", "wearable": "◌",
            "network": "⌘", "unknown": "▪",
        }.get(device_type, "▪")
        stamp = now_str()
        try:
            device_id = self.db.x(
                "INSERT INTO devices(network_id, mac, ip, hostname, name, vendor, brand, model, "
                "os_name, device_type, icon, first_seen, last_seen, status, is_new, is_favorite, "
                "is_blocked, block_source, is_authorized, is_archived, owner, group_name, notes, "
                "open_ports, services, risk_score, risk_level, last_scan_id, custom_fields) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    net_id, mac, ip, "", name[:80], "", "", "", "", device_type,
                    icon_default, stamp, stamp, "offline", 1, 0, 0, "", 1, 0,
                    str(owner or "Unassigned")[:80], "", str(notes or "")[:160],
                    "[]", "{}", 0, "low", None, "name" if device_type == "unknown" else "device_type,icon,name",
                ),
            )
        except Exception as exc:
            return False, f"Could not add device: {exc}", 0
        self._add_event(
            net_id, device_id, "action", "info",
            f"Device added: {name}",
            f"{ip or 'no address'} · {mac} · manual entry",
        )
        self.emit("devices_changed", device_id=device_id)
        return True, f"Added {name}", device_id

    def forget_device(self, ref: Any) -> tuple[bool, str]:
        """Remove a device from inventory (block rule is removed first)."""
        device = self.find_device(ref)
        if not device:
            return False, "Device not found"
        if int(device.get("is_blocked") or 0):
            try:
                self.access.unblock(device)
            except Exception:
                log.warning("ignored error", exc_info=True)
        self.db.x("DELETE FROM presence_sessions WHERE device_id=?", (device["id"],))
        self.db.x("DELETE FROM schedules WHERE device_id=?", (device["id"],))
        self.db.x("DELETE FROM devices WHERE id=?", (device["id"],))
        self.emit("devices_changed", device_id=device["id"])
        return True, f"Removed {device.get('name')} from inventory"

    def scan_device_ports(self, ref: Any, mode: str = "basic") -> dict[str, Any]:
        """Probe TCP ports on one device and merge the findings into the DB."""
        device = self.find_device(ref)
        if not device:
            return {"ok": False, "error": "Device not found", "ports": [], "open_ports": {}}
        ip = str(device.get("ip") or "")
        if not ip:
            return {"ok": False, "error": "Device has no IP address", "ports": [], "open_ports": {}}
        result = diagnostics.port_scan(ip, mode=mode)
        open_ports = result.get("open_ports") or {}
        if open_ports:
            checked = set(EXTRA_HIGH_PORTS if mode == "advanced" else diagnostics.BASIC_PORTS)
            ports, services = _merge_ports(device, open_ports, checked)
            score, level = risk_from_ports({int(p): services.get(str(p), "open") for p in ports})
            self.db.x(
                "UPDATE devices SET open_ports=?, services=?, risk_score=?, risk_level=? WHERE id=?",
                (_json_text(ports), _json_text(services), score, level, device["id"]),
            )
            self._add_event(
                device["network_id"], device["id"], "port_scan", "info",
                f"Port scan: {device['name']}",
                f"{len(open_ports)} open port(s): {', '.join(sorted(open_ports, key=lambda x: int(x))[:12])}",
            )
            self.emit("devices_changed", device_id=device["id"])
        result["device"] = self.get_device(device["id"])
        return result

    def counts(self, network_id: int | None = None) -> dict[str, int]:
        """Device counts by status for the dashboard and sidebar."""
        where = "WHERE network_id=?" if network_id is not None else ""
        params: tuple[Any, ...] = (int(network_id),) if network_id is not None else ()
        row = self.db.one(
            f"SELECT COUNT(*) AS total, "
            f"SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) AS online, "
            f"SUM(CASE WHEN status!='online' THEN 1 ELSE 0 END) AS offline, "
            f"SUM(CASE WHEN is_blocked=1 THEN 1 ELSE 0 END) AS blocked, "
            f"SUM(CASE WHEN is_new=1 THEN 1 ELSE 0 END) AS new, "
            f"SUM(CASE WHEN device_type='camera' THEN 1 ELSE 0 END) AS cameras, "
            f"SUM(CASE WHEN is_favorite=1 THEN 1 ELSE 0 END) AS favorites, "
            f"SUM(CASE WHEN risk_level='high' THEN 1 ELSE 0 END) AS high_risk, "
            f"SUM(CASE WHEN risk_level='medium' THEN 1 ELSE 0 END) AS medium_risk, "
            f"SUM(CASE WHEN is_archived=1 THEN 1 ELSE 0 END) AS archived "
            f"FROM devices {where}",
            params,
        ) or {}
        counts = {key: int(value or 0) for key, value in row.items()}
        counts.setdefault("total", 0)
        return counts

    # ------------------------------------------------------------ events/alerts
    def _add_event(
        self,
        network_id: int | None,
        device_id: int | None,
        kind: str,
        severity: str,
        title: str,
        detail: str = "",
    ) -> int:
        log.info("%s: %s %s", kind, title, detail)
        event_id = self.db.x(
            "INSERT INTO events(network_id, device_id, kind, severity, title, detail, created_at, read) "
            "VALUES (?,?,?,?,?,?,?,0)",
            (
                int(network_id or 1), device_id, str(kind or "info"),
                str(severity or "info"), str(title or "")[:200],
                str(detail or "")[:2000], now_str(),
            ),
        )
        return event_id

    def events(self, limit: int = 50, network_id: int | None = None) -> list[dict[str, Any]]:
        """Recent timeline events, newest first."""
        limit = max(1, min(int(limit or 50), 500))
        params: list[Any] = []
        where = ""
        if network_id is not None:
            where = "WHERE e.network_id=?"
            params.append(int(network_id))
        rows = self.db.q(
            f"SELECT e.*, d.name AS device_name, d.mac AS device_mac "
            f"FROM events e LEFT JOIN devices d ON d.id=e.device_id "
            f"{where} ORDER BY e.id DESC LIMIT ?",
            (*params, limit),
        )
        for row in rows:
            row["ago"] = ago(row.get("created_at"))
            row["when"] = local_ts(row.get("created_at"))
        return rows

    def _add_alert(
        self,
        network_id: int | None,
        device_id: int | None,
        kind: str,
        severity: str,
        title: str,
        message: str = "",
        *,
        notify: bool = True,
    ) -> int:
        severity = severity if severity in ALERT_SEVERITIES else "info"
        alert_id = self.db.x(
            "INSERT INTO alerts(network_id, device_id, kind, severity, title, message, created_at, read, acknowledged) "
            "VALUES (?,?,?,?,?,?,?,0,0)",
            (
                int(network_id or 1), device_id, str(kind or "system"), severity,
                str(title or "")[:200], str(message or "")[:2000], now_str(),
            ),
        )
        self._add_event(
            network_id, device_id, "alert",
            "warn" if severity in {"warning", "error"} else "info",
            title, message,
        )
        if notify:
            alert = self.db.one("SELECT * FROM alerts WHERE id=?", (alert_id,))
            results: list[dict[str, Any]] = []
            try:
                results = self.notifier.send(alert or {}, self.settings)
            except Exception as exc:
                results = [{"channel": "notifier", "ok": False, "detail": str(exc)[:200]}]
            level = SEVERITY_TO_LEVEL.get(severity, "info")
            self.emit("notification", level=level, content=title, alert_id=alert_id, results=results)
        self.emit("alert_created", alert_id=alert_id)
        return alert_id

    def alerts(
        self,
        limit: int = 50,
        network_id: int | None = None,
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Recent alerts from the local inbox, newest first."""
        limit = max(1, min(int(limit or 50), 500))
        where: list[str] = []
        params: list[Any] = []
        if network_id is not None:
            where.append("a.network_id=?")
            params.append(int(network_id))
        if unread_only:
            where.append("a.read=0")
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.db.q(
            f"SELECT a.*, d.name AS device_name, d.mac AS device_mac, d.ip AS device_ip "
            f"FROM alerts a LEFT JOIN devices d ON d.id=a.device_id "
            f"{clause} ORDER BY a.id DESC LIMIT ?",
            (*params, limit),
        )
        for row in rows:
            row["ago"] = ago(row.get("created_at"))
            row["when"] = local_ts(row.get("created_at"))
            row["is_read"] = bool(row.get("read"))
        return rows

    def unread_alert_count(self, network_id: int | None = None) -> int:
        """Number of unread alerts."""
        if network_id is None:
            return int(self.db.scalar("SELECT COUNT(*) FROM alerts WHERE read=0", default=0) or 0)
        return int(
            self.db.scalar(
                "SELECT COUNT(*) FROM alerts WHERE read=0 AND network_id=?",
                (int(network_id),), default=0,
            ) or 0
        )

    def mark_alert_read(self, alert_id: int) -> bool:
        """Mark one alert as read."""
        try:
            self.db.x("UPDATE alerts SET read=1 WHERE id=?", (int(alert_id),))
        except (TypeError, ValueError):
            return False
        self.emit("alerts_changed")
        return True

    def mark_all_alerts_read(self, network_id: int | None = None) -> int:
        """Mark all (or one network's) alerts as read."""
        if network_id is None:
            changed = int(self.db.scalar("SELECT COUNT(*) FROM alerts WHERE read=0", default=0) or 0)
            self.db.x("UPDATE alerts SET read=1 WHERE read=0")
        else:
            changed = int(
                self.db.scalar(
                    "SELECT COUNT(*) FROM alerts WHERE read=0 AND network_id=?",
                    (int(network_id),), default=0,
                ) or 0
            )
            self.db.x("UPDATE alerts SET read=1 WHERE read=0 AND network_id=?", (int(network_id),))
        self.emit("alerts_changed")
        return changed

    def delete_alert(self, alert_id: int) -> None:
        """Delete an alert from the inbox."""
        try:
            self.db.x("DELETE FROM alerts WHERE id=?", (int(alert_id),))
        except (TypeError, ValueError):
            return
        self.emit("alerts_changed")

    # ----------------------------------------------------------------- scanning
    def import_legacy(self, path: Path) -> int:
        """Copy devices from a NetAlertZ 1.x database, which is left untouched."""
        network = self.active_network()
        if network is None:
            return 0
        source = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
        try:
            rows = [dict(row) for row in source.execute("SELECT * FROM devices")]
        finally:
            source.close()
        count = 0
        for row in rows:
            mac = normalize_mac(row.get("mac"))
            if not mac:
                continue
            kind = str(row.get("type") or "").strip().lower()
            kind = kind if kind in DEVICE_TYPES else "unknown"
            custom = [key for key, keep in (
                ("device_type", kind != "unknown"), ("name", row.get("name_source") not in (None, "", "auto")),
            ) if keep]
            count += self.db.executemany(
                "INSERT OR IGNORE INTO devices(network_id, mac, ip, name, vendor, model, device_type, "
                "first_seen, last_seen, is_favorite, is_archived, owner, group_name, notes, custom_fields) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(
                    network["id"], mac, row.get("ip") or "", row.get("name") or mac, row.get("vendor") or "",
                    row.get("model") or "", kind, row.get("first_seen") or "", row.get("last_seen") or "",
                    int(row.get("favorite") or 0), int(row.get("archived") or 0), row.get("owner") or "Unassigned",
                    row.get("group_name") or "", row.get("comments") or "", ",".join(custom),
                )],
            )
        self._add_event(network["id"], None, "action", "info", f"Imported {count} device(s) from NetAlertZ 1.x", str(path))
        return count

    @property
    def scanning(self) -> bool:
        """Whether a discovery scan is currently running."""
        return bool(self._scanning)

    def scans(self, limit: int = 20, network_id: int | None = None) -> list[dict[str, Any]]:
        """Recent scan runs."""
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM scans {where} ORDER BY id DESC LIMIT ?",
            (*params, max(1, int(limit or 20))),
        )
        for row in rows:
            row["ago"] = ago(row.get("started_at"))
        return rows

    def last_scan(self, network_id: int | None = None) -> dict[str, Any] | None:
        """Most recent scan run."""
        rows = self.scans(limit=1, network_id=network_id)
        return rows[0] if rows else None

    def _reconcile(
        self,
        network: dict[str, Any],
        records: list[dict[str, Any]],
        scan_id: int,
    ) -> dict[str, int]:
        """Merge discovered hosts into inventory and emit transitions."""
        net_id = int(network["id"])
        existing_rows = self.db.q("SELECT * FROM devices WHERE network_id=?", (net_id,))
        existing = {str(row["mac"]): row for row in existing_rows}
        first_scan = not any(row["last_scan_id"] for row in existing_rows)
        checked_ports = ROUTINE_PORTS if self.settings.get_bool("probe_ports", True) else set()
        joined: list[tuple[int, str, str]] = []
        left: list[tuple[int, str, str]] = []
        seen: set[str] = set()
        new_count = 0
        online_count = 0
        alerts_fired = 0
        auto_block = self.settings.get_bool("auto_block_unknown", False)
        alert_new = self.settings.get_bool("alert_new_device", True)
        alert_offline = self.settings.get_bool("alert_offline", True)
        alert_online = self.settings.get_bool("alert_online", False)
        alert_risk = self.settings.get_bool("alert_risk", True)
        stamp = now_str()

        for record in records:
            mac = normalize_mac(record.get("mac")) or str(record.get("mac") or "")
            if not mac:
                continue
            if mac in seen:
                # Some discovery backends report the same MAC on several IPs
                # (router proxy ARP, multiple interfaces). Keep the first row.
                continue
            ip = str(record.get("ip") or "")
            ports = record.get("ports") or {}
            services = {str(port): str(service) for port, service in ports.items()}
            port_list = sorted({int(port) for port in services if str(port).isdigit()})
            risk_score = int(record.get("risk_score") or 0)
            risk_level = str(record.get("risk_level") or "low")
            row = existing.get(mac)
            if row is None and ip:
                row = self._adopt(existing, seen, mac, ip)
                mac = str(row["mac"]) if row else mac
                if mac in seen:
                    continue
            seen.add(mac)
            online_count += 1
            if row is None:
                new_count += 1
                data = {
                    "name": str(record.get("name") or "Unknown device")[:80],
                    "hostname": str(record.get("hostname") or "")[:120],
                    "vendor": str(record.get("vendor") or "")[:80],
                    "brand": str(record.get("brand") or "")[:80],
                    "model": str(record.get("model") or "")[:80],
                    "os_name": str(record.get("os_name") or "")[:80],
                    "device_type": str(record.get("device_type") or "unknown"),
                    "icon": str(record.get("icon") or "▪"),
                }
                device_id = self.db.x(
                    "INSERT INTO devices(network_id, mac, ip, hostname, name, vendor, brand, model, os_name, "
                    "device_type, icon, first_seen, last_seen, status, is_new, is_authorized, owner, group_name, "
                    "notes, open_ports, services, risk_score, risk_level, last_scan_id) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        net_id, mac, ip, data["hostname"], data["name"], data["vendor"], data["brand"],
                        data["model"], data["os_name"], data["device_type"], data["icon"], stamp, stamp,
                        "online", 1, 0, "Unassigned", "", "", _json_text(port_list), _json_text(services),
                        risk_score, risk_level, scan_id,
                    ),
                )
                self.db.x(
                    "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,0)",
                    (device_id, stamp, ""),
                )
                self._add_event(
                    net_id, device_id, "new_device", "info",
                    f"New device: {data['name']}",
                    f"{ip} · {mac}" + (f" · {data['vendor']}" if data["vendor"] else ""),
                )
                if alert_new:
                    joined.append((
                        device_id, data["name"],
                        f"{ip} · {mac} · {data['vendor'] or 'unknown vendor'} appeared on {network.get('name', 'the network')}.",
                    ))
                # The first scan is the baseline: blocking it would block the whole home.
                if auto_block and not first_scan and not record.get("is_gateway") and not record.get("is_local"):
                    result = self.block_device(device_id, source="auto")
                    if not result.get("ok"):
                        self._add_event(
                            net_id, device_id, "block_failed", "warn",
                            f"Auto Block could not block {data['name']}", str(result.get("message") or ""),
                        )
                continue

            device_id = int(row["id"])
            old_status = str(row.get("status") or "offline")
            old_risk = str(row.get("risk_level") or "low")
            # Preserve a user-assigned name; update when the current one is generic.
            old_name = str(row.get("name") or "")
            new_name = str(record.get("name") or old_name)
            custom = str(row.get("custom_fields") or "").split(",")
            keep_name = "name" in custom or old_name and not old_name.startswith("Unknown device") and not old_name.startswith("ip:")
            name = old_name if keep_name else (new_name or old_name or "Unknown device")
            found_type = str(record.get("device_type") or "unknown")
            keep_type = "device_type" in custom or found_type == "unknown"
            port_list, services = _merge_ports(row, services, checked_ports)
            risk_score, risk_level = risk_from_ports({port: "" for port in port_list})
            self.db.x(
                "UPDATE devices SET ip=?, hostname=?, name=?, vendor=?, brand=?, model=?, os_name=?, "
                "device_type=?, icon=?, last_seen=?, status='online', is_new=0, missed_scans=0, open_ports=?, services=?, "
                "risk_score=?, risk_level=?, last_scan_id=? WHERE id=?",
                (
                    ip, str(record.get("hostname") or row.get("hostname") or "")[:120], name[:80],
                    str(record.get("vendor") or row.get("vendor") or "")[:80],
                    str(record.get("brand") or row.get("brand") or "")[:80],
                    str(record.get("model") or row.get("model") or "")[:80],
                    str(record.get("os_name") or row.get("os_name") or "")[:80],
                    str(row.get("device_type") or "unknown") if keep_type else found_type,
                    str(row.get("icon") or "▪") if keep_type or "icon" in custom else str(record.get("icon") or "▪"),
                    stamp, _json_text(port_list), _json_text(services),
                    risk_score, risk_level, scan_id, device_id,
                ),
            )
            if int(row.get("is_blocked") or 0) and ip and ip != str(row.get("ip") or ""):
                self._move_block(device_id)
            if old_status != "online":
                self._add_event(
                    net_id, device_id, "online", "info",
                    f"{name} is online", f"{ip} · {mac}",
                )
                if alert_online:
                    self._add_alert(
                        net_id, device_id, "device_online", "info",
                        f"{name} is back online", f"{ip} · {mac} reconnected.",
                    )
                    alerts_fired += 1
                open_session = self.db.one(
                    "SELECT id FROM presence_sessions WHERE device_id=? AND ended_at='' ORDER BY id DESC LIMIT 1",
                    (device_id,),
                )
                if open_session is None:
                    self.db.x(
                        "INSERT INTO presence_sessions(device_id, started_at, ended_at, minutes) VALUES (?,?,?,0)",
                        (device_id, stamp, ""),
                    )
            if risk_level == "high" and old_risk != "high" and alert_risk:
                self._add_alert(
                    net_id, device_id, "device_risk", "error",
                    f"High risk device: {name}",
                    f"{ip} exposes risky services ({', '.join(str(p) for p in port_list[:8]) or 'open ports'}).",
                )
                alerts_fired += 1

        # Devices that were not discovered this run go offline.
        for mac, row in existing.items():
            if mac in seen:
                continue
            if str(row.get("status") or "offline") == "offline":
                continue
            if int(row.get("is_archived") or 0):
                continue
            device_id = int(row["id"])
            missed = int(row.get("missed_scans") or 0) + 1
            if missed < OFFLINE_AFTER_MISSES:
                self.db.x("UPDATE devices SET missed_scans=? WHERE id=?", (missed, device_id))
                continue
            name = str(row.get("name") or mac)
            self.db.x(
                "UPDATE devices SET status='offline', is_new=0, missed_scans=0 WHERE id=?",
                (device_id,),
            )
            self._close_presence(device_id, str(row.get("last_seen") or stamp))
            self._add_event(
                net_id, device_id, "offline", "warn",
                f"{name} went offline", f"{row.get('ip') or '—'} · {mac}",
            )
            if alert_offline:
                left.append((
                    device_id, name,
                    f"{row.get('ip') or '—'} · {mac} is no longer responding on {network.get('name', 'the network')}.",
                ))

        alerts_fired += self._alert_batch(
            net_id, joined, "new_device", "New device joined", "new devices joined", summary=first_scan,
        )
        alerts_fired += self._alert_batch(
            net_id, left, "device_offline", "Device went offline", "devices went offline",
        )
        return {"found": len(records), "new": new_count, "online": online_count, "alerts": alerts_fired}

    def _alert_batch(
        self, net_id: int, items: list[tuple[int, str, str]], kind: str,
        single: str, plural: str, summary: bool = False,
    ) -> int:
        """Alert per device, or once for all of them when there are many."""
        if len(items) > (0 if summary else MAX_SINGLE_ALERTS):
            names = ", ".join(name for _, name, _ in items)
            title = f"Network baseline: {len(items)} device(s) found" if summary else f"{len(items)} {plural}"
            self._add_alert(net_id, None, kind, "info" if summary else "warning", title, names)
            return 1
        for device_id, name, detail in items:
            self._add_alert(net_id, device_id, kind, "warning", f"{single}: {name}", detail)
        return len(items)

    def _adopt(
        self, existing: dict[str, dict[str, Any]], seen: set[str], mac: str, ip: str
    ) -> dict[str, Any] | None:
        """Match a record to a known device by IP when one side has no real MAC."""
        def is_fake(value: str) -> bool:
            return value.lower().startswith((PLACEHOLDER_MAC, "ip:"))

        for old_mac, row in list(existing.items()):
            if row.get("ip") != ip or old_mac in seen:
                continue
            if is_fake(mac):
                return row  # ARP gave no MAC this time; keep the known one
            if is_fake(old_mac):
                self.db.x("UPDATE devices SET mac=? WHERE id=?", (mac, row["id"]))
                self.db.x("UPDATE OR REPLACE block_rules SET mac=? WHERE mac=?", (mac, old_mac))
                del existing[old_mac]
                row["mac"] = mac
                existing[mac] = row
                return row
        return None

    def _move_block(self, device_id: int) -> None:
        """Firewall rules match an IP: follow the device to its new address."""
        device = self.get_device(device_id) or {}
        result = self.access.unblock(device)  # removes the rule stored for the old IP
        if result.get("ok"):
            result = self.access.block(device, source=str(device.get("block_source") or "manual"))
            if not result.get("ok"):
                self.db.x("UPDATE devices SET is_blocked=0, block_source='' WHERE id=?", (device_id,))
        self._add_event(
            device.get("network_id"), device_id, "blocked" if result.get("ok") else "block_failed",
            "info" if result.get("ok") else "warn",
            f"Address changed for blocked device {device.get('name')}", str(result.get("message") or ""),
        )

    def _close_presence(self, device_id: int, stamp: str) -> None:
        """Close the open presence session for a device and compute minutes."""
        session = self.db.one(
            "SELECT id, started_at FROM presence_sessions WHERE device_id=? AND ended_at='' ORDER BY id DESC LIMIT 1",
            (device_id,),
        )
        if not session:
            return
        started = parse_ts(session.get("started_at"))
        ended = parse_ts(stamp) or now()
        minutes = max(0, int((ended - started).total_seconds() // 60)) if started else 0
        self.db.x(
            "UPDATE presence_sessions SET ended_at=?, minutes=? WHERE id=?",
            (stamp, minutes, session["id"]),
        )

    def scan(self, network_id: int | None = None, trigger: str = "manual") -> dict[str, Any]:
        """Run a synchronous discovery scan and reconcile inventory."""
        network = self._network(network_id)
        if network is None:
            return {"ok": False, "message": "No network configured", "found": 0, "new": 0}
        net_id = int(network["id"])
        with self._scan_lock:
            if self._scanning:
                return {"ok": False, "message": "A scan is already running", "found": 0, "new": 0}
            self._scanning = True
        self.scan_progress = "Starting discovery…"
        started_stamp = now_str()
        started_clock = time.monotonic()
        scan_id = self.db.x(
            "INSERT INTO scans(network_id, started_at, trigger, method, status, message) "
            "VALUES (?,?,?,?,?,?)",
            (net_id, started_stamp, str(trigger or "manual"), self.scanner.effective_method(), "running", ""),
        )
        self.emit("scan_start", network_id=net_id, scan_id=scan_id, trigger=trigger)

        def progress(message: str) -> None:
            self.scan_progress = str(message)
            self.emit("scan_progress", message=str(message))

        try:
            records = self.scanner.discover(
                network=network, progress=progress
            )
            summary = self._reconcile(network, records, scan_id)
            duration_ms = int((time.monotonic() - started_clock) * 1000)
            finished = now_str()
            self.db.x(
                "UPDATE scans SET finished_at=?, method=?, hosts_found=?, new_devices=?, duration_ms=?, "
                "status='ok', message=? WHERE id=?",
                (
                    finished, self.scanner.effective_method(), summary["found"], summary["new"],
                    duration_ms, f"{summary['found']} hosts · {summary['new']} new", scan_id,
                ),
            )
            self.db.x("UPDATE networks SET last_scan_at=? WHERE id=?", (finished, net_id))
            result = {
                "ok": True,
                "scan_id": scan_id,
                "network_id": net_id,
                "found": summary["found"],
                "new": summary["new"],
                "online": summary["online"],
                "alerts": summary["alerts"],
                "duration_ms": duration_ms,
                "duration": round(duration_ms / 1000, 2),
                "message": f"Scan complete · {summary['found']} found · {summary['new']} new",
            }
            self.emit("scan_done", summary=result, network_id=net_id)
            return result
        except Exception as exc:
            duration_ms = int((time.monotonic() - started_clock) * 1000)
            message = str(exc) or exc.__class__.__name__
            log.exception("scan failed")
            self.db.x(
                "UPDATE scans SET finished_at=?, duration_ms=?, status='error', message=? WHERE id=?",
                (now_str(), duration_ms, message[:500], scan_id),
            )
            self._add_event(
                net_id, None, "scan_error", "warn",
                "Discovery scan failed", message[:500],
            )
            self.emit("scan_error", message=message, network_id=net_id)
            return {"ok": False, "scan_id": scan_id, "network_id": net_id, "message": message, "found": 0, "new": 0}
        finally:
            self.scan_progress = ""
            self._scanning = False

    def scan_async(self, network_id: int | None = None, trigger: str = "manual") -> bool:
        """Start a scan in a daemon thread. Returns False if one is running."""
        if self._scanning:
            return False
        thread = threading.Thread(
            target=self.scan,
            kwargs={"network_id": network_id, "trigger": trigger},
            name="fingtu-scan",
            daemon=True,
        )
        thread.start()
        return True

    # ------------------------------------------------------------- block control
    def block_device(self, ref: Any, source: str = "manual") -> dict[str, Any]:
        """Block a device using the OS firewall adapter (or demo simulation)."""
        device = self.find_device(ref)
        if device is None:
            return {
                "ok": False, "message": f"Device not found: {ref}", "backend": "none",
                "simulated": False, "device": None,
            }
        if int(device.get("is_blocked") or 0):
            return {
                "ok": True, "message": f"{device.get('name')} is already blocked.",
                "backend": "existing", "simulated": self.access.demo_mode(), "device": device,
            }
        result = self.access.block(device, source=source)
        if result.get("ok"):
            self.db.x(
                "UPDATE devices SET is_blocked=1, block_source=? WHERE id=?",
                (str(source or "manual")[:40], device["id"]),
            )
            self._add_event(
                device["network_id"], device["id"], "blocked", "warn",
                f"Blocked {device.get('name')}", str(result.get("message") or ""),
            )
            if source != "auto":
                self._add_alert(
                    device["network_id"], device["id"], "access", "info",
                    f"Device blocked: {device.get('name')}",
                    str(result.get("message") or ""),
                    notify=False,
                )
            self.emit("devices_changed", device_id=device["id"])
        else:
            self._add_event(
                device["network_id"], device["id"], "block_failed", "warn",
                f"Could not block {device.get('name')}", str(result.get("message") or ""),
            )
        result = dict(result)
        result["device"] = self.get_device(device["id"])
        return result

    def unblock_device(self, ref: Any) -> dict[str, Any]:
        """Remove a block rule from a device."""
        device = self.find_device(ref)
        if device is None:
            return {
                "ok": False, "message": f"Device not found: {ref}", "backend": "none",
                "simulated": False, "device": None,
            }
        if not int(device.get("is_blocked") or 0):
            rule = self.db.one("SELECT * FROM block_rules WHERE mac=?", (device["mac"],))
            if rule is None:
                return {
                    "ok": True, "message": f"{device.get('name')} is not blocked.",
                    "backend": "none", "simulated": self.access.demo_mode(), "device": device,
                }
        result = self.access.unblock(device)
        if result.get("ok"):
            self.db.x(
                "UPDATE devices SET is_blocked=0, block_source='' WHERE id=?",
                (device["id"],),
            )
            self._add_event(
                device["network_id"], device["id"], "unblocked", "info",
                f"Unblocked {device.get('name')}", str(result.get("message") or ""),
            )
            self.emit("devices_changed", device_id=device["id"])
        result = dict(result)
        result["device"] = self.get_device(device["id"])
        return result

    # ------------------------------------------------------------- router block
    def _gateway_device(self) -> dict[str, Any] | None:
        """The device row for the gateway, used to detect the router brand."""
        gateway = str((self.active_network() or {}).get("gateway") or "")
        row = self.db.one("SELECT * FROM devices WHERE ip=? ORDER BY id LIMIT 1", (gateway,)) if gateway else None
        return row or self.db.one("SELECT * FROM devices WHERE device_type='router' ORDER BY id LIMIT 1")

    def _router_target(self) -> tuple[str, str | None]:
        """Return the (host, brand) to control, from settings or auto-detection."""
        host = str(self.settings.get("router_host") or "").strip()
        if not host:
            host = str((self.active_network() or {}).get("gateway") or "") or default_gateway()[0]
        brand = str(self.settings.get("router_brand") or "").strip().lower() or None
        if not brand:
            gateway = self._gateway_device() or {}
            brand = routers.detect_brand(
                gateway.get("vendor"), gateway.get("hostname"), gateway.get("model"), gateway.get("name"),
            )
        return host, brand

    def _router_login(self, host: str, brand: str) -> routers.RouterBlocker:
        """Log in to the router, reusing a recent session for bursts of changes."""
        cache = self._router_cache
        if cache and cache[0] == (host, brand) and (time.monotonic() - cache[1]) < 20:
            return cache[2]
        blocker = routers.connect(
            host, brand,
            password=str(self.settings.get("router_password") or ""),
            username=str(self.settings.get("router_username") or "admin"),
        )
        self._router_cache = ((host, brand), time.monotonic(), blocker)
        return blocker

    def router_result(self, device: dict[str, Any], action: str, source: str) -> dict[str, Any] | None:
        """Apply block/unblock on the router. None means 'not my job, use the OS adapter'."""
        if not self.settings.get_bool("router_block"):
            return None
        gateway = str((self.active_network() or {}).get("gateway") or "")
        ip = str(device.get("ip") or "")
        is_router = (
            device.get("is_gateway") or device.get("is_local")
            or str(device.get("device_type") or "") == "router"
            or (ip and ip in {gateway, diagnostics.local_ip_for()})
        )
        if is_router:
            return None  # never lock the router or this machine out through itself
        mac = normalize_mac(device.get("mac")) or str(device.get("mac") or "")
        host, brand = self._router_target()
        backend = f"router:{brand}" if brand else "router"
        if not mac or mac.lower().startswith((PLACEHOLDER_MAC, "ip:")):
            return {"ok": False, "message": "Router blocking needs the device's real MAC; wait for a scan.",
                    "backend": backend, "simulated": False}
        if brand is None:
            return {"ok": False, "backend": "router", "simulated": False, "unsupported": True,
                    "message": "Router brand not recognised; set it in Settings → Access control."}
        try:
            getattr(self._router_login(host, brand), action)(mac)
        except routers.RouterAuthError:
            self._router_cache = None
            return {"ok": False, "needs_password": True, "brand": brand, "backend": backend, "simulated": False,
                    "message": f"The {brand} router needs its admin password — enter it to continue."}
        except routers.RouterError as exc:
            self._router_cache = None
            log.warning("router %s failed: %s", action, exc)
            return {"ok": False, "backend": backend, "simulated": False,
                    "message": f"Could not reach the {brand} router at {host}: {exc}"}
        name = device.get("name") or mac
        if action == "block":
            self.access._record_rule(mac, str(device.get("ip") or ""), backend, source)
            return {"ok": True, "backend": backend, "simulated": False,
                    "message": f"{name} blocked on the {brand} router — no internet access."}
        self.access._delete_rule(mac)
        return {"ok": True, "backend": backend, "simulated": False,
                "message": f"{name} unblocked on the {brand} router."}

    def block_rules(self) -> list[dict[str, Any]]:
        """Installed firewall rules tracked in the database."""
        rows = self.db.q("SELECT * FROM block_rules ORDER BY created_at DESC")
        for row in rows:
            device = self.find_device(row.get("mac"))
            row["device_name"] = device.get("name") if device else ""
            row["ago"] = ago(row.get("created_at"))
        return rows

    # ------------------------------------------------------------------ presence
    def presence_sessions(
        self, limit: int = 100, device_id: int | None = None, network_id: int | None = None
    ) -> list[dict[str, Any]]:
        """Recent presence sessions joined with device names."""
        where: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            where.append("s.device_id=?")
            params.append(int(device_id))
        if network_id is not None:
            where.append("d.network_id=?")
            params.append(int(network_id))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.db.q(
            f"SELECT s.*, d.name AS device_name, d.mac AS device_mac, d.owner AS owner, "
            f"d.device_type AS device_type, d.network_id AS network_id "
            f"FROM presence_sessions s JOIN devices d ON d.id=s.device_id "
            f"{clause} ORDER BY s.id DESC LIMIT ?",
            (*params, max(1, int(limit or 100))),
        )
        now_dt = now()
        for row in rows:
            started = parse_ts(row.get("started_at"))
            ended = parse_ts(row.get("ended_at")) if row.get("ended_at") else None
            if started and ended is None:
                minutes = max(0, int((now_dt - started).total_seconds() // 60))
                row["active"] = True
            else:
                minutes = int(row.get("minutes") or 0)
                if not minutes and started and ended:
                    minutes = max(0, int((ended - started).total_seconds() // 60))
                row["active"] = False
            row["live_minutes"] = minutes
            row["duration_text"] = human_duration(minutes * 60)
            row["started_ago"] = ago(row.get("started_at"))
            row["is_open"] = not bool(row.get("ended_at"))
        return rows

    def people(self) -> list[dict[str, Any]]:
        """People list with assigned-device and presence counts."""
        rows = self.db.q("SELECT * FROM people ORDER BY name COLLATE NOCASE")
        month_prefix = now().strftime("%Y-%m")
        for row in rows:
            devices = self.db.q(
                "SELECT id, status FROM devices WHERE owner=? AND is_archived=0",
                (row["name"],),
            )
            row["device_count"] = len(devices)
            row["online_count"] = sum(1 for d in devices if d.get("status") == "online")
            minutes_row = self.db.one(
                "SELECT COALESCE(SUM(s.minutes), 0) AS mins FROM presence_sessions s "
                "JOIN devices d ON d.id=s.device_id WHERE d.owner=? AND s.ended_at!='' "
                "AND substr(s.started_at, 1, 7)=?",
                (row["name"], month_prefix),
            ) or {}
            row["month_minutes"] = int(minutes_row.get("mins") or 0)
            row["month_text"] = human_duration(row["month_minutes"] * 60)
            row["created_ago"] = ago(row.get("created_at"))
        return rows

    def add_person(self, name: str, role: str = "Resident", color: str = "") -> tuple[bool, str, int]:
        """Add a person for presence tracking."""
        name = str(name or "").strip()
        if not name:
            return False, "Name is required", 0
        existing = self.db.one("SELECT id FROM people WHERE LOWER(name)=LOWER(?)", (name,))
        if existing:
            return False, f"Person already exists: {name}", 0
        person_id = self.db.x(
            "INSERT INTO people(name, role, color, created_at) VALUES (?,?,?,?)",
            (name[:60], str(role or "Resident")[:40], str(color or "")[:16], now_str()),
        )
        self.emit("people_changed")
        return True, f"Added {name}", person_id

    def delete_person(self, person_id: int) -> tuple[bool, str]:
        """Remove a person (devices keep their owner label)."""
        try:
            row = self.db.one("SELECT * FROM people WHERE id=?", (int(person_id),))
        except (TypeError, ValueError):
            return False, "Invalid person"
        if row is None:
            return False, "Person not found"
        self.db.x("DELETE FROM people WHERE id=?", (int(person_id),))
        self.emit("people_changed")
        return True, f"Removed {row.get('name')}"

    def presence_stats(self, network_id: int | None = None) -> dict[str, Any]:
        """Aggregate presence information for the People view."""
        counts = self.counts(network_id)
        where = "WHERE d.network_id=?" if network_id is not None else ""
        params: tuple[Any, ...] = (int(network_id),) if network_id is not None else ()
        active_sessions = self.db.scalar(
            f"SELECT COUNT(*) FROM presence_sessions s JOIN devices d ON d.id=s.device_id "
            f"{where} {'AND' if where else 'WHERE'} s.ended_at=''",
            params, default=0,
        ) or 0
        today_row = self.db.one(
            f"SELECT COUNT(*) AS sessions, COALESCE(SUM(s.minutes), 0) AS mins "
            f"FROM presence_sessions s JOIN devices d ON d.id=s.device_id "
            f"{where} {'AND' if where else 'WHERE'} substr(s.started_at, 1, 10)=? AND s.ended_at!=''",
            (*params, now().strftime("%Y-%m-%d")),
        ) or {}
        top = self.db.q(
            f"SELECT COALESCE(NULLIF(owner,''), 'Unassigned') AS owner, COUNT(*) AS devices "
            f"FROM devices d WHERE is_archived=0 AND status='online' "
            f"{'AND network_id=?' if network_id is not None else ''} "
            f"GROUP BY owner ORDER BY devices DESC, owner LIMIT 6",
            params,
        )
        return {
            "online": counts.get("online", 0),
            "offline": counts.get("offline", 0),
            "active_sessions": int(active_sessions),
            "today_sessions": int(today_row.get("sessions") or 0),
            "today_minutes": int(today_row.get("mins") or 0),
            "today_text": human_duration(int(today_row.get("mins") or 0) * 60),
            "top_owners": top,
        }

    # ----------------------------------------------------------------- schedules
    def schedules(self, network_id: int | None = None) -> list[dict[str, Any]]:
        """List automation schedules with device names."""
        where = "WHERE sc.network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT sc.*, d.name AS device_name, d.mac AS device_mac, n.name AS network_name "
            f"FROM schedules sc LEFT JOIN devices d ON d.id=sc.device_id "
            f"LEFT JOIN networks n ON n.id=sc.network_id {where} ORDER BY sc.id DESC",
            params,
        )
        for row in rows:
            row["days_label"] = self._days_label(str(row.get("days") or ""))
            row["target"] = row.get("device_name") or (
                "All devices" if not int(row.get("device_id") or 0) else f"Device #{row.get('device_id')}"
            )
            row["window"] = f"{row.get('start_time') or '--:--'} → {row.get('end_time') or '--:--'}"
            row["active_now"] = self._schedule_in_window(row)
        return rows

    @staticmethod
    def _days_label(days: str) -> str:
        parts = [part.strip().lower()[:3] for part in str(days or "").split(",") if part.strip()]
        if set(parts) >= set(DAY_ORDER):
            return "Every day"
        selected = [DAY_LABELS.get(day, day.title()) for day in DAY_ORDER if day in parts]
        return ",".join(selected) if selected else "No days"

    @staticmethod
    def _schedule_in_window(row: dict[str, Any], at: datetime | None = None) -> bool:
        if not int(row.get("enabled") if row.get("enabled") is not None else 1):
            return False
        current = at or now()
        day = DAY_ORDER[current.weekday()]
        days = {part.strip().lower()[:3] for part in str(row.get("days") or "").split(",")}
        start = _parse_hhmm(str(row.get("start_time") or ""))
        end = _parse_hhmm(str(row.get("end_time") or ""))
        if start is None or end is None or start == end:
            return False
        minute = current.hour * 60 + current.minute
        if start < end:
            in_clock = start <= minute < end
            return in_clock and day in days
        # Window wraps past midnight: evening belongs to today, early morning to previous day.
        if minute >= start:
            return day in days
        if minute < end:
            previous = DAY_ORDER[(current.weekday() - 1) % 7]
            return previous in days
        return False

    def add_schedule(
        self,
        name: str,
        action: str,
        start_time: str,
        end_time: str,
        days: Any = "mon,tue,wed,thu,fri,sat,sun",
        device_id: int = 0,
        network_id: int | None = None,
        enabled: bool = True,
    ) -> tuple[bool, str, int]:
        """Create a schedule. ``device_id=0`` targets the whole network."""
        name = str(name or "").strip()
        if not name:
            return False, "Schedule name is required", 0
        action = str(action or "pause").strip().lower()
        if action not in SCHEDULE_ACTIONS:
            return False, f"Action must be one of: {', '.join(SCHEDULE_ACTIONS)}", 0
        if _parse_hhmm(start_time) is None or _parse_hhmm(end_time) is None:
            return False, "Times must use HH:MM (24h)", 0
        if str(start_time).strip() == str(end_time).strip():
            return False, "Start and end time must differ", 0
        days_text = _norm_days(days)
        try:
            device_id = int(device_id or 0)
        except (TypeError, ValueError):
            device_id = 0
        net = self._network(network_id)
        net_id = int(net["id"]) if net else int(network_id or 1)
        if device_id:
            device = self.db.one("SELECT network_id FROM devices WHERE id=?", (device_id,))
            if device is None:
                return False, "Device not found", 0
            net_id = int(device["network_id"])
        schedule_id = self.db.x(
            "INSERT INTO schedules(network_id, device_id, name, action, start_time, end_time, days, enabled, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                net_id, device_id, name[:80], action, str(start_time).strip(),
                str(end_time).strip(), days_text, 1 if enabled else 0, now_str(),
            ),
        )
        self.emit("schedules_changed")
        return True, f"Schedule '{name}' created", schedule_id

    def update_schedule(self, schedule_id: int, **changes: Any) -> tuple[bool, str]:
        """Update editable schedule fields."""
        row = self.db.one("SELECT * FROM schedules WHERE id=?", (int(schedule_id),))
        if row is None:
            return False, "Schedule not found"
        updates: dict[str, Any] = {}
        if "name" in changes:
            name = str(changes["name"] or "").strip()
            if not name:
                return False, "Schedule name is required"
            updates["name"] = name[:80]
        if "action" in changes:
            action = str(changes["action"] or "").strip().lower()
            if action not in SCHEDULE_ACTIONS:
                return False, f"Unknown action: {action}"
            updates["action"] = action
        if "start_time" in changes:
            if _parse_hhmm(changes["start_time"]) is None:
                return False, "Start time must be HH:MM"
            updates["start_time"] = str(changes["start_time"]).strip()
        if "end_time" in changes:
            if _parse_hhmm(changes["end_time"]) is None:
                return False, "End time must be HH:MM"
            updates["end_time"] = str(changes["end_time"]).strip()
        if "days" in changes:
            updates["days"] = _norm_days(changes["days"])
        if "device_id" in changes:
            try:
                updates["device_id"] = int(changes["device_id"] or 0)
            except (TypeError, ValueError):
                return False, "Invalid device id"
        if "enabled" in changes:
            updates["enabled"] = 1 if changes["enabled"] else 0
        if not updates:
            return True, "No changes"
        assignments = ", ".join(f"{key}=?" for key in updates)
        self.db.x(f"UPDATE schedules SET {assignments} WHERE id=?", (*updates.values(), int(schedule_id)))
        self.emit("schedules_changed")
        return True, "Schedule updated"

    def toggle_schedule(self, schedule_id: int) -> bool:
        """Flip a schedule's enabled flag."""
        row = self.db.one("SELECT enabled FROM schedules WHERE id=?", (int(schedule_id),))
        if row is None:
            return False
        new_value = 0 if int(row.get("enabled") or 0) else 1
        self.db.x("UPDATE schedules SET enabled=? WHERE id=?", (new_value, int(schedule_id)))
        self.emit("schedules_changed")
        return bool(new_value)

    def delete_schedule(self, schedule_id: int) -> tuple[bool, str]:
        """Delete a schedule."""
        row = self.db.one("SELECT * FROM schedules WHERE id=?", (int(schedule_id),))
        if row is None:
            return False, "Schedule not found"
        self.db.x("DELETE FROM schedules WHERE id=?", (int(schedule_id),))
        self._schedule_state.pop(int(schedule_id), None)
        self._schedule_applied.pop(int(schedule_id), None)
        self._release_schedule_blocks(self.schedules(), diagnostics.local_ip_for())
        self.emit("schedules_changed")
        return True, "Schedule deleted"

    def _schedule_targets(self, row: dict[str, Any], own_ip: str) -> set[int]:
        """Device ids a schedule acts on; ``device_id=0`` means the whole network."""
        device_id = int(row.get("device_id") or 0)
        if device_id:
            return {device_id}
        net = self.get_network(row["network_id"]) or {}
        # Blocking the router or this computer would cut FingTUI itself off.
        spared = {"", own_ip, str(net.get("gateway") or "")}
        return {
            int(device["id"]) for device in self.db.q(
                "SELECT id, ip FROM devices WHERE network_id=? AND is_archived=0 AND device_type!='router'",
                (row["network_id"],),
            ) if device["ip"] not in spared
        }

    def _release_schedule_blocks(self, rows: list[dict[str, Any]], own_ip: str) -> None:
        """Unblock devices whose schedule ended, was disabled or was deleted.

        Derived from the database on every pass, so a restart cannot strand a block.
        """
        wanted: set[int] = set()
        for row in rows:
            if row.get("active_now") and row.get("action") in {"pause", "block"}:
                wanted |= self._schedule_targets(row, own_ip)
        for device in self.db.q("SELECT id FROM devices WHERE is_blocked=1 AND block_source='schedule'"):
            if int(device["id"]) not in wanted:
                self.unblock_device(int(device["id"]))

    def _enforce_schedules(self) -> None:
        """Apply block/unblock/notify transitions for time-window schedules."""
        rows = self.schedules()
        own_ip = diagnostics.local_ip_for()
        for row in rows:
            schedule_id = int(row["id"])
            active = bool(row.get("active_now"))
            action = str(row.get("action") or "pause")
            started = active and not self._schedule_state.get(schedule_id, False)
            ended = not active and self._schedule_state.get(schedule_id, False)
            self._schedule_state[schedule_id] = active
            # Each device is handled once per window, so a manual change sticks
            # while devices that join later are still covered.
            applied = self._schedule_applied.setdefault(schedule_id, set())
            if not active:
                applied.clear()
            failures: list[str] = []
            if active and action != "notify":
                for device_id in self._schedule_targets(row, own_ip) - applied:
                    applied.add(device_id)
                    if action == "unblock":
                        result = self.unblock_device(device_id)
                    else:
                        result = self.block_device(device_id, source="schedule")
                    if not result.get("ok"):
                        failures.append(str(result.get("message") or "failed"))
            if not (started or ended or failures):
                continue
            title = f"Schedule {'ended' if ended else 'started'}: {row.get('name')}"
            message = f"{action.title()} · {row.get('target')}"
            if failures:
                message += f" · {len(failures)} failed: {failures[0]}"
            device_id = int(row.get("device_id") or 0) or None
            self._add_event(
                row.get("network_id"), device_id, "schedule", "warn" if failures else "info", title, message,
            )
            if active or action == "notify":
                self._add_alert(
                    row.get("network_id"), device_id, "schedule",
                    "warning" if failures else "info", title, message, notify=action == "notify",
                )
            self.emit("devices_changed", schedule_id=schedule_id)
        self._release_schedule_blocks(rows, own_ip)

    # ------------------------------------------------------------- speed tests
    def speed_tests(self, limit: int = 20, network_id: int | None = None) -> list[dict[str, Any]]:
        """Stored speed-test runs, newest first."""
        limit = max(1, min(int(limit or 20), 200))
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM speed_tests {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        for row in rows:
            row["ago"] = ago(row.get("started_at"))
            row["when"] = local_ts(row.get("started_at"))
            row["ok"] = str(row.get("status") or "") in {"ok", "partial"}
            row["download_text"] = f"{float(row.get('download_mbps') or 0):.1f} Mbps"
            row["upload_text"] = f"{float(row.get('upload_mbps') or 0):.1f} Mbps"
        return rows

    def run_speedtest(
        self,
        trigger: str = "manual",
        network_id: int | None = None,
        progress: Any = None,
    ) -> dict[str, Any]:
        """Measure download/upload/latency and persist the result."""
        network = self._network(network_id)
        net_id = int(network["id"]) if network else int(network_id or 1)
        started = now_str()
        self.emit("speedtest_start", network_id=net_id, trigger=trigger)
        try:
            raw = diagnostics.speedtest(progress=progress)
        except Exception as exc:
            raw = {"ok": False, "error": str(exc), "status": "error"}

        def num(value: Any) -> float:
            try:
                return float(value or 0)
            except (TypeError, ValueError):
                return 0.0

        status = str(raw.get("status") or ("ok" if raw.get("ok") else "error"))
        error = str(raw.get("error") or "")[:500]
        test_id = self.db.x(
            "INSERT INTO speed_tests(network_id, started_at, download_mbps, upload_mbps, ping_ms, "
            "jitter_ms, server, isp, rating, grade, status, error, trigger) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                net_id, started, num(raw.get("download_mbps")), num(raw.get("upload_mbps")),
                num(raw.get("ping_ms")), num(raw.get("jitter_ms")),
                str(raw.get("server") or "")[:120], str(raw.get("isp") or "")[:120],
                str(raw.get("rating") or "")[:40], str(raw.get("grade") or "")[:4],
                status[:20], error, str(trigger or "manual")[:20],
            ),
        )
        row = self.db.one("SELECT * FROM speed_tests WHERE id=?", (test_id,)) or {}
        row["ago"] = ago(row.get("started_at"))
        row["when"] = local_ts(row.get("started_at"))
        row["ok"] = bool(raw.get("ok"))
        row["rating"] = str(raw.get("rating") or row.get("rating") or "")
        if raw.get("ok"):
            self._add_event(
                net_id, None, "speedtest", "info",
                f"Speed test: {num(raw.get('download_mbps')):.1f} ↓ / {num(raw.get('upload_mbps')):.1f} ↑ Mbps",
                f"{raw.get('isp') or row.get('isp') or 'ISP'} · {raw.get('server') or ''} · "
                f"ping {num(raw.get('ping_ms')):.0f} ms · grade {raw.get('grade') or '?'}".strip(" ·"),
            )
        else:
            self._add_event(
                net_id, None, "speedtest_error", "warn",
                "Speed test failed", error or "No throughput could be measured",
            )
        self.emit("speedtest_done", id=test_id, network_id=net_id, ok=bool(raw.get("ok")))
        return row

    # ---------------------------------------------------------- security audits
    def _decorate_audit(self, row: dict[str, Any] | None) -> dict[str, Any]:
        if row is None:
            return {}
        audit = dict(row)
        audit["findings"] = _loads(audit.get("findings"), [])
        try:
            audit["router"] = _loads(audit.get("router"), {})
        except Exception:
            audit["router"] = {}
        audit["ago"] = ago(audit.get("started_at"))
        audit["when"] = local_ts(audit.get("started_at"))
        audit["finding_count"] = len(audit["findings"])
        return audit

    def security_audits(self, limit: int = 20, network_id: int | None = None) -> list[dict[str, Any]]:
        """Stored router/network security audits, newest first."""
        limit = max(1, min(int(limit or 20), 200))
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM security_audits {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        return [self._decorate_audit(row) for row in rows]

    def run_security_audit(
        self,
        network_id: int | None = None,
        trigger: str = "manual",
    ) -> dict[str, Any]:
        """Probe the router/gateway and risky devices, then persist the findings."""
        network = self._network(network_id) or {}
        net_id = int(network.get("id") or network_id or 1)
        gateway = str(network.get("gateway") or "").strip()
        if not gateway:
            try:
                gateway = default_gateway()[0]
            except Exception:
                gateway = ""
        self.emit("audit_start", network_id=net_id, trigger=trigger)
        try:
            probe = diagnostics.probe_gateway(gateway) if gateway else {
                "gateway": "", "reachable": False, "ports": {}, "http": [], "dns_servers": [],
            }
        except Exception as exc:
            probe = {"gateway": gateway, "reachable": False, "ports": {}, "http": [], "dns_servers": [], "error": str(exc)}

        findings: list[dict[str, Any]] = []
        ports: dict[str, str] = probe.get("ports") or {}

        def add(severity: str, title: str, detail: str, weight: int, category: str = "router") -> None:
            findings.append({
                "severity": severity, "title": title, "detail": detail,
                "weight": int(weight), "category": category,
            })

        if not gateway:
            add("medium", "No gateway address configured", "Set a gateway on the network to probe the router.", 15)
        elif not probe.get("reachable"):
            add(
                "info", "Router did not expose common management ports",
                f"{gateway} did not answer on the audited ports. It may block probes, be offline, or be a pure modem/bridge.",
                0,
            )

        risky_ports: list[tuple[str, str, str, str, int]] = [
            ("23", "Telnet admin open", "Telnet sends router credentials in clear text. Disable it in router settings.", "high", 30),
            ("21", "FTP management open", "FTP is unencrypted. Disable the router FTP server or replace it with SFTP.", "high", 25),
            ("7547", "TR-069 remote management exposed", "Port 7547 allows ISP/ACS remote configuration. Verify this is expected and isolated from untrusted networks.", "high", 30),
            ("445", "SMB exposed on router", "File sharing on the gateway is reachable. Disable SMB unless a NAS is intentionally running there.", "high", 25),
            ("139", "NetBIOS exposed on router", "Legacy NetBIOS session service is reachable. Disable it if unused.", "medium", 15),
            ("3389", "Remote Desktop exposed", "RDP is reachable on the gateway. Restrict it to a VPN or disable it.", "high", 25),
            ("22", "SSH admin open", "SSH is reachable from the LAN. Use keys and a strong password, or disable remote SSH.", "low", 8),
            ("80", "Unencrypted HTTP admin page", "The router admin UI answered over HTTP. Prefer HTTPS and restrict management to trusted devices.", "medium", 15),
            ("8080", "Alternate HTTP admin interface", "An HTTP management interface is reachable on 8080. Prefer HTTPS and verify it is required.", "medium", 12),
            ("8000", "Alternate HTTP service open", "Port 8000 is open on the gateway. Verify it belongs to a known service.", "low", 8),
            ("53", "DNS service open to LAN", "The router answers DNS on the LAN; verify it refuses open recursion from untrusted networks.", "info", 0),
            ("443", "HTTPS admin page reachable", "Encrypted admin UI is reachable. Restrict admin access and use a strong password.", "info", 0),
            ("8443", "Alternate HTTPS admin interface", "HTTPS admin interface reachable on 8443. Verify it is patched and requires strong authentication.", "info", 0),
        ]
        for port, title, detail, severity, weight in risky_ports:
            if port in ports:
                if severity == "info":
                    detail = f"{title} ({ports[port]})."
                add(severity, title, detail, weight)

        for http_info in probe.get("http") or []:
            server = str(http_info.get("server") or "")
            title = str(http_info.get("title") or "")
            if server and any(tok in server.lower() for tok in ("lighttpd/1.4", "mini_httpd", "boa/", "goahead")):
                add("low", "Older embedded web server detected", f"Router admin page reports Server: {server}. Check for firmware updates.", 10)
            if title and any(tok in title.lower() for tok in ("login", "router", "gateway", "admin", "modem")):
                pass  # Normal admin UI; no finding needed.

        # Local devices with serious exposures.
        high_risk = [
            d for d in self.list_devices(network_id=net_id, status="all")
            if str(d.get("risk_level")) == "high"
        ]
        for device in high_risk[:6]:
            ports_open = device.get("open_ports") or []
            add(
                "high", f"Risky device: {device.get('name')}",
                f"{device.get('ip')} exposes {', '.join(str(p) for p in ports_open[:10]) or 'risky services'}. "
                "Restrict access or disable unused services.",
                18, "device",
            )

        score = min(100, sum(int(item.get("weight") or 0) for item in findings))
        if score >= 60:
            level, grade = "high", "F"
        elif score >= 30:
            level, grade = "medium", "D" if score >= 45 else "C"
        elif score >= 10:
            level, grade = "low", "B"
        else:
            level, grade = "low", "A"

        significant = [f for f in findings if f.get("weight")]
        router_ports = ", ".join(sorted(ports, key=lambda p: int(p))) if ports else "none"
        if significant:
            summary = (
                f"{len(significant)} finding(s) · router {gateway or '—'} ports: {router_ports} · "
                f"{len(high_risk)} high-risk device(s)"
            )
        else:
            summary = (
                f"No significant exposures · router {gateway or '—'} reachable ports: {router_ports} · "
                f"{len(high_risk)} high-risk device(s)"
            )
        router_json = {
            "gateway": gateway,
            "reachable": bool(probe.get("reachable")),
            "ports": ports,
            "http": [
                {k: h.get(k) for k in ("port", "status", "server", "title", "error") if h.get(k) not in (None, "")}
                for h in (probe.get("http") or [])
            ],
            "dns_servers": probe.get("dns_servers") or [],
        }
        started = now_str()
        audit_id = self.db.x(
            "INSERT INTO security_audits(network_id, started_at, risk_score, risk_level, grade, "
            "findings, summary, router) VALUES (?,?,?,?,?,?,?,?)",
            (
                net_id, started, score, level, grade, _json_text(findings),
                summary[:500], _json_text(router_json),
            ),
        )
        self._add_event(
            net_id, None, "security_audit",
            "warn" if level in {"high", "medium"} else "info",
            f"Security audit: {level} risk · grade {grade}",
            summary[:500],
        )
        if level in {"high", "medium"} and self.settings.get_bool("alert_risk", True):
            top = "; ".join(str(f["title"]) for f in significant[:3])
            self._add_alert(
                net_id, None, "security_audit", "error" if level == "high" else "warning",
                f"Security audit found {level} risk (grade {grade})",
                f"{summary}. Top findings: {top or 'see audit details'}",
            )
        self.emit("audit_done", id=audit_id, network_id=net_id, risk_level=level)
        audit = self._decorate_audit(self.db.one("SELECT * FROM security_audits WHERE id=?", (audit_id,)))
        audit["ok"] = True
        return audit

    # ------------------------------------------------------------ camera scans
    def camera_scans(self, limit: int = 20, network_id: int | None = None) -> list[dict[str, Any]]:
        """Stored hidden-camera scans, newest first."""
        limit = max(1, min(int(limit or 20), 200))
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM camera_scans {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        for row in rows:
            row["findings"] = _loads(row.get("findings"), [])
            row["ago"] = ago(row.get("started_at"))
            row["when"] = local_ts(row.get("started_at"))
        return rows

    @staticmethod
    def _is_camera(device: dict[str, Any]) -> tuple[bool, str]:
        """Return ``(is_camera, evidence)`` for a device row."""
        blob = " ".join(
            str(device.get(key) or "").lower()
            for key in ("name", "hostname", "vendor", "brand", "model", "os_name", "device_type", "notes")
        )
        if str(device.get("device_type") or "") == "camera":
            return True, "device type identified as camera"
        evidence = camera_evidence(blob)
        if evidence:
            return True, f"name or vendor matches '{evidence}'"
        services = device.get("services") or {}
        open_ports = {str(p) for p in (device.get("open_ports") or [])}
        if "554" in open_ports or any("rtsp" in str(v).lower() for v in services.values()):
            return True, "RTSP streaming port is open"
        return False, ""

    def run_camera_scan(self, network_id: int | None = None) -> dict[str, Any]:
        """Scan inventory for cameras and possible hidden/suspicious cameras."""
        network = self._network(network_id)
        net_id = int(network["id"]) if network else int(network_id or 1)
        devices = self.list_devices(network_id=net_id, status="all")
        findings: list[dict[str, Any]] = []
        cameras = 0
        suspected = 0
        for device in devices:
            is_cam, evidence = self._is_camera(device)
            if not is_cam:
                continue
            cameras += 1
            suspicious = (
                not bool(device.get("is_authorized", 1))
                or str(device.get("device_type") or "") != "camera"
                or str(device.get("owner") or "Unassigned") in {"", "Unassigned"}
                or not bool(device.get("is_authorized", 1))
            )
            if str(device.get("device_type") or "") != "camera":
                suspicious = True
            if suspicious:
                suspected += 1
            findings.append({
                "device_id": device.get("id"),
                "name": device.get("name"),
                "ip": device.get("ip"),
                "mac": device.get("mac"),
                "vendor": device.get("vendor") or device.get("brand") or "",
                "device_type": device.get("device_type"),
                "status": device.get("status"),
                "authorized": bool(device.get("is_authorized", 1)),
                "owner": device.get("owner") or "Unassigned",
                "evidence": evidence,
                "suspected": suspicious,
                "confidence": "high" if str(device.get("device_type")) == "camera" else "medium",
            })
        findings.sort(key=lambda item: (not item["suspected"], str(item["name"] or "").lower()))
        started = now_str()
        scan_id = self.db.x(
            "INSERT INTO camera_scans(network_id, started_at, cameras_found, suspected, findings) "
            "VALUES (?,?,?,?,?)",
            (net_id, started, cameras, suspected, _json_text(findings)),
        )
        self._add_event(
            net_id, None, "camera_scan", "warn" if suspected else "info",
            f"Camera scan: {cameras} camera(s), {suspected} suspected",
            ", ".join(f"{f['name']} ({f.get('ip') or '—'})" for f in findings[:6]) or "No cameras found",
        )
        if suspected and self.settings.get_bool("alert_camera", True):
            self._add_alert(
                net_id, None, "camera", "warning",
                f"Camera scan flagged {suspected} suspicious camera(s)",
                ", ".join(f"{f['name']} ({f.get('ip') or '—'})" for f in findings if f["suspected"])[:800],
            )
        self.emit("camera_scan_done", id=scan_id, network_id=net_id)
        row = self.db.one("SELECT * FROM camera_scans WHERE id=?", (scan_id,)) or {}
        row["findings"] = _loads(row.get("findings"), [])
        row["ago"] = ago(row.get("started_at"))
        row["ok"] = True
        return row

    # ------------------------------------------------------------------ outages
    def outages(self, limit: int = 30, network_id: int | None = None) -> list[dict[str, Any]]:
        """Recorded internet/gateway outages, newest first."""
        limit = max(1, min(int(limit or 30), 300))
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM outages {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        current = now()
        for row in rows:
            started = parse_ts(row.get("started_at"))
            ended = parse_ts(row.get("ended_at")) if row.get("ended_at") else None
            if ended is None:
                seconds = max(0, int((current - started).total_seconds())) if started else 0
                row["active"] = True
            else:
                seconds = int(row.get("duration_seconds") or 0)
                if not seconds and started:
                    seconds = max(0, int((ended - started).total_seconds()))
                row["active"] = False
            row["seconds"] = seconds
            row["duration_text"] = human_duration(seconds)
            row["ago"] = ago(row.get("started_at"))
            row["when"] = local_ts(row.get("started_at"))
        return rows

    def _network_for_outage(self) -> dict[str, Any]:
        net = self.active_network() or {}
        return net

    def _close_outage(self, outage_id: int, detail: str = "") -> None:
        row = self.db.one("SELECT * FROM outages WHERE id=?", (int(outage_id),))
        if row is None:
            return
        ended = now_str()
        started = parse_ts(row.get("started_at"))
        seconds = max(0, int((now() - started).total_seconds())) if started else 0
        self.db.x(
            "UPDATE outages SET ended_at=?, duration_seconds=?, detail=CASE WHEN ?!='' THEN ? ELSE detail END WHERE id=?",
            (ended, seconds, detail, detail[:500], int(outage_id)),
        )
        self.emit("outages_changed")

    def _check_outages(self) -> dict[str, Any]:
        """Probe connectivity once and open/close outage records on transitions."""
        if not self.settings.get_bool("outage_detection", True):
            return {"checked": False, "reason": "outage detection disabled"}
        if self.settings.get_bool("demo_mode") and self.settings.get_bool("demo_monitor_simulate", False):
            return {"checked": False, "reason": "simulated"}
        net = self._network_for_outage()
        net_id = int(net.get("id") or 1)
        gateway = str(net.get("gateway") or "").strip()
        timeout = max(0.5, min(4.0, float(self.settings.get_int("monitor_interval", 60)) / 10.0))
        try:
            internet_ok, gate_ok = diagnostics.connectivity_ok(timeout=timeout, gateway=gateway)
        except Exception:
            internet_ok, gate_ok = False, False
        stamp = now_str()
        previous = dict(self._link_state)
        self._link_state["internet"] = internet_ok
        self._link_state["gateway"] = gate_ok
        changes: list[str] = []

        for kind, current_ok, label in (
            ("internet", internet_ok, "Internet"),
            ("gateway", gate_ok, "Gateway"),
        ):
            if kind == "gateway" and not gateway:
                continue
            prev = previous.get(kind)
            if prev is None:
                # First probe: if already down, record the outage.
                if current_ok:
                    continue
            was_ok = prev is None or prev is True
            if prev is None and current_ok:
                continue
            open_row = self.db.one(
                "SELECT * FROM outages WHERE kind=? AND ended_at='' ORDER BY id DESC LIMIT 1",
                (kind,),
            )
            if not current_ok and open_row is None:
                target_label = f"{label} {gateway}" if kind == "gateway" else label
                detail = f"{target_label} stopped responding"
                outage_id = self.db.x(
                    "INSERT INTO outages(network_id, kind, started_at, ended_at, duration_seconds, detail) "
                    "VALUES (?,?,?,?,0,?)",
                    (net_id, kind, stamp, "", detail[:500]),
                )
                self._add_event(net_id, None, "outage", "warn", f"{label} outage detected", detail)
                if self.settings.get_bool("alert_offline", True):
                    self._add_alert(
                        net_id, None, "outage", "error" if kind == "internet" else "warning",
                        f"{label} outage detected",
                        f"{detail}. Monitoring continues; recovery will be recorded automatically.",
                    )
                self.emit("outages_changed")
                changes.append(f"{kind}:down:{outage_id}")
            elif current_ok and open_row is not None:
                self._close_outage(open_row["id"])
                started = parse_ts(open_row.get("started_at"))
                seconds = max(0, int((now() - started).total_seconds())) if started else 0
                self._add_event(
                    net_id, None, "outage", "info", f"{label} restored",
                    f"Outage lasted {human_duration(seconds)}",
                )
                self.emit("outages_changed")
                changes.append(f"{kind}:up:{open_row['id']}")
            elif prev is not None and prev != current_ok:
                changes.append(f"{kind}:{'up' if current_ok else 'down'}:0")
        return {"checked": True, "internet": internet_ok, "gateway": gate_ok, "changes": changes}

    # ------------------------------------------------------------------ members
    def members(self, network_id: int | None = None) -> list[dict[str, Any]]:
        """Workspace members for a network."""
        net = self._network(network_id)
        net_id = int(net["id"]) if net else int(network_id or 1)
        rows = self.db.q(
            "SELECT * FROM members WHERE network_id=? ORDER BY (role='Owner') DESC, name COLLATE NOCASE",
            (net_id,),
        )
        for row in rows:
            row["ago"] = ago(row.get("created_at"))
        return rows

    def add_member(
        self, name: str, email: str = "", role: str = "Member", network_id: int | None = None
    ) -> tuple[bool, str, int]:
        """Add a member to a workspace."""
        name = str(name or "").strip()
        if not name:
            return False, "Member name is required", 0
        email = str(email or "").strip()
        if email and ("@" not in email or " " in email):
            return False, "Enter a valid email address or leave it blank", 0
        role = str(role or "Member").strip()[:24] or "Member"
        net = self._network(network_id)
        net_id = int(net["id"]) if net else int(network_id or 1)
        dup = self.db.one(
            "SELECT id FROM members WHERE network_id=? AND LOWER(name)=LOWER(?)",
            (net_id, name),
        )
        if dup:
            return False, f"{name} is already a member of this workspace", 0
        member_id = self.db.x(
            "INSERT INTO members(network_id, name, email, role, created_at) VALUES (?,?,?,?,?)",
            (net_id, name[:80], email[:120], role, now_str()),
        )
        self.emit("members_changed", network_id=net_id)
        return True, f"Added {name}", member_id

    def remove_member(self, member_id: int) -> tuple[bool, str]:
        """Remove a workspace member."""
        row = self.db.one("SELECT * FROM members WHERE id=?", (int(member_id),))
        if row is None:
            return False, "Member not found"
        if str(row.get("role") or "").lower() == "owner":
            owners = self.db.scalar(
                "SELECT COUNT(*) FROM members WHERE network_id=? AND role='Owner'",
                (row.get("network_id"),), default=0,
            ) or 0
            if int(owners) <= 1:
                return False, "A workspace needs at least one Owner"
        self.db.x("DELETE FROM members WHERE id=?", (int(member_id),))
        self.emit("members_changed", network_id=row.get("network_id"))
        return True, f"Removed {row.get('name')}"

    def update_member_role(self, member_id: int, role: str) -> tuple[bool, str]:
        """Change a member's workspace role."""
        row = self.db.one("SELECT * FROM members WHERE id=?", (int(member_id),))
        if row is None:
            return False, "Member not found"
        role = str(role or "").strip()[:24]
        if not role:
            return False, "Role is required"
        if str(row.get("role") or "").lower() == "owner" and role.lower() != "owner":
            owners = self.db.scalar(
                "SELECT COUNT(*) FROM members WHERE network_id=? AND role='Owner'",
                (row.get("network_id"),), default=0,
            ) or 0
            if int(owners) <= 1:
                return False, "A workspace needs at least one Owner"
        self.db.x("UPDATE members SET role=? WHERE id=?", (role, int(member_id)))
        self.emit("members_changed", network_id=row.get("network_id"))
        return True, "Role updated"

    # ------------------------------------------------------------------ reports
    def reports(self, limit: int = 30, network_id: int | None = None) -> list[dict[str, Any]]:
        """Generated report files, newest first."""
        limit = max(1, min(int(limit or 30), 200))
        where = "WHERE network_id=?" if network_id is not None else ""
        params: list[Any] = [int(network_id)] if network_id is not None else []
        rows = self.db.q(
            f"SELECT * FROM reports {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        for row in rows:
            row["meta"] = _loads(row.get("meta"), {})
            row["ago"] = ago(row.get("created_at"))
            row["when"] = local_ts(row.get("created_at"))
            row["exists"] = bool(row.get("path")) and Path(str(row.get("path"))).exists()
            row["filename"] = Path(str(row.get("path") or "")).name
            row["size"] = Path(str(row.get("path"))).stat().st_size if row["exists"] else 0
        return rows

    def _report_data(self, network: dict[str, Any] | None, net_id: int) -> dict[str, Any]:
        """Collect everything a report needs for one network."""
        net = network or {}
        devices = self.list_devices(network_id=net_id, status="all")
        return {
            "network": net,
            "counts": self.counts(net_id),
            "devices": devices,
            "events": self.events(limit=120, network_id=net_id),
            "alerts": self.alerts(limit=80, network_id=net_id),
            "speed_tests": self.speed_tests(limit=10, network_id=net_id),
            "security_audits": self.security_audits(limit=10, network_id=net_id),
            "outages": self.outages(limit=20, network_id=net_id),
            "schedules": self.schedules(network_id=net_id),
            "members": self.members(network_id=net_id),
            "camera_scans": self.camera_scans(limit=5, network_id=net_id),
        }

    @staticmethod
    def _md_cell(value: Any) -> str:
        return str(value if value not in (None, "") else "—").replace("|", "\\|").replace("\n", " ")

    def _render_markdown(self, data: dict[str, Any], meta: dict[str, Any]) -> str:
        net = data["network"] or {}
        counts = data["counts"]
        lines: list[str] = [
            "# FingTUI Network Report",
            "",
            f"**Network:** {self._md_cell(net.get('name'))} · `{self._md_cell(net.get('cidr'))}` · "
            f"gateway `{self._md_cell(net.get('gateway'))}`",
            f"**Generated:** {meta['generated_at']} · {APP_NAME} v{VERSION}",
            f"**Operator:** {self._md_cell(meta.get('operator'))} · **Mode:** {'Demo' if meta.get('demo_mode') else 'Live'}",
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Devices tracked | {counts.get('total', 0)} |",
            f"| Online | {counts.get('online', 0)} |",
            f"| Offline | {counts.get('offline', 0)} |",
            f"| Blocked | {counts.get('blocked', 0)} |",
            f"| New / unacknowledged | {counts.get('new', 0)} |",
            f"| Cameras | {counts.get('cameras', 0)} |",
            f"| High-risk devices | {counts.get('high_risk', 0)} |",
            f"| Unread alerts | {meta.get('unread_alerts', 0)} |",
            f"| Schedules | {len(data['schedules'])} |",
            f"| Workspace members | {len(data['members'])} |",
            "",
            f"## Devices ({len(data['devices'])})",
            "",
            "| Status | Name | IP | MAC | Vendor | Type | Owner | Risk | Ports |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for device in data["devices"]:
            ports = device.get("open_ports") or []
            lines.append(
                "| " + " | ".join(
                    self._md_cell(value) for value in (
                        "online" if device.get("status") == "online" else (device.get("status") or "offline"),
                        ("★ " if device.get("is_favorite") else "")
                        + ("[BLOCKED] " if device.get("is_blocked") else "")
                        + str(device.get("name") or "—"),
                        device.get("ip"), device.get("mac"),
                        device.get("vendor") or device.get("brand"),
                        device.get("device_type"),
                        device.get("owner") or "Unassigned",
                        f"{device.get('risk_level') or 'low'} ({device.get('risk_score') or 0})",
                        ", ".join(str(p) for p in ports[:8]) or "—",
                    )
                ) + " |"
            )
        if not data["devices"]:
            lines.append("| — | No devices discovered yet | — | — | — | — | — | — | — |")

        lines += ["", f"## Alerts ({len(data['alerts'])})", ""]
        if data["alerts"]:
            for alert in data["alerts"][:40]:
                flag = " " if alert.get("is_read") else " **NEW**"
                lines.append(
                    f"- `{alert.get('when') or alert.get('ago')}` **[{str(alert.get('severity') or 'info').upper()}]** "
                    f"{alert.get('title')} — {alert.get('message')}{flag}"
                )
        else:
            lines.append("No alerts recorded.")

        lines += ["", f"## Timeline ({len(data['events'])})", ""]
        if data["events"]:
            for event in data["events"][:60]:
                lines.append(
                    f"- `{event.get('when') or event.get('ago')}` **{event.get('title')}** — {event.get('detail') or ''}"
                )
        else:
            lines.append("No events recorded.")

        lines += ["", "## Speed tests", ""]
        if data["speed_tests"]:
            lines += ["| When | Download | Upload | Ping | Jitter | Grade | ISP | Server |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
            for test in data["speed_tests"]:
                lines.append(
                    f"| {self._md_cell(test.get('when'))} | {float(test.get('download_mbps') or 0):.1f} Mbps | "
                    f"{float(test.get('upload_mbps') or 0):.1f} Mbps | {float(test.get('ping_ms') or 0):.0f} ms | "
                    f"{float(test.get('jitter_ms') or 0):.0f} ms | {self._md_cell(test.get('grade'))} | "
                    f"{self._md_cell(test.get('isp'))} | {self._md_cell(test.get('server'))} |"
                )
        else:
            lines.append("No speed tests recorded.")

        lines += ["", "## Security audits", ""]
        if data["security_audits"]:
            for audit in data["security_audits"][:6]:
                lines.append(
                    f"### {audit.get('when') or audit.get('ago')} — risk {audit.get('risk_level')} "
                    f"({audit.get('risk_score')}/100), grade {audit.get('grade')}"
                )
                lines.append("")
                lines.append(str(audit.get("summary") or ""))
                lines.append("")
                for finding in audit.get("findings") or []:
                    lines.append(
                        f"- **[{str(finding.get('severity') or 'info').upper()}]** {finding.get('title')} — "
                        f"{finding.get('detail')}"
                    )
                lines.append("")
        else:
            lines.append("No security audits recorded.")

        lines += ["", "## Outages", ""]
        if data["outages"]:
            for outage in data["outages"][:15]:
                state = "ongoing" if outage.get("active") else outage.get("duration_text")
                lines.append(
                    f"- `{outage.get('when') or outage.get('ago')}` **{str(outage.get('kind') or 'internet').title()}** "
                    f"({state}) — {outage.get('detail') or ''}"
                )
        else:
            lines.append("No outages recorded.")

        lines += ["", "## Schedules", ""]
        if data["schedules"]:
            for row in data["schedules"]:
                lines.append(
                    f"- **{row.get('name')}** · {row.get('action')} · {row.get('window')} · "
                    f"{row.get('days_label')} · target: {row.get('target')} · "
                    f"{'enabled' if row.get('enabled') else 'disabled'}"
                )
        else:
            lines.append("No schedules configured.")

        lines += ["", "## Workspace members", ""]
        if data["members"]:
            for member in data["members"]:
                lines.append(
                    f"- **{member.get('name')}** · {member.get('role')} · {member.get('email') or 'no email'}"
                )
        else:
            lines.append("No members recorded.")
        lines.append("")
        return "\n".join(lines)

    def _render_html(self, data: dict[str, Any], meta: dict[str, Any]) -> str:
        net = data["network"] or {}
        counts = data["counts"]
        esc = lambda value: html.escape(str(value if value not in (None, "") else "—"))  # noqa: E731
        device_rows = "".join(
            "<tr>"
            f"<td>{esc('online' if d.get('status') == 'online' else d.get('status'))}</td>"
            f"<td>{esc(('★ ' if d.get('is_favorite') else '') + ('[BLOCKED] ' if d.get('is_blocked') else '') + str(d.get('name') or '—'))}</td>"
            f"<td>{esc(d.get('ip'))}</td><td>{esc(d.get('mac'))}</td>"
            f"<td>{esc(d.get('vendor') or d.get('brand'))}</td><td>{esc(d.get('device_type'))}</td>"
            f"<td>{esc(d.get('owner') or 'Unassigned')}</td>"
            f"<td>{esc(d.get('risk_level'))} ({esc(d.get('risk_score'))})</td>"
            f"<td>{esc(', '.join(str(p) for p in (d.get('open_ports') or [])[:8]))}</td>"
            "</tr>"
            for d in data["devices"]
        ) or '<tr><td colspan="9">No devices discovered yet</td></tr>'
        alert_rows = "".join(
            f"<li><span class='dim'>{esc(a.get('when') or a.get('ago'))}</span> "
            f"<b class='{esc(a.get('severity') or 'info')}'>[{esc(str(a.get('severity') or 'info').upper())}]</b> "
            f"{esc(a.get('title'))} — {esc(a.get('message'))}</li>"
            for a in data["alerts"][:30]
        ) or "<li>No alerts recorded.</li>"
        event_rows = "".join(
            f"<li><span class='dim'>{esc(e.get('when') or e.get('ago'))}</span> "
            f"<b>{esc(e.get('title'))}</b> — {esc(e.get('detail'))}</li>"
            for e in data["events"][:40]
        ) or "<li>No events recorded.</li>"
        speed_rows = "".join(
            f"<tr><td>{esc(t.get('when'))}</td><td>{float(t.get('download_mbps') or 0):.1f}</td>"
            f"<td>{float(t.get('upload_mbps') or 0):.1f}</td><td>{float(t.get('ping_ms') or 0):.0f}</td>"
            f"<td>{esc(t.get('grade'))}</td><td>{esc(t.get('isp'))}</td></tr>"
            for t in data["speed_tests"]
        ) or '<tr><td colspan="6">No speed tests recorded.</td></tr>'
        audit_html = "".join(
            f"<h3>{esc(a.get('when') or a.get('ago'))} — risk {esc(a.get('risk_level'))} "
            f"({esc(a.get('risk_score'))}/100), grade {esc(a.get('grade'))}</h3>"
            f"<p>{esc(a.get('summary'))}</p><ul>"
            + "".join(
                f"<li><b>[{esc(str(f.get('severity') or 'info').upper())}]</b> {esc(f.get('title'))} — {esc(f.get('detail'))}</li>"
                for f in (a.get("findings") or [])
            )
            + "</ul>"
            for a in data["security_audits"][:6]
        ) or "<p>No security audits recorded.</p>"
        outage_rows = "".join(
            f"<li><span class='dim'>{esc(o.get('when') or o.get('ago'))}</span> "
            f"<b>{esc(str(o.get('kind') or 'internet').title())}</b> "
            f"({'ongoing' if o.get('active') else esc(o.get('duration_text'))}) — {esc(o.get('detail'))}</li>"
            for o in data["outages"][:15]
        ) or "<li>No outages recorded.</li>"
        schedule_rows = "".join(
            f"<li><b>{esc(s.get('name'))}</b> · {esc(s.get('action'))} · {esc(s.get('window'))} · "
            f"{esc(s.get('days_label'))} · {esc(s.get('target'))} · {'enabled' if s.get('enabled') else 'disabled'}</li>"
            for s in data["schedules"]
        ) or "<li>No schedules configured.</li>"
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>FingTUI report · {esc(net.get('name'))}</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 28px; background: #0b1016; color: #c8d3e0; font: 14px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
main {{ max-width: 1180px; margin: 0 auto; }}
h1 {{ color: #7dd3fc; font-size: 24px; margin: 0 0 4px; letter-spacing: .04em; }}
h2 {{ color: #7dd3fc; font-size: 16px; margin: 30px 0 10px; padding-bottom: 6px; border-bottom: 1px dashed #2b3a4d; text-transform: uppercase; letter-spacing: .08em; }}
h3 {{ color: #e6edf5; font-size: 14px; margin: 16px 0 6px; }}
.sub {{ color: #7b8ca1; margin-bottom: 18px; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin: 14px 0; }}
.card {{ border: 1px solid #2b3a4d; background: #101821; padding: 12px 14px; }}
.card b {{ display: block; font-size: 22px; color: #a7f3d0; }}
.card span {{ color: #7b8ca1; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; }}
table {{ width: 100%; border-collapse: collapse; margin: 8px 0 18px; font-size: 12.5px; }}
th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #1e2a38; vertical-align: top; }}
th {{ color: #7dd3fc; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }}
tr:hover td {{ background: #111b26; }}
ul {{ margin: 6px 0 16px; padding-left: 20px; }}
li {{ margin: 4px 0; }}
.dim {{ color: #6f8096; }}
.error {{ color: #fb7185; }} .warning {{ color: #fbbf24; }} .info {{ color: #7dd3fc; }} .success {{ color: #a7f3d0; }}
footer {{ color: #6f8096; margin-top: 28px; border-top: 1px dashed #2b3a4d; padding-top: 10px; font-size: 12px; }}
</style></head><body><main>
<h1>▚ FingTUI Network Report</h1>
<div class="sub">{esc(net.get('name'))} · {esc(net.get('cidr'))} · gateway {esc(net.get('gateway'))} · generated {esc(meta.get('generated_at'))}</div>
<div class="grid">
<div class="card"><b>{counts.get('total', 0)}</b><span>devices</span></div>
<div class="card"><b>{counts.get('online', 0)}</b><span>online</span></div>
<div class="card"><b>{counts.get('offline', 0)}</b><span>offline</span></div>
<div class="card"><b>{counts.get('blocked', 0)}</b><span>blocked</span></div>
<div class="card"><b>{counts.get('new', 0)}</b><span>new devices</span></div>
<div class="card"><b>{counts.get('cameras', 0)}</b><span>cameras</span></div>
<div class="card"><b>{counts.get('high_risk', 0)}</b><span>high risk</span></div>
<div class="card"><b>{meta.get('unread_alerts', 0)}</b><span>unread alerts</span></div>
</div>
<h2>Devices ({len(data['devices'])})</h2>
<table><thead><tr><th>Status</th><th>Name</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Type</th><th>Owner</th><th>Risk</th><th>Open ports</th></tr></thead>
<tbody>{device_rows}</tbody></table>
<h2>Alerts ({len(data['alerts'])})</h2><ul>{alert_rows}</ul>
<h2>Timeline ({len(data['events'])})</h2><ul>{event_rows}</ul>
<h2>Speed tests</h2>
<table><thead><tr><th>When</th><th>↓ Mbps</th><th>↑ Mbps</th><th>Ping ms</th><th>Grade</th><th>ISP</th></tr></thead><tbody>{speed_rows}</tbody></table>
<h2>Security audits</h2>{audit_html}
<h2>Outages</h2><ul>{outage_rows}</ul>
<h2>Schedules</h2><ul>{schedule_rows}</ul>
<footer>{esc(APP_NAME)} v{esc(VERSION)} · operator {esc(meta.get('operator'))} · {'Demo mode' if meta.get('demo_mode') else 'Live mode'}</footer>
</main></body></html>
"""

    def _render_csv(self, data: dict[str, Any]) -> str:
        import io

        buffer = io.StringIO()
        fields = [
            "name", "ip", "mac", "hostname", "vendor", "brand", "model", "os_name",
            "device_type", "status", "owner", "group_name", "risk_level", "risk_score",
            "open_ports", "is_blocked", "is_authorized", "is_favorite", "is_new",
            "first_seen", "last_seen", "notes",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for device in data["devices"]:
            row = {key: device.get(key, "") for key in fields}
            row["open_ports"] = " ".join(str(p) for p in (device.get("open_ports") or []))
            writer.writerow(row)
        return buffer.getvalue()

    def generate_report(self, kind: str = "markdown", network_id: int | None = None) -> dict[str, Any]:
        """Generate a markdown, HTML, CSV or JSON report and save it to disk."""
        kind = str(kind or "markdown").strip().lower()
        aliases = {"md": "markdown", "htm": "html"}
        kind = aliases.get(kind, kind)
        if kind not in {"markdown", "html", "csv", "json"}:
            return {"ok": False, "error": f"Unsupported report kind: {kind}. Use markdown, html, csv or json."}
        network = self._network(network_id)
        if network is None:
            return {"ok": False, "error": "No network configured"}
        net_id = int(network["id"])
        data = self._report_data(network, net_id)
        counts = data["counts"]
        stamp = now()
        meta = {
            "generated_at": local_ts(stamp) + " (" + stamp.isoformat(timespec="seconds") + ")",
            "generated_iso": stamp.isoformat(timespec="seconds"),
            "app": APP_NAME,
            "version": VERSION,
            "operator": str(self.settings.get("operator_name") or "Local operator"),
            "demo_mode": bool(self.settings.get_bool("demo_mode")),
            "network": {
                "id": net_id, "name": network.get("name"), "cidr": network.get("cidr"),
                "gateway": network.get("gateway"), "workspace": network.get("workspace"),
            },
            "counts": counts,
            "unread_alerts": self.unread_alert_count(net_id),
            "device_count": len(data["devices"]),
            "event_count": len(data["events"]),
            "alert_count": len(data["alerts"]),
        }
        if kind == "markdown":
            content = self._render_markdown(data, meta)
        elif kind == "html":
            content = self._render_html(data, meta)
        elif kind == "csv":
            content = self._render_csv(data)
        else:
            payload = dict(data)
            payload["meta"] = meta
            content = json.dumps(payload, indent=2, default=str)

        ext = "md" if kind == "markdown" else kind
        slug = "".join(ch if ch.isalnum() else "-" for ch in str(network.get("name") or "network").lower()).strip("-")[:24] or "network"
        base = f"fingtu-{slug}-{stamp.strftime('%Y%m%d-%H%M%S')}"
        try:
            folder = export_dir()
        except Exception as exc:
            return {"ok": False, "error": f"Could not create export folder: {exc}"}
        path = folder / f"{base}.{ext}"
        counter = 2
        while path.exists():
            path = folder / f"{base}-{counter}.{ext}"
            counter += 1
        try:
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "error": f"Could not write report: {exc}"}
        title = f"{network.get('name') or 'Network'} {kind.upper()} report"
        report_id = self.db.x(
            "INSERT INTO reports(network_id, kind, title, path, created_at, meta) VALUES (?,?,?,?,?,?)",
            (net_id, kind, title[:160], str(path), stamp.isoformat(timespec="seconds"), _json_text(meta)),
        )
        self._add_event(
            net_id, None, "report", "info",
            f"Report generated: {path.name}",
            f"{kind.upper()} report · {len(data['devices'])} devices · saved to {path}",
        )
        self.emit("reports_changed", id=report_id)
        row = self.db.one("SELECT * FROM reports WHERE id=?", (report_id,)) or {}
        row["meta"] = _loads(row.get("meta"), {})
        row["ago"] = ago(row.get("created_at"))
        row["when"] = local_ts(row.get("created_at"))
        row["filename"] = path.name
        row["exists"] = True
        row["size"] = path.stat().st_size if path.exists() else len(content.encode("utf-8"))
        row["ok"] = True
        return row

    # -------------------------------------------------------------- dashboard
    def _type_breakdown(self, network_id: int | None) -> list[dict[str, Any]]:
        where = "WHERE network_id=? AND is_archived=0" if network_id is not None else "WHERE is_archived=0"
        params: tuple[Any, ...] = (int(network_id),) if network_id is not None else ()
        rows = self.db.q(
            f"SELECT device_type, icon, COUNT(*) AS count FROM devices {where} "
            f"GROUP BY device_type ORDER BY count DESC, device_type",
            params,
        )
        return [{"type": r.get("device_type"), "icon": r.get("icon") or "▪", "count": int(r.get("count") or 0)} for r in rows]

    def dashboard(self, network_id: int | None = None) -> dict[str, Any]:
        """Aggregate everything the Dashboard view shows in one call."""
        network = self._network(network_id) or {}
        net_id = int(network["id"]) if network else None
        counts = self.counts(net_id)
        outages = self.outages(limit=8, network_id=net_id) if net_id is not None else self.outages(limit=8)
        active_schedules = [row for row in self.schedules(network_id=net_id) if row.get("active_now")] if net_id is not None else [row for row in self.schedules() if row.get("active_now")]
        return {
            "network": network,
            "counts": counts,
            "unread_alerts": self.unread_alert_count(net_id),
            "recent_alerts": self.alerts(limit=8, network_id=net_id),
            "recent_events": self.events(limit=10, network_id=net_id),
            "latest_speed_test": (self.speed_tests(limit=1, network_id=net_id) or [None])[0],
            "latest_audit": (self.security_audits(limit=1, network_id=net_id) or [None])[0],
            "latest_camera_scan": (self.camera_scans(limit=1, network_id=net_id) or [None])[0],
            "last_scan": self.last_scan(net_id),
            "outages": outages,
            "open_outages": [row for row in outages if row.get("active")],
            "type_breakdown": self._type_breakdown(net_id),
            "active_schedules": active_schedules,
            "schedule_count": int(self.db.scalar("SELECT COUNT(*) FROM schedules WHERE enabled=1", default=0) or 0),
            "block_rule_count": int(self.db.scalar("SELECT COUNT(*) FROM block_rules", default=0) or 0),
            "scanning": bool(self.scanning),
            "scan_progress": self.scan_progress,
            "access": self.access.capabilities(),
            "camera_findings": self._camera_risk_count(net_id),
        }

    def _camera_risk_count(self, network_id: int | None) -> int:
        where = "WHERE network_id=? AND is_archived=0 AND device_type='camera' AND (is_authorized=0 OR owner='' OR owner='Unassigned')" if network_id is not None else "WHERE is_archived=0 AND device_type='camera' AND (is_authorized=0 OR owner='' OR owner='Unassigned')"
        params: tuple[Any, ...] = (int(network_id),) if network_id is not None else ()
        return int(self.db.scalar(f"SELECT COUNT(*) FROM devices {where}", params, default=0) or 0)

    def _monitoring_state(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.settings.get_bool("monitor_enabled", True)),
            "interval": self.settings.get_int("monitor_interval", 60),
            "outage_detection": bool(self.settings.get_bool("outage_detection", True)),
            "internet_ok": self._link_state.get("internet"),
            "gateway_ok": self._link_state.get("gateway"),
            "scheduler_running": bool(self._scheduler_thread and self._scheduler_thread.is_alive()),
            "last_check": int(getattr(self, "_last_outage_check", 0) or 0),
        }

    def status_payload(self) -> dict[str, Any]:
        """High-level JSON-serialisable status (API, MCP and TUI header)."""
        network = self.active_network() or {}
        net_id = int(network["id"]) if network else None
        dash = self.dashboard(net_id)
        counts = dash["counts"]
        api = self.api_status()
        return {
            "app": APP_NAME,
            "version": VERSION,
            "time": now_str(),
            "operator": str(self.settings.get("operator_name") or "Local operator"),
            "demo_mode": bool(self.settings.get_bool("demo_mode")),
            "network": network or None,
            "network_count": int(self.db.scalar("SELECT COUNT(*) FROM networks", default=0) or 0),
            "counts": counts,
            "unread_alerts": dash["unread_alerts"],
            "active_schedules": [
                {"id": r.get("id"), "name": r.get("name"), "action": r.get("action"), "target": r.get("target")}
                for r in dash["active_schedules"]
            ],
            "open_outages": dash["open_outages"],
            "last_scan": dash["last_scan"],
            "latest_speed_test": dash["latest_speed_test"],
            "latest_security_audit": dash["latest_audit"],
            "scanning": dash["scanning"],
            "monitoring": self._monitoring_state(),
            "access": dash["access"],
            "api": {
                "running": api["running"],
                "port": api["port"],
                "url": api["url"],
                "token_set": api["token_set"],
                "requests": api["requests"],
            },
        }

    # ---------------------------------------------------------------- local API
    def ensure_api_token(self, rotate: bool = False) -> str:
        """Return the API token, generating (or rotating) one if needed."""
        token = str(self.settings.get("api_token") or "").strip()
        if token and not rotate:
            return token
        token = secrets.token_urlsafe(24)
        self.settings.set("api_token", token)
        self.emit("settings_changed", key="api_token")
        return token

    def log_api(self, method: str, path: str, status: int) -> None:
        """Record one API request in the local audit log."""
        try:
            self.db.x(
                "INSERT INTO api_log(created_at, method, path, status) VALUES (?,?,?,?)",
                (now_str(), str(method or "")[:10].upper(), str(path or "")[:200], int(status or 0)),
            )
        except Exception:
            log.warning("ignored error", exc_info=True)

    def api_requests(self, limit: int = 40) -> list[dict[str, Any]]:
        """Recent local API requests, newest first."""
        rows = self.db.q("SELECT * FROM api_log ORDER BY id DESC LIMIT ?", (max(1, min(int(limit or 40), 200)),))
        for row in rows:
            row["ago"] = ago(row.get("created_at"))
            row["when"] = local_ts(row.get("created_at"))
        return rows

    def api_status(self) -> dict[str, Any]:
        """Runtime state of the local REST/MCP server."""
        server = self._api
        running = bool(server and server.running)
        port = int(server.port) if server is not None else self.settings.get_int("api_port", 8765)
        token = str(self.settings.get("api_token") or "").strip()
        requests = int(self.db.scalar("SELECT COUNT(*) FROM api_log", default=0) or 0)
        return {
            "running": running,
            "enabled": bool(self.settings.get_bool("api_enabled", False)),
            "port": port,
            "url": f"http://127.0.0.1:{port}",
            "token": token,
            "token_set": bool(token),
            "error": str(server.error) if server is not None else "",
            "requests": requests,
        }

    def start_api(self, port: int | None = None) -> tuple[bool, str]:
        """Start the local API/MCP server on 127.0.0.1."""
        with self._api_lock:
            if self._api is not None and self._api.running:
                return True, f"API already running on {self._api.port}"
            chosen = int(port or self.settings.get_int("api_port", 8765))
            if chosen < 1024 or chosen > 65535:
                return False, "API port must be between 1024 and 65535"
            server = APIServer(self, port=chosen)
            ok, message = server.start()
            self._api = server
            if ok:
                self.settings.set("api_enabled", True)
                self.settings.set("api_port", chosen)
                self.emit("settings_changed", key="api_enabled")
            self.emit("api_changed", running=ok)
            return ok, message

    def stop_api(self) -> tuple[bool, str]:
        """Stop the local API/MCP server and keep it off."""
        self._shutdown_api()
        self.settings.set("api_enabled", False)
        self.emit("settings_changed", key="api_enabled")
        self.emit("api_changed", running=False)
        return True, "API stopped"

    def _shutdown_api(self) -> None:
        """Stop serving without changing the saved preference."""
        with self._api_lock:
            server, self._api = self._api, None
        if server is not None:
            server.stop()

    def rotate_api_token(self) -> str:
        """Generate a fresh API token."""
        token = self.ensure_api_token(rotate=True)
        self.emit("api_changed", running=bool(self._api and self._api.running))
        return token

    # ---------------------------------------------------------------- scheduler
    def start_scheduler(self) -> bool:
        """Start the periodic monitor/automation loop in a daemon thread."""
        if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
            return False
        if not self._acquire_scheduler_lock():
            return False
        self._scheduler_stop.clear()
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, name="fingtu-scheduler", daemon=True,
        )
        self._scheduler_thread.start()
        self.emit("scheduler_started")
        return True

    def _acquire_scheduler_lock(self) -> bool:
        """Allow one scheduler per database (the TUI or a headless monitor)."""
        if self._scheduler_lock_file is not None:
            return True
        handle = open(f"{self.db.path}.lock", "a+")
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return False
        self._scheduler_lock_file = handle
        return True

    def stop_scheduler(self, timeout: float = 3.0) -> None:
        """Signal the scheduler thread to stop and wait briefly."""
        self._scheduler_stop.set()
        thread = self._scheduler_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._scheduler_thread = None
        if self._scheduler_lock_file is not None:
            self._scheduler_lock_file.close()  # releases the lock
            self._scheduler_lock_file = None

    def _scheduler_loop(self) -> None:
        while not self._scheduler_stop.is_set():
            try:
                self._scheduler_tick()
            except Exception as exc:
                log.exception("scheduler tick failed")
                self.emit("scheduler_error", message=str(exc)[:300])
            self._scheduler_stop.wait(10.0)

    def _scheduler_tick(self, *, force: bool = False) -> dict[str, Any]:
        """Run one pass of schedules, monitoring, periodic scans/tests and pruning."""
        result: dict[str, Any] = {
            "scans": [], "audit": False, "camera_scan": False, "speedtest": False,
            "outage": None, "pruned": 0,
        }
        try:
            self._enforce_schedules()
        except Exception as exc:
            self.emit("scheduler_error", message=str(exc)[:300])
        now_dt = now()

        # Connectivity / outage probes.
        if self.settings.get_bool("monitor_enabled", True) and self.settings.get_bool("outage_detection", True):
            interval = max(15, self.settings.get_int("monitor_interval", 60))
            last = float(getattr(self, "_last_outage_check", 0.0) or 0.0)
            if force or time.time() - last >= interval:
                self._last_outage_check = time.time()
                result["outage"] = self._check_outages()

        # Periodic device rediscovery.
        if self.settings.get_bool("scheduled_scans", True):
            interval = max(15, self.settings.get_int("scan_interval", 300))
            nets = self.networks()
            if self.settings.get_bool("monitor_all_networks", True):
                targets = [n for n in nets if int(n.get("is_monitored") or 0)]
            else:
                targets = [n for n in nets if int(n.get("is_active") or 0)][:1]
            for net in targets:
                # Failed attempts count too, otherwise they repeat on every tick.
                last_scan = parse_ts(self.db.scalar(
                    "SELECT MAX(started_at) FROM scans WHERE network_id=?", (net["id"],),
                ) or net.get("last_scan_at"))
                if last_scan and (now_dt - last_scan).total_seconds() < interval:
                    continue
                if self.scanning:
                    break
                result["scans"].append(self.scan(network_id=int(net["id"]), trigger="schedule"))

        active = self.active_network() or {}
        net_id = int(active["id"]) if active else None

        # Periodic security audit.
        audit_interval = int(SCHEDULE_INTERVALS.get(str(self.settings.get("security_schedule") or "off"), 0) or 0)
        if audit_interval > 0 and net_id is not None:
            latest = self.security_audits(limit=1, network_id=net_id)
            last_ts = parse_ts(latest[0].get("started_at")) if latest else None
            if last_ts is None or (now_dt - last_ts).total_seconds() >= audit_interval:
                audit = self.run_security_audit(network_id=net_id, trigger="schedule")
                result["audit"] = bool(audit.get("ok"))

        # Periodic camera sweep.
        camera_interval = int(SCHEDULE_INTERVALS.get(str(self.settings.get("camera_schedule") or "off"), 0) or 0)
        if camera_interval > 0 and net_id is not None:
            latest = self.camera_scans(limit=1, network_id=net_id)
            last_ts = parse_ts(latest[0].get("started_at")) if latest else None
            # Needs an inventory to look through, so wait for the first scan.
            due = last_ts is None or (now_dt - last_ts).total_seconds() >= camera_interval
            if due and self.last_scan(net_id):
                self.run_camera_scan(network_id=net_id)
                result["camera_scan"] = True

        # Periodic speed test.
        speed_interval = int(SCHEDULE_INTERVALS.get(str(self.settings.get("speedtest_schedule") or "off"), 0) or 0)
        if speed_interval > 0 and net_id is not None:
            latest = self.speed_tests(limit=1, network_id=net_id)
            last_ts = parse_ts(latest[0].get("started_at")) if latest else None
            if last_ts is None or (now_dt - last_ts).total_seconds() >= speed_interval:
                self.run_speedtest(trigger="schedule", network_id=net_id)
                result["speedtest"] = True

        # History retention pruning (at most once per hour).
        last_prune = float(getattr(self, "_last_prune", 0.0) or 0.0)
        if force or time.time() - last_prune >= 3600:
            self._last_prune = time.time()
            result["pruned"] = self._prune_history()
        return result

    def _prune_history(self) -> int:
        """Delete history older than ``retention_days``. Returns rows removed."""
        days = max(1, self.settings.get_int("retention_days", 90))
        cutoff = (now() - timedelta(days=days)).isoformat(timespec="seconds")
        removed = 0
        targets = [
            ("events", "created_at"),
            ("alerts", "created_at"),
            ("scans", "finished_at"),
            ("speed_tests", "started_at"),
            ("security_audits", "started_at"),
            ("camera_scans", "started_at"),
        ]
        for table, column in targets:
            try:
                count = int(
                    self.db.scalar(
                        f"SELECT COUNT(*) FROM {table} WHERE {column}!='' AND {column}<?",
                        (cutoff,), default=0,
                    ) or 0
                )
                if count:
                    self.db.x(f"DELETE FROM {table} WHERE {column}!='' AND {column}<?", (cutoff,))
                    removed += count
            except Exception:
                log.warning("ignored error", exc_info=True)
        try:
            count = int(
                self.db.scalar(
                    "SELECT COUNT(*) FROM outages WHERE ended_at!='' AND ended_at<?",
                    (cutoff,), default=0,
                ) or 0
            )
            if count:
                self.db.x("DELETE FROM outages WHERE ended_at!='' AND ended_at<?", (cutoff,))
                removed += count
            count = int(
                self.db.scalar(
                    "SELECT COUNT(*) FROM presence_sessions WHERE ended_at!='' AND ended_at<?",
                    (cutoff,), default=0,
                ) or 0
            )
            if count:
                self.db.x("DELETE FROM presence_sessions WHERE ended_at!='' AND ended_at<?", (cutoff,))
                removed += count
        except Exception:
            log.warning("ignored error", exc_info=True)
        try:
            old_reports = self.db.q(
                "SELECT id, path FROM reports WHERE created_at!='' AND created_at<?", (cutoff,)
            )
            for report in old_reports:
                path = str(report.get("path") or "")
                if path:
                    try:
                        Path(path).unlink(missing_ok=True)
                    except OSError:
                        pass
                self.db.x("DELETE FROM reports WHERE id=?", (report["id"],))
                removed += 1
        except Exception:
            log.warning("ignored error", exc_info=True)
        if removed:
            self.emit("history_pruned", removed=removed)
        return removed

    # ------------------------------------------------------------ device detail
    def device_timeline(self, ref: Any, limit: int = 40) -> list[dict[str, Any]]:
        """Recent events for one device, newest first."""
        device = self.find_device(ref)
        if not device:
            return []
        rows = self.db.q(
            "SELECT * FROM events WHERE device_id=? ORDER BY id DESC LIMIT ?",
            (device["id"], max(1, min(int(limit or 40), 200))),
        )
        for row in rows:
            row["ago"] = ago(row.get("created_at"))
            row["when"] = local_ts(row.get("created_at"))
        return rows

    def device_schedules(self, ref: Any) -> list[dict[str, Any]]:
        """Schedules targeting one device."""
        device = self.find_device(ref)
        if not device:
            return []
        return [row for row in self.schedules(network_id=device["network_id"]) if int(row.get("device_id") or 0) == int(device["id"])]

    # ------------------------------------------------------------------ cleanup
    def close(self) -> None:
        """Stop background work and close the SQLite connection."""
        try:
            self.stop_scheduler()
        except Exception:
            log.warning("ignored error", exc_info=True)
        try:
            self._shutdown_api()
        except Exception:
            log.warning("ignored error", exc_info=True)
        try:
            self.db.close()
        except Exception:
            log.warning("ignored error", exc_info=True)

    def __enter__(self) -> "Engine":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
