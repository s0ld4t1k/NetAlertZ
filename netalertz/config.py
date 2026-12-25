"""Application paths, settings defaults and setting metadata for FingTUI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

APP_NAME = "FingTUI"
APP_SLUG = "fingtu"
VERSION = "2.0.0"
TAGLINE = "the network, under your cursor"

DEFAULT_SETTINGS: dict[str, Any] = {
    # discovery & monitoring
    "auto_scan_on_start": True,
    "scheduled_scans": True,
    "scan_interval": 300,
    "scan_target": "",
    "probe_ports": True,
    "resolve_hostnames": True,
    "monitor_enabled": True,
    "monitor_interval": 60,
    "monitor_all_networks": True,
    "outage_detection": True,
    "auto_block_unknown": False,
    "router_block": False,
    "router_brand": "",
    "router_host": "",
    "router_username": "admin",
    "router_password": "",
    "retention_days": 90,
    # alerts
    "alert_new_device": True,
    "alert_offline": True,
    "alert_online": False,
    "alert_risk": True,
    "alert_camera": True,
    "notify_desktop": False,
    "webhook_url": "",
    "telegram_token": "",
    "telegram_chat": "",
    "alert_email_to": "",
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_password": "",
    "smtp_starttls": True,
    # automation
    "security_schedule": "daily",
    "camera_schedule": "weekly",
    "speedtest_schedule": "off",
    # local API / MCP
    "api_enabled": False,
    "api_port": 8765,
    "api_token": "",
    # interface / profile / test mode
    "theme": "crt-amber",
    "operator_name": "Local operator",
    "workspace_role": "Owner",
    "demo_mode": False,
}

# Metadata drives the Settings view. ``internal`` entries are stored but hidden.
SETTING_META: dict[str, dict[str, Any]] = {
    "auto_scan_on_start": {
        "label": "Scan on launch",
        "group": "Discovery",
        "type": "bool",
        "help": "Run a device discovery scan when the app opens.",
    },
    "scheduled_scans": {
        "label": "Scheduled scans",
        "group": "Discovery",
        "type": "bool",
        "help": "Continuously rediscover devices on monitored intervals.",
    },
    "scan_interval": {
        "label": "Scan interval",
        "group": "Discovery",
        "type": "int",
        "min": 15,
        "max": 86400,
        "unit": "seconds",
        "help": "How often monitored networks are scanned (minimum 15 seconds).",
    },
    "scan_target": {
        "label": "Override target",
        "group": "Discovery",
        "type": "str",
        "placeholder": "192.168.1.0/24",
        "help": "Optional CIDR override. Leave blank to auto-detect the active network.",
    },
    "probe_ports": {
        "label": "Probe common ports",
        "group": "Discovery",
        "type": "bool",
        "help": "Identify devices by probing common service ports after discovery.",
    },
    "resolve_hostnames": {
        "label": "Resolve hostnames",
        "group": "Discovery",
        "type": "bool",
        "help": "Use reverse DNS and mDNS-style names when available.",
    },
    "monitor_enabled": {
        "label": "24/7 monitoring",
        "group": "Monitoring",
        "type": "bool",
        "help": "Watch arrivals, departures, gateway and internet availability.",
    },
    "monitor_interval": {
        "label": "Monitor interval",
        "group": "Monitoring",
        "type": "int",
        "min": 15,
        "max": 3600,
        "unit": "seconds",
        "help": "How often internet and gateway availability is checked.",
    },
    "monitor_all_networks": {
        "label": "Monitor all networks",
        "group": "Monitoring",
        "type": "bool",
        "help": "Scan every monitored network, not only the active one.",
    },
    "outage_detection": {
        "label": "Outage detection",
        "group": "Monitoring",
        "type": "bool",
        "help": "Record internet outages and host/power gaps in the timeline.",
    },
    "auto_block_unknown": {
        "label": "Auto Block unknown devices",
        "group": "Access control",
        "type": "bool",
        "help": "Automatically block newly discovered, unauthorized devices (demo mode simulates this).",
    },
    "router_block": {
        "label": "Block via router",
        "group": "Access control",
        "type": "bool",
        "help": "Cut a device off the whole internet through the router, not just this computer.",
    },
    "router_brand": {
        "label": "Router brand",
        "group": "Access control",
        "type": "str",
        "help": "Auto-detected from the gateway. Override: tp-link, xiaomi, tenda, d-link.",
    },
    "router_host": {
        "label": "Router address",
        "group": "Access control",
        "type": "str",
        "help": "Router IP or host. Blank uses the detected gateway.",
    },
    "router_username": {
        "label": "Router username",
        "group": "Access control",
        "type": "str",
        "help": "Admin login for the router (usually admin).",
    },
    "router_password": {
        "label": "Router password",
        "group": "Access control",
        "type": "secret",
        "help": "Admin password, tried only to apply router blocks. Stored locally (0600).",
    },
    "retention_days": {
        "label": "History retention",
        "group": "Storage",
        "type": "int",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "help": "Delete events and alerts older than this many days.",
    },
    "alert_new_device": {
        "label": "New device alerts",
        "group": "Alerts",
        "type": "bool",
        "help": "Alert when an unknown device joins the network.",
    },
    "alert_offline": {
        "label": "Device offline alerts",
        "group": "Alerts",
        "type": "bool",
        "help": "Alert when a known device leaves the network.",
    },
    "alert_online": {
        "label": "Device online alerts",
        "group": "Alerts",
        "type": "bool",
        "help": "Alert when a known device returns online.",
    },
    "alert_risk": {
        "label": "Security risk alerts",
        "group": "Alerts",
        "type": "bool",
        "help": "Alert when an audit finds high-risk exposure.",
    },
    "alert_camera": {
        "label": "Camera alerts",
        "group": "Alerts",
        "type": "bool",
        "help": "Alert when a possible hidden camera is detected.",
    },
    "notify_desktop": {
        "label": "Desktop notifications",
        "group": "Integrations",
        "type": "bool",
        "help": "Send alerts to the desktop via notify-send (Linux) or osascript (macOS).",
    },
    "webhook_url": {
        "label": "Webhook URL",
        "group": "Integrations",
        "type": "str",
        "placeholder": "https://hooks.example/…",
        "help": "POST a JSON alert payload to this URL.",
    },
    "telegram_token": {
        "label": "Telegram bot token",
        "group": "Integrations",
        "type": "secret",
        "help": "Optional Telegram bot token from @BotFather.",
    },
    "telegram_chat": {
        "label": "Telegram chat id",
        "group": "Integrations",
        "type": "str",
        "help": "Chat or channel id that receives alerts.",
    },
    "alert_email_to": {
        "label": "Alert email",
        "group": "Integrations",
        "type": "str",
        "placeholder": "you@example.com",
        "help": "Recipient for email alerts (requires SMTP settings below).",
    },
    "smtp_host": {
        "label": "SMTP host",
        "group": "Integrations",
        "type": "str",
        "placeholder": "smtp.example.com",
        "help": "SMTP server used to send email alerts.",
    },
    "smtp_port": {
        "label": "SMTP port",
        "group": "Integrations",
        "type": "int",
        "min": 1,
        "max": 65535,
        "help": "Usually 587 (STARTTLS) or 465 (SSL/TLS).",
    },
    "smtp_user": {
        "label": "SMTP user",
        "group": "Integrations",
        "type": "str",
        "help": "SMTP login username.",
    },
    "smtp_password": {
        "label": "SMTP password",
        "group": "Integrations",
        "type": "secret",
        "help": "SMTP login password or app password.",
    },
    "smtp_starttls": {
        "label": "SMTP STARTTLS",
        "group": "Integrations",
        "type": "bool",
        "help": "Upgrade SMTP connections with STARTTLS (disable for port 465).",
    },
    "security_schedule": {
        "label": "Router security schedule",
        "group": "Schedules",
        "type": "choice",
        "options": ["off", "daily", "2days", "weekly"],
        "help": "Automatic router vulnerability and security check cadence.",
    },
    "camera_schedule": {
        "label": "Camera scan schedule",
        "group": "Schedules",
        "type": "choice",
        "options": ["off", "daily", "2days", "weekly"],
        "help": "Automatic hidden camera detection cadence.",
    },
    "speedtest_schedule": {
        "label": "Speed test schedule",
        "group": "Schedules",
        "type": "choice",
        "options": ["off", "daily", "weekly"],
        "help": "Automatic internet speed test cadence.",
    },
    "api_enabled": {
        "label": "Local API & MCP server",
        "group": "API",
        "type": "bool",
        "help": "Serve a token-protected REST API and MCP endpoint on localhost.",
    },
    "api_port": {
        "label": "API port",
        "group": "API",
        "type": "int",
        "min": 1024,
        "max": 65535,
        "help": "TCP port for the local API (default 8765).",
    },
    "api_token": {
        "label": "API token",
        "group": "API",
        "type": "secret",
        "help": "Bearer token required by the REST API and MCP endpoint.",
        "internal": True,
    },
    "theme": {
        "label": "Theme",
        "group": "Interface",
        "type": "str",
        "help": "CRT or Omarchy terminal palette (F2 cycles themes).",
        "internal": True,
    },
    "operator_name": {
        "label": "Operator name",
        "group": "Profile",
        "type": "str",
        "help": "Name shown as the local workspace operator.",
    },
    "workspace_role": {
        "label": "Workspace role",
        "group": "Profile",
        "type": "choice",
        "options": ["Owner", "Admin", "Member", "Viewer"],
        "help": "Local role label for the operator. Shared workspaces are represented locally.",
        "internal": True,
    },
    "demo_mode": {
        "label": "Demo mode",
        "group": "Profile",
        "type": "bool",
        "help": "Simulate privileged actions instead of touching the host firewall.",
    },
}

SCHEDULE_INTERVALS = {
    "off": 0,
    "daily": 86400,
    "2days": 2 * 86400,
    "weekly": 7 * 86400,
}


def home() -> Path:
    """Return the user data directory (overridable for tests and portable use)."""
    override = os.environ.get("FINGTUI_HOME") or os.environ.get("NETALERTZ_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".fingtu"


def ensure_home() -> Path:
    """Create and return the data directory."""
    path = home()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    """Default SQLite database path."""
    return ensure_home() / "fingtu.db"


def demo_db_path() -> Path:
    """Demo data lives apart from the real inventory."""
    return ensure_home() / "demo.db"


def legacy_db_path() -> Path:
    """NetAlertZ 1.x database, imported once when no FingTUI database exists."""
    return Path.home() / ".netalertz" / "netalertz.db"


def export_dir() -> Path:
    """Directory for generated reports and exports."""
    path = ensure_home() / "exports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def log_path() -> Path:
    """Application log file."""
    return ensure_home() / "fingtu.log"


def _decode(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    """Typed access to key/value settings stored in SQLite."""

    def __init__(self, db, defaults: dict[str, Any] | None = None) -> None:
        self.db = db
        self.defaults = dict(DEFAULT_SETTINGS if defaults is None else defaults)
        self.session: dict[str, Any] = {}  # command-line overrides, never stored

    def get(self, key: str, default: Any = None) -> Any:
        """Return a setting as its typed value."""
        if key in self.session:
            return self.session[key]
        fallback = self.defaults.get(key, default)
        value = self.db.scalar("SELECT value FROM settings WHERE key=?", (key,))
        if value is None:
            return fallback
        if isinstance(fallback, bool):
            return _decode(value)
        if isinstance(fallback, int) and not isinstance(fallback, bool):
            try:
                return int(value)
            except (TypeError, ValueError):
                return fallback
        if isinstance(fallback, float):
            try:
                return float(value)
            except (TypeError, ValueError):
                return fallback
        text = str(value)
        return text

    def get_bool(self, key: str, default: bool = False) -> bool:
        """Return a boolean setting."""
        fallback = self.defaults.get(key, default)
        if isinstance(fallback, bool):
            return bool(self.get(key, fallback))
        return _decode(self.get(key, default))

    def get_int(self, key: str, default: int = 0) -> int:
        """Return an integer setting."""
        try:
            return int(self.get(key, self.defaults.get(key, default)))
        except (TypeError, ValueError):
            return int(default)

    def set(self, key: str, value: Any) -> None:
        """Persist a setting."""
        self.session.pop(key, None)
        if isinstance(value, bool):
            raw = "1" if value else "0"
        else:
            raw = "" if value is None else str(value)
        self.db.x(
            "INSERT INTO settings(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, raw),
        )

    def all(self) -> dict[str, Any]:
        """Return all defaults overlaid with stored values."""
        result = {key: self.get(key) for key in self.defaults}
        for row in self.db.q("SELECT key, value FROM settings"):
            key = row["key"]
            if key in result:
                continue
            result[key] = row["value"]
        return result

    def reset(self) -> None:
        """Restore every default setting except the API token."""
        for key, value in self.defaults.items():
            if key != "api_token":
                self.set(key, value)
