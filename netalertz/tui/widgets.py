"""Reusable FingTUI widgets: navigation rows, stat cards and status helpers."""

from __future__ import annotations

from datetime import datetime

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, DataTable, Digits, Input, Label, Select, Static, Switch, TextArea

STATUS_COLORS = {
    "online": "#9ece6a",
    "offline": "#7f849c",
    "down": "#f7768e",
    "sleeping": "#e0af68",
    "archived": "#bb9af7",
    "new": "#7dcfff",
    "blocked": "#f7768e",
    "ok": "#9ece6a",
    "error": "#f7768e",
    "running": "#7dcfff",
}

STATUS_GLYPHS = {
    "online": "●",
    "offline": "○",
    "down": "▼",
    "sleeping": "◐",
    "archived": "▣",
    "blocked": "⊘",
    "new": "✦",
}

LEVEL_COLORS = {
    "alert": "#f7768e",
    "error": "#f7768e",
    "warn": "#e0af68",
    "warning": "#e0af68",
    "high": "#f7768e",
    "medium": "#e0af68",
    "low": "#7dcfff",
    "success": "#9ece6a",
    "info": "#7dcfff",
    "ERROR": "#f7768e",
    "WARN": "#e0af68",
    "INFO": "#7dcfff",
    "DEBUG": "#7f849c",
}

EVENT_COLORS = {
    "new_device": "#7dcfff",
    "device_new": "#7dcfff",
    "online": "#9ece6a",
    "connected": "#9ece6a",
    "offline": "#7f849c",
    "disconnected": "#7f849c",
    "down": "#f7768e",
    "sleeping": "#e0af68",
    "blocked": "#f7768e",
    "block_failed": "#f7768e",
    "unblocked": "#9ece6a",
    "alert": "#e0af68",
    "scan": "#7aa2f7",
    "scan_error": "#f7768e",
    "security_audit": "#bb9af7",
    "camera_scan": "#bb9af7",
    "port_scan": "#7dcfff",
    "speedtest": "#9ece6a",
    "speedtest_error": "#f7768e",
    "schedule": "#bb9af7",
    "outage": "#f7768e",
    "report": "#7aa2f7",
    "settings": "#7f849c",
    "action": "#bb9af7",
}


def meter_text(value: float, maximum: float, color: str, width: int = 14) -> Text:
    """A compact block-character meter, e.g. ▓▓▓▓▓░░░░ for a risk/level gauge."""
    ratio = 0.0 if maximum <= 0 else max(0.0, min(1.0, value / maximum))
    filled = round(ratio * width)
    text = Text()
    text.append("▓" * filled, style=color)
    text.append("░" * (width - filled), style="dim")
    return text


def safe(value: object) -> str:
    """Escape text for a Static. Rich's escape() misses unclosed tags such as "[bold"."""
    return str(value if value is not None else "").replace("[", "\\[")


def level_color(level: str | None) -> str:
    """Return the palette colour for a level/severity/risk name."""
    return LEVEL_COLORS.get(str(level or "info").lower(), "#7dcfff")


def status_text(row: dict, with_label: bool = True) -> Text:
    """Build a coloured status indicator for a device row."""
    status = str(row.get("status") or "offline")
    color = STATUS_COLORS.get(status, "#7f849c")
    glyph = STATUS_GLYPHS.get(status, "○")
    text = Text()
    text.append(f"{glyph} ", style=f"bold {color}")
    if with_label:
        text.append(status.title(), style=color)
    return text


def status_cell(device: dict, label: bool = True) -> Text:
    """Render a coloured status value for tables (alias of status_text)."""
    return status_text(device, with_label=label)


def event_text(kind: str) -> Text:
    """Colour an event kind label."""
    label = str(kind or "event").replace("_", " ").title()
    return Text(label, style=f"bold {EVENT_COLORS.get(str(kind or ''), '#c0caf5')}")


def clock_parts() -> tuple[str, str]:
    """Return the current local time and date strings."""
    now = datetime.now()
    return now.strftime("%H:%M:%S"), now.strftime("%a %d %b")


class PlainTable(DataTable):
    """DataTable that shows strings literally: device names are untrusted."""

    def __init__(self, **kwargs) -> None:
        # The focused row is inverted, so its text must take the cursor colour.
        super().__init__(**{"cursor_foreground_priority": "css", **kwargs})

    def add_row(self, *cells, **kwargs):
        return super().add_row(*(Text(c) if isinstance(c, str) else c for c in cells), **kwargs)


class NavItem(Horizontal):
    """Clickable sidebar navigation row with an optional count badge."""

    class Selected(Message):
        """Posted when the row is activated."""

        def __init__(self, nav_id: str) -> None:
            super().__init__()
            self.nav_id = nav_id

    def __init__(self, nav_id: str, icon: str, label: str, hotkey: str = "") -> None:
        super().__init__(id=f"nav-{nav_id}", classes="nav-item")
        self.nav_id = nav_id
        self.icon = icon
        self.label = label
        self.hotkey = hotkey

    def compose(self) -> ComposeResult:
        """Compose the hotkey, icon/label and count columns."""
        yield Static(self.hotkey, classes="nav-key")
        yield Static(f"{self.icon}  {self.label}", classes="nav-label")
        yield Static("", classes="nav-count")

    def on_click(self) -> None:
        """Activate the row on click."""
        self.post_message(self.Selected(self.nav_id))

    def set_count(self, count: int | None, tone: str = "") -> None:
        """Update the right-hand badge."""
        try:
            widget = self.query_one(".nav-count", Static)
        except Exception:
            return
        widget.update(str(count) if count else "")
        widget.set_classes(f"nav-count {tone}".strip())

    def set_active(self, active: bool) -> None:
        """Toggle the active highlight."""
        self.set_class(active, "active")

    def set_compact(self, compact: bool) -> None:
        """Collapse the sidebar row to its icon."""
        self.set_class(compact, "compact")
        try:
            label = self.query_one(".nav-label", Static)
        except Exception:
            return
        label.update(self.icon if compact else f"{self.icon}  {self.label}")


class StatCard(Vertical):
    """Compact KPI card."""

    def __init__(
        self,
        label: str,
        value: str = "0",
        note: str = "",
        tone: str = "primary",
        id: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=f"stat-card tone-{tone}")
        self.tone = tone
        self.border_title = label.upper()
        self.initial_value = value
        self.initial_note = note

    def compose(self) -> ComposeResult:
        """Compose value and footnote; the label is the border title."""
        yield Digits(self.initial_value, classes="stat-value")
        yield Static(self.initial_note, classes="stat-note")

    def update_stat(self, value: str | int, note: str | None = None, tone: str | None = None) -> None:
        """Update the displayed value and optional note and tone."""
        if tone and tone != self.tone:
            self.remove_class(f"tone-{self.tone}").add_class(f"tone-{tone}")
            self.tone = tone
        self.query_one(".stat-value", Digits).update(str(value))
        if note is not None:
            self.query_one(".stat-note", Static).update(note)


class TopBar(Horizontal):
    """Application header: brand, active view, network state and clock."""

    def compose(self) -> ComposeResult:
        """Compose the header sections."""
        yield Static("▚ FINGTUI", id="top-brand")
        with Vertical(id="top-title-block"):
            yield Static("Dashboard", id="top-view")
            yield Static("the network, under your cursor", id="top-sub")
        yield Static("", id="top-spacer")
        with Vertical(id="top-meta"):
            yield Static("", id="top-network")
            yield Static("", id="top-scan")
        with Vertical(id="top-clock-block"):
            yield Static("", id="top-clock")
            yield Static("", id="top-date")

    def update_view(self, title: str, subtitle: str) -> None:
        """Set the active view title and subtitle."""
        self.query_one("#top-view", Static).update(title)
        self.query_one("#top-sub", Static).update(subtitle)

    def update_meta(self, network: str, scan_line: str, clock: str, date: str) -> None:
        """Update network, scan and clock labels."""
        self.query_one("#top-network", Static).update(network)
        self.query_one("#top-scan", Static).update(scan_line)
        self.update_clock(clock, date)

    def update_clock(self, clock: str, date: str) -> None:
        """Update just the clock labels (called once a second)."""
        self.query_one("#top-clock", Static).update(clock)
        self.query_one("#top-date", Static).update(date)


class Sidebar(Vertical):
    """Persistent navigation rail with live counters."""

    def compose(self) -> ComposeResult:
        """Compose navigation groups and the live network summary."""
        yield Static("MONITOR", classes="side-heading")
        yield NavItem("dashboard", "◈", "Dashboard", "1")
        yield NavItem("devices", "▤", "Devices", "2")
        yield NavItem("timeline", "≡", "Timeline", "3")
        yield NavItem("people", "▦", "People", "4")
        yield Static("SECURITY & CONTROL", classes="side-heading")
        yield NavItem("security", "◎", "Security", "5")
        yield NavItem("tools", "⌁", "Tools", "6")
        yield NavItem("control", "⚙", "Control", "7")
        yield Static("WORKSPACE", classes="side-heading")
        yield NavItem("reports", "▥", "Reports", "8")
        yield NavItem("networks", "⌂", "Networks", "9")
        yield NavItem("settings", "⚒", "Settings", "0")
        yield NavItem("help", "?", "Help", "?")
        yield Static("", id="sidebar-spacer")
        yield Static("", id="sidebar-status")


class FooterBar(Horizontal):
    """Bottom hint bar."""

    def compose(self) -> ComposeResult:
        """Compose hints and app metadata."""
        yield Static(
            "[b]1-0[/] views  [b]s[/] scan  [b]r[/] refresh  [b]F2[/] theme  [b]?[/] help  [b]ctrl+q[/] quit",
            id="footer-hints",
        )
        yield Static("", id="footer-meta")


class FormRow(Horizontal):
    """Horizontal label + control row used by form modals."""

    def __init__(self, label: str, control, hint: str = "") -> None:
        super().__init__(classes="form-row")
        self.control = control
        self.label_text = label
        self.hint = hint

    def compose(self) -> ComposeResult:
        """Compose the label and control."""
        with Vertical(classes="form-label-col"):
            yield Label(self.label_text, classes="field-label")
            if self.hint:
                yield Static(self.hint, classes="field-hint")
        yield self.control


class SwitchRow(Horizontal):
    """A labelled switch."""

    def __init__(self, label: str, switch: Switch, hint: str = "") -> None:
        super().__init__(classes="switch-row")
        self.label_text = label
        self.switch = switch
        self.hint = hint

    def compose(self) -> ComposeResult:
        """Compose label, hint and switch."""
        with Vertical(classes="form-label-col"):
            yield Label(self.label_text, classes="field-label")
            if self.hint:
                yield Static(self.hint, classes="field-hint")
        yield Static("", classes="switch-spacer")
        yield self.switch


class ModalShell(VerticalScroll):
    """Scrollable card container for modal dialogs."""

    pass


class TextAreaField(TextArea):
    """TextArea with a stable default height for forms."""

    def __init__(self, text: str = "", **kwargs) -> None:
        kwargs.setdefault("soft_wrap", True)
        super().__init__(text, **kwargs)


__all__ = [
    "Button",
    "EVENT_COLORS",
    "FooterBar",
    "FormRow",
    "Input",
    "LEVEL_COLORS",
    "Label",
    "ModalShell",
    "NavItem",
    "PlainTable",
    "STATUS_COLORS",
    "STATUS_GLYPHS",
    "Select",
    "Sidebar",
    "StatCard",
    "Switch",
    "SwitchRow",
    "TextArea",
    "TextAreaField",
    "TopBar",
    "clock_parts",
    "event_text",
    "level_color",
    "meter_text",
    "safe",
    "status_cell",
    "status_text",
]
