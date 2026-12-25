"""Textual application shell for FingTUI: navigation, timers, scans and themes."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import ContentSwitcher, Static

from ..config import VERSION, db_path
from ..engine import Engine
from ..utils import ago, human_bytes
from .detail import DeviceDetailScreen
from .themes import DEFAULT_THEME, PaletteFilter, THEMES, THEME_ORDER
from .views import VIEW_CLASSES, BaseView
from .widgets import safe as escape
from .widgets import FooterBar, NavItem, Sidebar, TopBar, clock_parts

SEVERITY = {
    "alert": "error",
    "error": "error",
    "warn": "warning",
    "warning": "warning",
    "success": "information",
    "info": "information",
}

NAV_IDS = [
    "dashboard",
    "devices",
    "timeline",
    "people",
    "security",
    "tools",
    "control",
    "reports",
    "networks",
    "settings",
    "help",
]

CHANGE_EVENTS = {
    "alert_created",
    "alerts_changed",
    "api_changed",
    "audit_done",
    "camera_scan_done",
    "devices_changed",
    "history_pruned",
    "members_changed",
    "networks_changed",
    "outages_changed",
    "people_changed",
    "reports_changed",
    "schedules_changed",
    "settings_changed",
    "speedtest_done",
}


class FingTUIApp(App):
    """FingTUI — Fing-style network intelligence in the terminal."""

    CSS_PATH = "theme.tcss"
    TITLE = "FingTUI"
    SUB_TITLE = "the network, under your cursor"
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit", priority=True),
        Binding("f2", "cycle_theme", "Theme"),
        Binding("s", "scan", "Scan"),
        Binding("r", "refresh", "Refresh"),
        Binding("question_mark", "view_help", "Help"),
        Binding("f1", "view_help", "Help", show=False),
        Binding("1", "view_dashboard", "Dashboard", show=False),
        Binding("2", "view_devices", "Devices", show=False),
        Binding("3", "view_timeline", "Timeline", show=False),
        Binding("4", "view_people", "People", show=False),
        Binding("5", "view_security", "Security", show=False),
        Binding("6", "view_tools", "Tools", show=False),
        Binding("7", "view_control", "Control", show=False),
        Binding("8", "view_reports", "Reports", show=False),
        Binding("9", "view_networks", "Networks", show=False),
        Binding("0", "view_settings", "Settings", show=False),
    ]

    def __init__(
        self,
        database: str | Path | None = None,
        *,
        allow_scan: bool = True,
        interval: int | None = None,
        scan_on_start: bool | None = None,
        demo: bool = False,
    ) -> None:
        super().__init__()
        self._palette = PaletteFilter()
        self.engine = Engine(database or db_path())
        self.allow_scan = bool(allow_scan)
        self.scan_on_start = scan_on_start
        self.demo = bool(demo)
        if self.demo:
            self.engine.settings.session["demo_mode"] = True
        if interval is not None:
            self.engine.settings.session["scan_interval"] = max(15, int(interval))
        self.current_view = "dashboard"
        self._scanning_since: float | None = None
        self._closed = False
        self._monitored_elsewhere = False
        # NB: App itself uses ``_resize_timer`` for layout reflow. Never reuse
        # that name here, or the screen stops resizing with the terminal.
        self._resize_refresh_timer = None

    def get_line_filters(self):
        """Repaint view colours before Textual's own filters run."""
        return [self._palette, *super().get_line_filters()]

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        """Compose the persistent application shell."""
        with Vertical(id="app-shell"):
            yield TopBar()
            with Horizontal(id="main"):
                yield Sidebar()
                yield ContentSwitcher(
                    *[view_class(self.engine) for view_class in VIEW_CLASSES],
                    initial="view-dashboard",
                    id="content",
                )
            yield FooterBar()

    def on_mount(self) -> None:
        """Register themes, start timers and schedule the first scan."""
        for theme in THEMES.values():
            self.register_theme(theme)
        # Panel titles sit in the border line, as in a tiling window manager.
        for title in self.query(".panel > .panel-title:first-child").results(Static):
            title.parent.border_title = title.content
            title.display = False
        saved_theme = str(self.engine.settings.get("theme") or DEFAULT_THEME)
        self.apply_theme(saved_theme if saved_theme in THEME_ORDER else DEFAULT_THEME, persist=False)

        self.refresh_sidebar()
        self.update_topbar()
        self.set_interval(1.0, self._tick_clock)
        self.set_interval(0.4, self._poll_events)
        self.set_interval(5.0, self._tick_refresh)

        if self.allow_scan:
            self._monitored_elsewhere = not self.engine.start_scheduler()
            if self._monitored_elsewhere:
                self.notify("Another FingTUI instance is monitoring; showing its data")
            should_scan = (
                self.scan_on_start
                if self.scan_on_start is not None
                else self.engine.settings.get_bool("auto_scan_on_start")
            )
            if should_scan and not self._monitored_elsewhere:
                self.set_timer(1.6, self._scan_on_launch)

        if self.engine.settings.get_bool("api_enabled") and not self._monitored_elsewhere:
            try:
                ok, message = self.engine.start_api()
                if not ok:
                    self.notify(f"Local API did not start: {message}", "warning")
            except Exception as exc:
                self.notify(f"Local API did not start: {exc}", "warning")

        self._apply_layout()
        self.switch_view("dashboard", notify=False)

    def _apply_layout(self, width: int | None = None, height: int | None = None) -> None:
        """Toggle responsive classes for narrow or short terminals."""
        try:
            shell = self.query_one("#app-shell")
        except Exception:
            return
        width = self.size.width if width is None else width
        height = self.size.height if height is None else height
        shell.set_class(width < 132, "narrow")
        shell.set_class(height < 40, "short")
        tiny = width < 110
        shell.set_class(tiny, "tiny")
        shell.set_class(width < 76, "micro")
        for item in self.query(NavItem):
            try:
                item.set_compact(tiny)
            except Exception:
                pass

    def on_resize(self, event) -> None:
        """Re-evaluate responsive layout after a terminal resize."""
        size = getattr(event, "size", None)
        if size is not None:
            self._apply_layout(size.width, size.height)
        else:
            self._apply_layout()
        if self._resize_refresh_timer is not None:
            try:
                self._resize_refresh_timer.stop()
            except Exception:
                pass
        self._resize_refresh_timer = self.set_timer(0.25, self.refresh_current)

    def on_unmount(self) -> None:
        """Stop background workers and close the local engine once."""
        if self._closed:
            return
        self._closed = True
        try:
            self.engine.close()
        except Exception:
            pass

    # ------------------------------------------------------------------ top bar
    def _tick_clock(self) -> None:
        """Update the clock once a second."""
        clock, date = clock_parts()
        try:
            self.query_one(TopBar).update_clock(clock, date)
        except Exception:
            pass

    def update_topbar(self) -> None:
        """Refresh active network, scan state and footer metadata."""
        try:
            targets = self.engine.scanner.plan_targets()
            network = escape(targets[0]) if targets else "no network"
            method = self.engine.scanner.effective_method()
            if self.engine.scanning:
                elapsed = int(time.monotonic() - (self._scanning_since or time.monotonic()))
                progress = getattr(self.engine, "scan_progress", "") or ""
                extra = f" · {escape(progress)}" if progress else ""
                scan_line = f"[#7dcfff]◉ scanning[/] [dim]{elapsed}s · {escape(method)}{extra}[/]"
            else:
                last = self.engine.last_scan()
                when = ago(last.get("started_at")) if last else "never"
                scan_line = f"[dim]last scan {escape(when)} · {escape(method)}[/]"
            clock, date = clock_parts()
            network_line = f"[#9ece6a]●[/] {network}"
            if self.engine.settings.get_bool("demo_mode"):
                network_line += " [dim]· demo[/]"
            elif self._api_running():
                network_line += " [dim]· api[/]"
            self.query_one(TopBar).update_meta(network_line, scan_line, clock, date)
            db_file = Path(self.engine.db.path)
            size = human_bytes(db_file.stat().st_size) if db_file.exists() else "0 B"
            self.query_one("#footer-meta", Static).update(
                f"v{VERSION}  ·  {self.theme}  ·  db {size}"
            )
        except Exception:
            pass

    def _api_running(self) -> bool:
        """Return whether the local API server is active."""
        try:
            return bool(self.engine.api_status().get("running"))
        except Exception:
            return False

    def refresh_sidebar(self) -> None:
        """Refresh navigation counters and the live network summary."""
        try:
            net = self.engine.active_network()
            net_id = int(net["id"]) if net else None
            counts = self.engine.counts(net_id)
            active = max(0, counts.get("total", 0) - counts.get("archived", 0))
            unread = self.engine.unread_alert_count(net_id)
            try:
                active_schedules = sum(
                    1 for row in self.engine.schedules(network_id=net_id)
                    if row.get("active_now")
                )
            except Exception:
                active_schedules = 0
            try:
                network_count = len(self.engine.networks())
            except Exception:
                network_count = 0

            badges = {
                "dashboard": (counts.get("online", 0) or None, ""),
                "devices": (active or None, ""),
                "timeline": (unread or None, "alert"),
                "people": (None, ""),
                "security": (counts.get("high_risk", 0) or None, "alert"),
                "tools": (None, ""),
                "control": (active_schedules or None, ""),
                "reports": (None, ""),
                "networks": (network_count if network_count > 1 else None, ""),
                "settings": (None, ""),
                "help": (None, ""),
            }
            for nav_id in NAV_IDS:
                item = self._nav(nav_id)
                count, tone = badges.get(nav_id, (None, ""))
                item.set_count(count, tone)
                item.set_active(nav_id == self.current_view)

            targets = self.engine.scanner.plan_targets()
            demo = self.engine.settings.get_bool("demo_mode")
            self.query_one("#sidebar-status", Static).update(
                f"[#9ece6a]●[/] {counts.get('online', 0)} online  "
                f"[#7f849c]○[/] {counts.get('offline', 0)} offline\n"
                f"[#f7768e]⊘[/] {counts.get('blocked', 0)} blocked  "
                f"[#7dcfff]✦[/] {counts.get('new', 0)} new\n"
                f"[dim]{escape(targets[0]) if targets else 'no target'}[/]\n"
                f"[dim]{escape(self.engine.scanner.effective_method())}"
                f"{' · demo mode' if demo else ''} · v{VERSION}[/]"
            )
        except Exception:
            # The sidebar must never crash the app during startup.
            pass

    def _nav(self, nav_id: str) -> NavItem:
        """Return a navigation row by id."""
        return self.query_one(f"#nav-{nav_id}", NavItem)

    # --------------------------------------------------------------- navigation
    def on_nav_item_selected(self, event: NavItem.Selected) -> None:
        """Switch views when a sidebar row is clicked."""
        event.stop()
        self.switch_view(event.nav_id)

    def switch_view(self, nav_id: str, notify: bool = True) -> None:
        """Show one view and refresh its data."""
        if nav_id not in NAV_IDS:
            return
        self.current_view = nav_id
        try:
            switcher = self.query_one("#content", ContentSwitcher)
            switcher.current = f"view-{nav_id}"
            view = self.query_one(f"#view-{nav_id}", BaseView)
        except Exception:
            return
        view.refresh_view()
        self._focus_view(view)
        for candidate in NAV_IDS:
            try:
                self._nav(candidate).set_active(candidate == nav_id)
            except Exception:
                pass
        try:
            self.query_one(TopBar).update_view(view.nav_title, view.nav_subtitle)
        except Exception:
            pass
        if notify:
            self.update_topbar()

    @staticmethod
    def _focus_view(view: BaseView) -> None:
        """Focus the main interactive widget so view shortcuts keep working."""
        from textual.widgets import DataTable, Input, RichLog, Tree

        for widget_type in (DataTable, Tree, RichLog, Input):
            for widget in view.query(widget_type):
                try:
                    if widget.is_mounted and widget.display and not getattr(widget, "disabled", False):
                        widget.focus()
                        return
                except Exception:
                    continue

    def action_view_dashboard(self) -> None:
        self.switch_view("dashboard")

    def action_view_devices(self) -> None:
        self.switch_view("devices")

    def action_view_timeline(self) -> None:
        self.switch_view("timeline")

    def action_view_people(self) -> None:
        self.switch_view("people")

    def action_view_security(self) -> None:
        self.switch_view("security")

    def action_view_tools(self) -> None:
        self.switch_view("tools")

    def action_view_control(self) -> None:
        self.switch_view("control")

    def action_view_reports(self) -> None:
        self.switch_view("reports")

    def action_view_networks(self) -> None:
        self.switch_view("networks")

    def action_view_settings(self) -> None:
        self.switch_view("settings")

    def action_view_help(self) -> None:
        self.switch_view("help")

    # -------------------------------------------------------------------- themes
    def apply_theme(self, name: str, persist: bool = True) -> None:
        """Apply one of the bundled palettes."""
        theme = name if name in THEME_ORDER else DEFAULT_THEME
        self._palette.theme = theme
        self.theme = theme
        if persist:
            try:
                self.engine.set_setting("theme", theme)
            except Exception:
                try:
                    self.engine.settings.set("theme", theme)
                except Exception:
                    pass
        self.update_topbar()
        self.refresh_sidebar()

    def action_cycle_theme(self) -> None:
        """Cycle through the bundled palettes."""
        try:
            index = THEME_ORDER.index(self.theme)
        except ValueError:
            index = 0
        new_theme = THEME_ORDER[(index + 1) % len(THEME_ORDER)]
        self.apply_theme(new_theme)
        self.notify(f"Theme · {new_theme}")

    # --------------------------------------------------------------------- scans
    def _scan_on_launch(self) -> None:
        """Scan at startup unless the scheduler already began."""
        if not self.engine.scanning:
            self.start_scan()

    def start_scan(self) -> None:
        """Start a background discovery scan."""
        if not self.allow_scan:
            self.notify("Scanning is disabled for this session", "warning")
            return
        if self.engine.scanning or self._scanning_since is not None:
            self.notify("A scan is already running", "warning")
            return
        self._scanning_since = time.monotonic()
        self.update_topbar()
        self.notify("Discovery scan started")
        self._scan_worker()

    @work(thread=True, exclusive=True, group="scan")
    def _scan_worker(self) -> None:
        """Run the scan pipeline on a worker thread."""
        try:
            self.engine.scan(trigger="manual")
        except Exception as exc:
            self.engine.emit("scan_error", message=str(exc)[:300])

    def action_scan(self) -> None:
        """Binding target for s."""
        self.start_scan()

    def action_refresh(self) -> None:
        """Refresh the active view and shell metadata."""
        self.refresh_current()
        self.refresh_sidebar()
        self.update_topbar()
        self.notify("Refreshed")

    def refresh_current(self) -> None:
        """Refresh the visible view, if it supports it."""
        try:
            view = self.query_one(f"#view-{self.current_view}", BaseView)
        except Exception:
            return
        try:
            view.refresh_view()
        except Exception:
            pass

    # ------------------------------------------------------------------ events
    def _poll_events(self) -> None:
        """Drain engine events and update the interface."""
        dirty_chrome = False
        dirty_view = False
        for event in self.engine.drain_events(200):
            kind = str(event.get("type") or "")
            if kind == "scan_start":
                self._scanning_since = time.monotonic()
                dirty_chrome = True
                dirty_view = True
            elif kind in {"scan_done", "scan_error"}:
                self._scanning_since = None
                if kind == "scan_done":
                    summary = event.get("summary") or {}
                    self.notify(
                        f"Scan complete · {summary.get('found', 0)} found · "
                        f"{summary.get('new', 0)} new · {summary.get('duration', '?')}s",
                        "information",
                    )
                else:
                    self.notify(str(event.get("message") or "Scan failed"), "error")
                dirty_chrome = True
                dirty_view = True
            elif kind == "scan_progress":
                dirty_chrome = True
                dirty_view = True
            elif kind == "notification":
                severity = SEVERITY.get(str(event.get("level") or ""), "information")
                self.notify(str(event.get("content") or "New alert"), severity)
                dirty_chrome = True
                dirty_view = True
            elif kind == "settings_changed":
                if str(event.get("key") or "") == "theme":
                    saved = str(self.engine.settings.get("theme") or DEFAULT_THEME)
                    if saved in THEME_ORDER and saved != self.theme:
                        self.apply_theme(saved, persist=False)
                dirty_chrome = True
                dirty_view = True
            elif kind in CHANGE_EVENTS:
                dirty_chrome = True
                dirty_view = True
            elif kind == "scheduler_error":
                self.notify(f"Scheduler: {event.get('message') or 'unknown error'}", "warning")
            elif kind in {"scheduler_started", "audit_start", "speedtest_start"}:
                continue
        if dirty_chrome:
            self.update_topbar()
            self.refresh_sidebar()
        if dirty_view:
            self.refresh_current()

    def _tick_refresh(self) -> None:
        """Periodically refresh the visible view and metadata."""
        self.update_topbar()
        self.refresh_sidebar()
        if self.engine.scanning:
            return
        try:
            view = self.query_one(f"#view-{self.current_view}", BaseView)
            if view.auto_refresh:
                view.refresh_view()
        except Exception:
            pass

    # ------------------------------------------------------------------ devices
    def open_device(self, ref: Any) -> None:
        """Open the device detail modal by id, MAC, IP or name."""
        if ref in (None, ""):
            return
        try:
            device = self.engine.find_device(ref)
            if device is None:
                self.notify(f"Device not found: {ref}", "warning")
                return
            self.push_screen(DeviceDetailScreen(self.engine, device.get("id", ref)))
        except Exception as exc:
            self.notify(f"Could not open device: {exc}", "error")

    def notify(self, message: str, severity: str = "information", **kwargs) -> None:  # type: ignore[override]
        """Show a toast, normalising invalid severities from callers."""
        if severity not in {"information", "warning", "error"}:
            severity = "information"
        # Messages carry device names and user input: never parse them as markup.
        kwargs.setdefault("markup", False)
        try:
            super().notify(str(message), severity=severity, **kwargs)  # type: ignore[arg-type]
        except Exception:
            pass


def run() -> None:
    """Entry point used by the CLI."""
    FingTUIApp().run()
