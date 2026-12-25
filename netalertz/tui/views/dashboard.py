"""Dashboard: workspace overview, KPIs, alerts, health and outages."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, ProgressBar, Static

from ...engine import Engine
from ..widgets import safe as escape
from ..widgets import PlainTable as DataTable, StatCard, event_text, safe, status_text
from .base import BaseView


# Discovery is phase-based, not a host counter; map each phase to an approximate
# fraction so the bar advances believably. ponytail: approximate, not exact %.
# Tokens must be unique to one message: "common" contains "on", "hostnames"
# contains "names", so order and keywords are chosen to avoid false matches.
_SCAN_PHASES = (
    ("starting", 0.04), ("pinging", 0.35), ("resolving", 0.82),
    ("names", 0.70), ("mdns", 0.70), ("host(s)", 0.90),
    ("probing", 0.55), ("discover", 0.12),
)


def scan_fraction(text: str) -> float:
    """Best-effort 0..1 progress from a scan phase message."""
    low = str(text).lower()
    for needle, fraction in _SCAN_PHASES:
        if needle in low:
            return fraction
    return 0.5


class DashboardView(BaseView):
    """At-a-glance state of the active workspace."""

    view_id = "dashboard"
    nav_title = "Dashboard"
    nav_subtitle = "network overview · health · latest alerts"

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._alerts: list[dict[str, Any]] = []
        self._events: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        """Compose header, KPI cards, alerts/health and activity/outages."""
        with Horizontal(id="dash-head"):
            with Vertical(id="dash-head-text"):
                yield Static("", id="dash-headline", markup=True)
                yield Static("", id="dash-summary", markup=True)
                yield Static("", id="scan-phase", markup=True)
                yield ProgressBar(total=100, show_eta=False, id="scan-bar")
            yield Button("Scan now  s", id="dash-scan", variant="primary")
        with Horizontal(id="dash-stats"):
            yield StatCard("Devices", "0", id="stat-devices")
            yield StatCard("Online", "0", note="currently connected", tone="success", id="stat-online")
            yield StatCard("Alerts", "0", id="stat-alerts", tone="error")
            yield StatCard("Risk", "0", id="stat-risk", tone="warning")
            yield StatCard("Speed", "—", id="stat-speed", tone="secondary")
        with Horizontal(id="dash-mid"):
            with Vertical(id="dash-alerts-panel", classes="panel"):
                yield Static("LATEST ALERTS  [dim]· Enter marks read[/]", classes="panel-title")
                yield DataTable(id="dash-alerts", cursor_type="row", zebra_stripes=True)
            with Vertical(id="dash-health-panel", classes="panel"):
                yield Static("NETWORK HEALTH", classes="panel-title")
                yield Static("", id="dash-health", markup=True)
        with Horizontal(id="dash-bottom"):
            with Vertical(id="dash-activity-panel", classes="panel"):
                yield Static("RECENT ACTIVITY", classes="panel-title")
                yield DataTable(id="dash-activity", cursor_type="row", zebra_stripes=True)
            with Vertical(id="dash-outages-panel", classes="panel"):
                yield Static("OUTAGES & SCHEDULES", classes="panel-title")
                yield DataTable(id="dash-outages", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Prepare tables then load the dashboard."""
        alerts = self.query_one("#dash-alerts", DataTable)
        alerts.add_column("When", width=14)
        alerts.add_column("Sev", width=7)
        alerts.add_column("Title", width=24)
        alerts.add_column("Read", width=4)
        activity = self.query_one("#dash-activity", DataTable)
        activity.add_column("When", width=14)
        activity.add_column("Event", width=14)
        activity.add_column("Device", width=18)
        activity.add_column("Title", width=None)
        outages = self.query_one("#dash-outages", DataTable)
        outages.add_column("Kind", width=9)
        outages.add_column("When", width=14)
        outages.add_column("Duration", width=10)
        outages.add_column("State", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload overview aggregates from the engine."""
        net = self.engine.active_network()
        net_id = int(net["id"]) if net else None
        dash = self.engine.dashboard(net_id)
        counts = dash.get("counts") or {}
        alerts = dash.get("recent_alerts") or []
        events = dash.get("recent_events") or []
        outages = dash.get("outages") or []
        self._alerts = alerts
        self._events = events

        # Header
        network = dash.get("network") or {}
        if network:
            headline = f"[b]{escape(str(network.get('name') or 'Network'))}[/]  [dim]{escape(str(network.get('cidr') or 'no CIDR'))}[/]"
            bits = [
                f"gateway {escape(str(network.get('gateway') or '—'))}",
                f"workspace {escape(str(network.get('workspace') or 'Personal'))}",
                f"role {escape(str(network.get('role') or 'Owner'))}",
            ]
            if network.get("is_monitored"):
                bits.append("monitored")
            summary = "  ·  ".join(bits)
        else:
            headline = "[b]No network configured[/]"
            summary = "Add a network from the Networks view to get started."
        self.query_one("#dash-headline", Static).update(headline)
        self.query_one("#dash-summary", Static).update(summary)

        # KPI cards
        self.query_one("#stat-devices", StatCard).update_stat(
            str(counts.get("total", 0)),
            f"{counts.get('online', 0)} online · {counts.get('offline', 0)} offline",
        )
        self.query_one("#stat-online", StatCard).update_stat(
            str(counts.get("online", 0)),
            f"{counts.get('new', 0)} new · {counts.get('blocked', 0)} blocked",
        )
        alerts_card = self.query_one("#stat-alerts", StatCard)
        alerts_card.update_stat(
            str(dash.get("unread_alerts", 0)),
            "unread alerts" if dash.get("unread_alerts") else "all clear",
            "error" if dash.get("unread_alerts") else "success",
        )
        risk_total = int(counts.get("high_risk", 0)) + int(counts.get("medium_risk", 0))
        risk_card = self.query_one("#stat-risk", StatCard)
        risk_card.update_stat(
            str(risk_total),
            f"{counts.get('high_risk', 0)} high · {counts.get('medium_risk', 0)} medium",
        )
        latest_audit = dash.get("latest_audit")
        risk_note = (
            f"grade {latest_audit.get('grade') or '?'} · router {latest_audit.get('risk_level') or '?'}"
            if latest_audit else "no audit yet"
        )
        risk_card.update_stat(str(risk_total), risk_note) if latest_audit else None
        speed = dash.get("latest_speed_test")
        speed_card = self.query_one("#stat-speed", StatCard)
        if speed:
            speed_card.update_stat(
                f"{float(speed.get('download_mbps') or 0):.0f}↓",
                f"{float(speed.get('upload_mbps') or 0):.0f}↑ Mbps · ping {float(speed.get('ping_ms') or 0):.0f} ms",
            )
        else:
            speed_card.update_stat("—", "run one in Tools")

        # Alerts table
        table = self.query_one("#dash-alerts", DataTable)
        table.clear()
        for alert in alerts:
            sev = str(alert.get("severity") or "info")
            table.add_row(
                Text(str(alert.get("ago") or alert.get("when") or "—"), style="dim"),
                Text(sev.title(), style=f"bold {self._sev_color(sev)}"),
                str(alert.get("title") or "—"),
                "•" if not alert.get("read") else "✓",
                key=str(alert.get("id")),
            )
        if not alerts:
            table.add_row("—", "—", "No alerts yet", "", key="none")

        # Activity table
        activity = self.query_one("#dash-activity", DataTable)
        activity.clear()
        for event in events[:8]:
            activity.add_row(
                Text(str(event.get("ago") or event.get("when") or "—"), style="dim"),
                event_text(str(event.get("kind") or "")),
                str(event.get("device_name") or "—"),
                str(event.get("title") or ""),
                key=str(event.get("id")),
            )
        if not events:
            activity.add_row("—", Text("—", style="dim"), "—", "No activity recorded yet", key="none")

        # Outages and schedules
        outages_table = self.query_one("#dash-outages", DataTable)
        outages_table.clear()
        for outage in outages[:4]:
            state = "active" if outage.get("active") else "closed"
            outages_table.add_row(
                str(outage.get("kind") or "link").title(),
                Text(str(outage.get("ago") or "—"), style="dim"),
                str(outage.get("duration_text") or "—"),
                Text(state, style="bold #f7768e" if outage.get("active") else "dim"),
                key=f"outage-{outage.get('id')}",
            )
        active_schedules = dash.get("active_schedules") or []
        for sched in active_schedules[:4]:
            outages_table.add_row(
                "schedule",
                Text("now", style="dim"),
                f"{sched.get('action') or ''}",
                Text(f"{sched.get('name') or ''} → {sched.get('target') or 'All devices'}", style="bold #bb9af7"),
                key=f"schedule-{sched.get('id')}",
            )
        if not outages and not active_schedules:
            outages_table.add_row("—", "—", "—", "No outages or active schedules", key="none")

        # Health summary
        scan = dash.get("last_scan") or {}
        api = self.engine.api_status()
        sched_state = self.engine._monitoring_state() if hasattr(self.engine, "_monitoring_state") else {}
        if not sched_state:
            sched_state = {
                "enabled": self.engine.settings.get_bool("monitor_enabled", True),
                "interval": self.engine.settings.get_int("monitor_interval", 60),
                "scheduler_running": False,
            }
        method = self.engine.scanner.effective_method()
        lines = [
            f"[dim]scan method[/]   [#7dcfff]{escape(str(method))}[/]",
            f"[dim]scheduler[/]    {'[#9ece6a]running[/]' if sched_state.get('running') or sched_state.get('scheduler_running') else ('[#9ece6a]enabled[/]' if sched_state.get('enabled') else '[dim]paused[/]')}   [dim]every {sched_state.get('interval', '—')}s[/]",
        ]
        if scan:
            lines.append(
                f"[dim]last scan[/]    {escape(str(scan.get('ago') or '—'))}  "
                f"[dim]· {scan.get('hosts_found', 0)} hosts · {scan.get('new_devices', 0)} new[/]"
            )
        else:
            lines.append("[dim]last scan[/]    never")
        lines.append(
            f"[dim]monitoring[/]   {escape(str(counts.get('online', 0)))} online · "
            f"{escape(str(counts.get('offline', 0)))} offline"
        )
        audit = dash.get("latest_audit")
        lines.append(
            "[dim]router audit[/] "
            + (
                f"[{self._sev_color(str(audit.get('risk_level') or 'low'))}]"
                f"grade {escape(str(audit.get('grade') or '?'))} · {escape(str(audit.get('risk_level') or 'low'))}[/]"
                if audit else "[dim]not run yet[/]"
            )
        )
        cameras = dash.get("camera_findings", 0)
        lines.append(
            f"[dim]cameras[/]      {counts.get('cameras', 0)} known · "
            + (f"[#f7768e]{cameras} need review[/]" if cameras else "[#9ece6a]none suspicious[/]")
        )
        lines.append(
            f"[dim]local API[/]    "
            + (f"[#9ece6a]on[/] [dim]{escape(str(api.get('url')))}[/]" if api.get("running") else "[dim]off[/]")
        )
        access = dash.get("access") or {}
        if access:
            lines.append(
                f"[dim]firewall[/]     {escape(str(access.get('backend') or 'unknown'))} · "
                + ("[#e0af68]demo mode[/]" if access.get("simulated") else "[dim]this computer only[/]")
            )
        self.query_one("#dash-health", Static).update("\n".join(lines))

        try:
            button = self.query_one("#dash-scan", Button)
            scanning = bool(dash.get("scanning"))
            button.disabled = scanning
            button.label = "Scanning…" if scanning else "Scan now  s"
            self.query_one("#dash-head").set_class(scanning, "scanning")
            if scanning:
                phase = str(self.engine.scan_progress or "Scanning…")
                self.query_one("#scan-phase", Static).update(f"[#7dcfff]◉[/] {phase}")
                self.query_one("#scan-bar", ProgressBar).update(total=100, progress=scan_fraction(phase) * 100)
            else:
                self.query_one("#scan-bar", ProgressBar).update(progress=0)
        except Exception:
            pass

    @staticmethod
    def _sev_color(sev: str) -> str:
        return {
            "error": "#f7768e", "critical": "#f7768e", "warning": "#e0af68",
            "warn": "#e0af68", "info": "#7dcfff", "low": "#7dcfff",
            "success": "#9ece6a", "high": "#f7768e", "medium": "#e0af68",
        }.get(sev.lower(), "#7dcfff")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Run a scan from the dashboard button."""
        if event.button.id == "dash-scan":
            event.stop()
            self.action_scan()

    def action_scan(self) -> None:
        """Trigger a background scan."""
        starter = getattr(self.app, "start_scan", None)
        if callable(starter):
            starter()
        else:
            started = self.engine.scan_async(trigger="manual")
            self.notify("Discovery scan started" if started else "A scan is already running",
                        "information" if started else "warning")
        self.refresh_data()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Mark an alert read when selected in the dashboard list."""
        if event.data_table.id != "dash-alerts":
            return
        key = str(event.row_key.value or "")
        if key.isdigit():
            self.engine.mark_alert_read(int(key))
            self.refresh_data()
            self.refresh_chrome()
