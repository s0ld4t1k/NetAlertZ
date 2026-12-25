"""Timeline: alert inbox and event stream side by side."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Select, Static

from ...engine import Engine
from ..widgets import PlainTable as DataTable, event_text, level_color, safe
from .base import BaseView, restore_table_cursor, table_cursor_key

ALERT_FILTERS = [
    ("All alerts", "all"),
    ("Unread only", "unread"),
    ("Errors", "error"),
    ("Warnings", "warning"),
    ("Info", "info"),
]


class TimelineView(BaseView):
    """Chronological alert inbox and raw event log."""

    view_id = "timeline"
    nav_title = "Timeline"
    nav_subtitle = "alerts · events · audit trail"

    BINDINGS = [
        Binding("m", "mark_all_read", "Mark all read"),
        Binding("d", "delete_selected", "Delete alert"),
        Binding("e", "export_timeline", "Export CSV"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._alerts: list[dict[str, Any]] = []
        self._events: list[dict[str, Any]] = []
        self._filter = "all"

    def compose(self) -> ComposeResult:
        """Compose toolbar plus alerts and events panels."""
        with Horizontal(classes="toolbar"):
            yield Static("Timeline", classes="toolbar-title")
            yield Select(options=ALERT_FILTERS, value="all", allow_blank=False, id="tl-filter")
            yield Button("Mark all read  m", id="tl-read-all", variant="primary")
            yield Button("Delete  d", id="tl-delete", variant="error")
            yield Button("Export  e", id="tl-export")
        with Horizontal(classes="subhead"):
            yield Static("", id="tl-count", classes="count-label")
            yield Static("Enter toggles an alert read · all times local", classes="hint")
        with Horizontal(id="timeline-split"):
            with Vertical(id="timeline-alerts-panel", classes="panel"):
                yield Static("ALERT INBOX  [dim]· newest first[/]", classes="panel-title")
                yield DataTable(id="timeline-alerts", cursor_type="row", zebra_stripes=True)
            with Vertical(id="timeline-events-panel", classes="panel"):
                yield Static("EVENT STREAM  [dim]· discovery, presence, security[/]", classes="panel-title")
                yield DataTable(id="timeline-events", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Define table columns."""
        alerts = self.query_one("#timeline-alerts", DataTable)
        alerts.add_column("When", width=10)
        alerts.add_column("Sev", width=8)
        alerts.add_column("Device", width=16)
        alerts.add_column("Title", width=None)
        alerts.add_column("Read", width=5)
        events = self.query_one("#timeline-events", DataTable)
        events.add_column("When", width=10)
        events.add_column("Kind", width=14)
        events.add_column("Device", width=16)
        events.add_column("Title", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload alerts and events for the active workspace."""
        try:
            value = str(self.query_one("#tl-filter", Select).value or "all")
        except Exception:
            value = self._filter
        self._filter = value if value not in ("None", "") else "all"
        net_id = self.active_network_id()
        unread_only = self._filter == "unread"
        alerts = self.engine.alerts(limit=120, network_id=net_id, unread_only=unread_only)
        if self._filter in {"error", "warning", "info"}:
            alerts = [a for a in alerts if str(a.get("severity") or "") == self._filter]
        events = self.engine.events(limit=160, network_id=net_id)
        self._alerts = alerts
        self._events = events

        alert_table = self.query_one("#timeline-alerts", DataTable)
        previous = table_cursor_key(alert_table)
        alert_table.clear()
        for alert in alerts:
            sev = str(alert.get("severity") or "info")
            unread = not bool(alert.get("read"))
            alert_table.add_row(
                Text(str(alert.get("ago") or alert.get("when") or "—"), style="dim"),
                Text(sev.title(), style=f"bold {level_color(sev)}"),
                str(alert.get("device_name") or alert.get("device_mac") or "—"),
                Text(str(alert.get("title") or "—"), style="bold" if unread else ""),
                Text("● new" if unread else "✓ read", style="bold #7dcfff" if unread else "dim"),
                key=str(alert.get("id")),
            )
        if not alerts:
            alert_table.add_row(
                Text("—", style="dim"), "—", "—",
                Text("No matching alerts", style="dim"), "—", key="none",
            )
        restore_table_cursor(alert_table, previous)

        event_table = self.query_one("#timeline-events", DataTable)
        previous = table_cursor_key(event_table)
        event_table.clear()
        for event in events:
            event_table.add_row(
                Text(str(event.get("ago") or event.get("when") or "—"), style="dim"),
                event_text(str(event.get("kind") or "")),
                str(event.get("device_name") or event.get("device_mac") or "—"),
                str(event.get("title") or "—"),
                key=str(event.get("id")),
            )
        if not events:
            event_table.add_row(
                Text("—", style="dim"), Text("—", style="dim"), "—",
                Text("No events recorded yet", style="dim"), key="none",
            )
        restore_table_cursor(event_table, previous)

        unread = self.engine.unread_alert_count(net_id)
        self.query_one("#tl-count", Static).update(
            f"[b]{len(alerts)}[/] alerts shown  [dim]·[/]  [#7dcfff]{unread} unread[/]  "
            f"[dim]·[/]  {len(events)} events"
        )

    def on_select_changed(self, event: Select.Changed) -> None:
        """Apply the alert filter."""
        if event.select.id == "tl-filter":
            self._filter = str(event.value or "all")
            self.refresh_data()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Toggle an alert's read state when selected."""
        if event.data_table.id != "timeline-alerts":
            return
        key = str(event.row_key.value or "")
        if key.isdigit():
            alert_id = int(key)
            current = next((a for a in self._alerts if str(a.get("id")) == key), {})
            if current.get("read"):
                try:
                    self.engine.db.x("UPDATE alerts SET read=0 WHERE id=?", (alert_id,))
                    self.engine.emit("alerts_changed")
                except Exception:
                    pass
            else:
                self.engine.mark_alert_read(alert_id)
            self.refresh_data()
            self.refresh_chrome()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle toolbar buttons."""
        handler = {
            "tl-read-all": self.action_mark_all_read,
            "tl-delete": self.action_delete_selected,
            "tl-export": self.action_export_timeline,
        }.get(event.button.id or "")
        if handler:
            handler()

    def _selected_key(self, table_id: str = "timeline-alerts") -> str | None:
        try:
            return table_cursor_key(self.query_one(f"#{table_id}", DataTable))
        except Exception:
            return None

    def action_mark_all_read(self) -> None:
        """Mark every alert in the workspace read."""
        changed = self.engine.mark_all_alerts_read(self.active_network_id())
        self.refresh_data()
        self.refresh_chrome()
        self.notify(f"Marked {changed} alert(s) read" if changed else "No unread alerts")

    def action_delete_selected(self) -> None:
        """Delete the selected alert."""
        key = self._selected_key("timeline-alerts")
        if not key or not key.isdigit():
            self.notify("Select an alert to delete", "warning")
            return
        title = next((a.get("title") for a in self._alerts if str(a.get("id")) == key), "alert")
        self.engine.delete_alert(int(key))
        self.refresh_data()
        self.refresh_chrome()
        self.notify(f"Deleted alert: {safe(str(title or ''))}")

    def action_export_timeline(self) -> None:
        """Write alerts and events to CSV files."""
        import csv
        from datetime import datetime

        from ...config import export_dir

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        folder = export_dir()
        try:
            folder.mkdir(parents=True, exist_ok=True)
            alert_path = folder / f"alerts-{stamp}.csv"
            with alert_path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["when", "severity", "device", "title", "message", "read"])
                for a in self._alerts:
                    writer.writerow([
                        a.get("when", ""), a.get("severity", ""),
                        a.get("device_name") or a.get("device_mac") or "",
                        a.get("title", ""), a.get("message", ""), bool(a.get("read")),
                    ])
            event_path = folder / f"events-{stamp}.csv"
            with event_path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["when", "kind", "level", "device", "title", "detail"])
                for e in self._events:
                    writer.writerow([
                        e.get("when", ""), e.get("kind", ""), e.get("level", ""),
                        e.get("device_name") or e.get("device_mac") or "",
                        e.get("title", ""), e.get("detail", ""),
                    ])
        except OSError as exc:
            self.notify(f"Export failed: {exc}", "error")
            return
        self.notify(f"Exported {len(self._alerts)} alerts and {len(self._events)} events → {folder}")
