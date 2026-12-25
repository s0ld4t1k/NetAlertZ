"""Devices: searchable inventory with filters, manual add and CSV export."""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Select, Static

from ...config import export_dir
from ...engine import Engine
from ..detail import DeviceDetailScreen
from ..modals import NewDeviceModal
from ..widgets import PlainTable as DataTable, safe, status_text
from .base import BaseView, restore_table_cursor, selected_row, table_cursor_key

FILTERS = [
    ("All devices", "all"),
    ("Online", "online"),
    ("Offline", "offline"),
    ("Blocked", "blocked"),
    ("New", "new"),
    ("Favourite", "favorite"),
    ("Cameras", "cameras"),
    ("At risk", "risk"),
    ("Archived", "archived"),
]


class DevicesView(BaseView):
    """All discovered and manual devices on the active network."""

    view_id = "devices"
    nav_title = "Devices"
    nav_subtitle = "inventory · identity · ownership · access"

    BINDINGS = [
        Binding("n", "add_device", "Add device"),
        Binding("slash", "focus_search", "Search"),
        Binding("e", "export_csv", "Export CSV"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._devices: list[dict[str, Any]] = []
        self._status = "all"
        self._search = ""

    def compose(self) -> ComposeResult:
        """Compose the toolbar, status line and inventory table."""
        with Horizontal(classes="toolbar"):
            yield Static("Devices", classes="toolbar-title")
            yield Input(placeholder="Search name, IP, MAC, vendor, owner…", id="dev-search", classes="search-input")
            yield Select(options=FILTERS, value="all", allow_blank=False, id="dev-filter")
            yield Button("Add  n", id="dev-add", variant="primary")
            yield Button("Export  e", id="dev-export")
        with Horizontal(classes="subhead"):
            yield Static("", id="dev-count", classes="count-label")
            yield Static(
                "Enter opens device detail  ·  s scans  ·  r refreshes",
                classes="hint",
            )
        with Vertical(classes="panel"):
            yield Static("NETWORK DEVICES", classes="panel-title")
            yield DataTable(id="devices-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Configure table columns and load devices."""
        table = self.query_one("#devices-table", DataTable)
        table.add_column("Status", width=11)
        table.add_column("Name", width=24)
        table.add_column("Type", width=9)
        table.add_column("IP address", width=15)
        table.add_column("MAC", width=17)
        table.add_column("Vendor", width=13)
        table.add_column("Owner", width=11)
        table.add_column("Risk", width=7)
        table.add_column("Ports", width=5)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload the inventory using the current filter and search text."""
        try:
            search = self.query_one("#dev-search", Input).value.strip()
            status = str(self.query_one("#dev-filter", Select).value or "all")
        except Exception:
            search, status = self._search, self._status
        if status == "None" or not status:
            status = "all"
        self._search = search
        self._status = status
        net_id = self.active_network_id()
        devices = self.engine.list_devices(
            network_id=net_id,
            status=status,
            search=search,
            include_archived=(status == "archived"),
        )
        self._devices = devices
        table = self.query_one("#devices-table", DataTable)
        previous = table_cursor_key(table)
        table.clear()
        for device in devices:
            risk_level = str(device.get("risk_level") or "low")
            risk_score = int(device.get("risk_score") or 0)
            risk_color = {
                "high": "#f7768e", "medium": "#e0af68", "low": "#7dcfff",
            }.get(risk_level, "#7dcfff")
            vendor = str(device.get("vendor") or device.get("brand") or "—")
            name = str(device.get("name") or device.get("mac") or "unknown")
            if int(device.get("is_favorite") or 0):
                name = "★ " + name
            if int(device.get("is_blocked") or 0):
                name = "⊘ " + name
            table.add_row(
                status_text(device),
                Text(name, style="bold #c0caf5"),
                str(device.get("device_type") or "unknown").replace("-", " "),
                str(device.get("ip") or "—"),
                str(device.get("mac") or "—"),
                vendor,
                str(device.get("owner") or "Unassigned"),
                Text(f"{risk_level[:1].upper()}{risk_score}", style=f"bold {risk_color}"),
                str(device.get("port_count") or 0),
                key=str(device.get("id")),
            )
        if not devices:
            table.add_row(
                Text("—", style="dim"), Text("No devices match", style="dim"),
                "—", "—", "—", "—", "—", "—", "—", key="none",
            )
        restore_table_cursor(table, previous)
        label = self.query_one("#dev-count", Static)
        scope = "all networks" if net_id is None else "active network"
        online = sum(1 for d in devices if d.get("status") == "online")
        blocked = sum(1 for d in devices if int(d.get("is_blocked") or 0))
        label.update(
            f"{len(devices)} devices  [dim]·[/]  {online} online  [dim]·[/]  "
            f"{blocked} blocked  [dim]·[/]  {scope}"
        )

    def _on_search_changed(self) -> None:
        self.refresh_data()

    def on_input_changed(self, event: Input.Changed) -> None:
        """Filter as the user types."""
        if event.input.id == "dev-search":
            self._search = event.value
            self.refresh_data()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Open the top result when Enter is pressed in search."""
        if event.input.id == "dev-search":
            table = self.query_one("#devices-table", DataTable)
            if self._devices:
                table.focus()
                self._open_device(self._devices[table.cursor_row if table.row_count else 0].get("id"))

    def on_select_changed(self, event: Select.Changed) -> None:
        """Apply a status filter."""
        if event.select.id == "dev-filter":
            value = str(event.value or "all")
            self._status = value if value != "None" else "all"
            self.refresh_data()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle toolbar actions."""
        if event.button.id == "dev-add":
            event.stop()
            self.action_add_device()
        elif event.button.id == "dev-export":
            event.stop()
            self.action_export_csv()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Open the selected device's detail screen."""
        if event.data_table.id != "devices-table":
            return
        key = str(event.row_key.value or "")
        if key.isdigit():
            self._open_device(int(key))

    def _open_device(self, device_id: Any) -> None:
        if not device_id:
            return
        try:
            self.app.push_screen(DeviceDetailScreen(self.engine, int(device_id)), self._detail_closed)
        except Exception as exc:
            self.notify(f"Could not open device: {exc}", "error")

    def _detail_closed(self, _result: Any = None) -> None:
        self.refresh_data()
        self.refresh_chrome()

    # ------------------------------------------------------------------ actions
    def action_focus_search(self) -> None:
        """Focus the search field."""
        self.focus_search("#dev-search")

    def action_add_device(self) -> None:
        """Open the manual add-device dialog."""
        def _created(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message, device_id = self.engine.add_device(
                name=str(result.get("name") or ""),
                ip=str(result.get("ip") or ""),
                mac=str(result.get("mac") or ""),
                device_type=str(result.get("device_type") or "unknown"),
                owner=str(result.get("owner") or "Unassigned"),
            )
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(NewDeviceModal(), _created)

    def action_export_csv(self) -> None:
        """Write the current device list to a CSV file in the export folder."""
        devices = self._devices or self.engine.list_devices(
            network_id=self.active_network_id(), status=self._status, search=self._search,
        )
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        target = export_dir() / f"devices-{stamp}.csv"
        columns = [
            "name", "mac", "ip", "hostname", "vendor", "brand", "model", "os_name",
            "device_type", "owner", "group_name", "status", "is_authorized",
            "is_blocked", "is_favorite", "is_archived", "risk_score", "risk_level",
            "open_ports", "first_seen", "last_seen", "notes",
        ]
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
                writer.writeheader()
                for device in devices:
                    row = {key: device.get(key, "") for key in columns}
                    row["open_ports"] = ",".join(str(port) for port in (device.get("open_ports") or []))
                    writer.writerow(row)
        except Exception as exc:
            self.notify(f"Export failed: {exc}", "error")
            return
        self.notify(f"Exported {len(devices)} devices → {target}")
