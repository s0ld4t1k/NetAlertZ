"""Control: scheduled actions, blocked devices and installed rules."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Static

from ...engine import Engine
from ..modals import ConfirmModal, ScheduleModal
from ..widgets import safe as escape
from ..widgets import PlainTable as DataTable, level_color
from .base import BaseView, restore_table_cursor, table_cursor_key


class ControlView(BaseView):
    """Parental/downtime schedules and device access control."""

    view_id = "control"
    nav_title = "Control"
    nav_subtitle = "schedules · downtime · block / unblock"

    BINDINGS = [
        Binding("n", "add_schedule", "Add schedule"),
        Binding("e", "edit_schedule", "Edit schedule"),
        Binding("space", "toggle_schedule", "Toggle schedule"),
        Binding("d", "delete_schedule", "Delete schedule"),
        Binding("u", "unblock_device", "Unblock device"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._schedules: list[dict[str, Any]] = []
        self._blocks: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        """Compose toolbar, schedule table and blocks panel."""
        with Horizontal(classes="toolbar"):
            yield Static("Control", classes="toolbar-title")
            yield Button("Add schedule  n", id="ctl-add", variant="primary")
            yield Button("Toggle  space", id="ctl-toggle")
            yield Button("Edit  e", id="ctl-edit")
            yield Button("Delete  d", id="ctl-delete", variant="error")
            yield Button("Unblock device  u", id="ctl-unblock")
        with Horizontal(classes="subhead"):
            yield Static("", id="ctl-count", classes="count-label")
            yield Static("Select a schedule to toggle or edit · blocked devices live in the right panel", classes="hint")
        with Horizontal(id="control-split"):
            with Vertical(id="schedules-panel", classes="panel"):
                yield Static("SCHEDULES  [dim]· block / unblock / pause / notify on a time window · this computer only[/]", classes="panel-title")
                yield DataTable(id="schedules-table", cursor_type="row", zebra_stripes=True)
            with Vertical(id="blocks-panel", classes="panel"):
                yield Static("BLOCKED DEVICES & FIREWALL RULES", classes="panel-title")
                yield Static("", id="blocks-note", markup=True)
                yield DataTable(id="blocks-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Define table columns."""
        schedules = self.query_one("#schedules-table", DataTable)
        schedules.add_column("On", width=4)
        schedules.add_column("Name", width=18)
        schedules.add_column("Action", width=9)
        schedules.add_column("Window", width=13)
        schedules.add_column("Days", width=13)
        schedules.add_column("Target", width=16)
        schedules.add_column("State", width=None)
        blocks = self.query_one("#blocks-table", DataTable)
        blocks.add_column("Device", width=18)
        blocks.add_column("IP", width=14)
        blocks.add_column("Source", width=8)
        blocks.add_column("Backend", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload schedules, blocked devices and firewall rule state."""
        schedules = self.engine.schedules(network_id=self.active_network_id())
        blocked = [
            d for d in self.engine.list_devices(status="blocked")
            if self.active_network_id() is None or int(d.get("network_id") or 0) == self.active_network_id()
        ]
        rules = {str(r.get("mac") or ""): r for r in self.engine.block_rules()}
        self._schedules = schedules
        rows: list[dict[str, Any]] = []
        for device in blocked:
            rule = rules.get(str(device.get("mac") or ""), {})
            rows.append({"device": device, "rule": rule})
        self._blocks = rows

        table = self.query_one("#schedules-table", DataTable)
        previous = table_cursor_key(table)
        table.clear()
        for sched in schedules:
            enabled = bool(sched.get("enabled"))
            active_now = bool(sched.get("active_now"))
            action = str(sched.get("action") or "pause")
            table.add_row(
                Text("✓ on" if enabled else "○ off", style="bold #9ece6a" if enabled else "dim"),
                Text(str(sched.get("name") or "—"), style="bold #c0caf5" if enabled else "dim"),
                Text(action.replace("-", " ").title(), style=f"bold {level_color('warning' if action == 'block' else 'info')}"),
                str(sched.get("window") or "—"),
                str(sched.get("days_label") or "—"),
                str(sched.get("target") or "All devices"),
                Text("● active now" if active_now else ("scheduled" if enabled else "paused"),
                     style="bold #9ece6a" if active_now else "dim"),
                key=str(sched.get("id")),
            )
        if not schedules:
            table.add_row(
                Text("—", style="dim"), Text("No schedules yet", style="dim"),
                "—", "—", "—", "—", "Press n to add", key="none",
            )
        restore_table_cursor(table, previous)

        blocks_table = self.query_one("#blocks-table", DataTable)
        previous = table_cursor_key(blocks_table)
        blocks_table.clear()
        for entry in rows:
            device = entry["device"]
            rule = entry["rule"]
            backend = str(rule.get("backend") or "not installed")
            sim = bool(rule.get("simulated"))
            blocks_table.add_row(
                Text(str(device.get("name") or "—"), style="bold #f7768e"),
                str(device.get("ip") or "—"),
                str(device.get("block_source") or "manual"),
                Text(f"{backend}{' (simulated)' if sim else ''}", style="dim"),
                key=str(device.get("id")),
            )
        if not rows:
            blocks_table.add_row(
                Text("—", style="dim"), "—", "—",
                Text("No devices blocked · use device detail to block", style="dim"), key="none",
            )
        restore_table_cursor(blocks_table, previous)

        access = self.engine.access.capabilities()
        self.query_one("#blocks-note", Static).update(
            f"[dim]backend[/] {escape(str(access.get('backend') or 'unknown'))}  "
            f"[dim]· mode[/] {'[#e0af68]demo simulation[/]' if access.get('simulated') else '[#9ece6a]live firewall[/]'}  "
            f"[dim]· tracked rules[/] {len(rule_map(rules))}  "
            f"[dim]· {'[#9ece6a]ready[/]' if access.get('can_block') else '[#e0af68]limited[/]'}[/]"
        )
        self.query_one("#ctl-count", Static).update(
            f"[b]{len(schedules)}[/] schedules  [dim]·[/]  "
            f"[#9ece6a]{sum(1 for s in schedules if s.get('active_now'))} active now[/]  [dim]·[/]  "
            f"[#f7768e]{len(rows)} blocked device(s)[/]"
        )

    # ------------------------------------------------------------ selection helpers
    def _selected_schedule(self) -> dict[str, Any] | None:
        key = table_cursor_key(self.query_one("#schedules-table", DataTable))
        if not key or not key.isdigit():
            return None
        return next((s for s in self._schedules if str(s.get("id")) == key), None)

    def _selected_block(self) -> dict[str, Any] | None:
        key = table_cursor_key(self.query_one("#blocks-table", DataTable))
        if not key or not key.isdigit():
            return None
        return next((b for b in self._blocks if str(b["device"].get("id")) == key), None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Map toolbar buttons to actions."""
        handler = {
            "ctl-add": self.action_add_schedule,
            "ctl-toggle": self.action_toggle_schedule,
            "ctl-edit": self.action_edit_schedule,
            "ctl-delete": self.action_delete_schedule,
            "ctl-unblock": self.action_unblock_device,
        }.get(event.button.id or "")
        if handler:
            handler()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Toggle schedule on Enter; unblock device on Enter."""
        if event.data_table.id == "schedules-table":
            self.action_toggle_schedule()
        elif event.data_table.id == "blocks-table":
            self.action_unblock_device()

    # ---------------------------------------------------------------- schedule actions
    def action_add_schedule(self) -> None:
        """Open the schedule creation modal."""
        self.app.push_screen(
            ScheduleModal(self.engine, network_id=self.active_network_id()),
            self._schedule_created,
        )

    def _schedule_created(self, result: dict[str, Any] | None) -> None:
        if not result:
            return
        ok, message, _ = self.engine.add_schedule(
            name=str(result.get("name") or ""),
            action=str(result.get("action") or "pause"),
            start_time=str(result.get("start_time") or ""),
            end_time=str(result.get("end_time") or ""),
            days=str(result.get("days") or "mon,tue,wed,thu,fri,sat,sun"),
            device_id=int(result.get("device_id") or 0),
            network_id=self.active_network_id(),
            enabled=bool(result.get("enabled", True)),
        )
        self.notify(message, "information" if ok else "error")
        if ok:
            self.refresh_data()
            self.refresh_chrome()

    def action_edit_schedule(self) -> None:
        """Edit the selected schedule."""
        sched = self._selected_schedule()
        if not sched:
            self.notify("Select a schedule first", "warning")
            return

        def _updated(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message = self.engine.update_schedule(int(sched["id"]), **result)
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(
            ScheduleModal(self.engine, schedule=sched, network_id=sched.get("network_id")),
            _updated,
        )

    def action_toggle_schedule(self) -> None:
        """Enable or pause the selected schedule."""
        sched = self._selected_schedule()
        if not sched:
            self.notify("Select a schedule first", "warning")
            return
        enabled = self.engine.toggle_schedule(int(sched["id"]))
        self.notify(f"{sched.get('name')}: {'enabled' if enabled else 'paused'}")
        self.refresh_data()
        self.refresh_chrome()

    def action_delete_schedule(self) -> None:
        """Confirm and delete the selected schedule."""
        sched = self._selected_schedule()
        if not sched:
            self.notify("Select a schedule first", "warning")
            return

        def _confirmed(confirmed: bool | None) -> None:
            if not confirmed:
                return
            ok, message = self.engine.delete_schedule(int(sched["id"]))
            self.notify(message, "information" if ok else "error")
            self.refresh_data()
            self.refresh_chrome()

        self.app.push_screen(
            ConfirmModal(
                f"Delete schedule '{sched.get('name')}'?",
                "The schedule and its automation state are removed immediately.",
                "Delete",
                danger=True,
            ),
            _confirmed,
        )

    # ----------------------------------------------------------------- block actions
    def action_unblock_device(self) -> None:
        """Remove the block rule for the selected device."""
        entry = self._selected_block()
        if not entry:
            self.notify("Select a blocked device in the right panel first", "warning")
            return
        device = entry["device"]
        result = self.engine.unblock_device(device["id"])
        self.notify(
            str(result.get("message") or "Unblocked"),
            "information" if result.get("ok") else "error",
        )
        self.refresh_data()
        self.refresh_chrome()


def rule_map(rules: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Return rules that are tracked for the current runtime."""
    return {key: value for key, value in rules.items() if key}
