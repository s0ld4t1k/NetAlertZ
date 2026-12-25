"""People: household members, ownership and presence sessions."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Static

from ...engine import Engine
from ..modals import ConfirmModal, PersonModal
from ..widgets import PlainTable as DataTable, StatCard
from .base import BaseView, restore_table_cursor, table_cursor_key


class PeopleView(BaseView):
    """Presence-aware people directory and recent sessions."""

    view_id = "people"
    nav_title = "People"
    nav_subtitle = "presence · ownership · time online"

    BINDINGS = [
        Binding("n", "add_person", "Add person"),
        Binding("d", "delete_person", "Remove person"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._people: list[dict[str, Any]] = []
        self._sessions: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        """Compose KPI cards, people list and sessions."""
        with Horizontal(classes="toolbar"):
            yield Static("People", classes="toolbar-title")
            yield Button("Add person  n", id="ppl-add", variant="primary")
            yield Button("Remove  d", id="ppl-delete", variant="error")
        with Horizontal(id="people-stats"):
            yield StatCard("People", "0", "known residents & guests", id="ppl-stat-count")
            yield StatCard("Online now", "0", "connected devices", tone="success", id="ppl-stat-online")
            yield StatCard("Active sessions", "0", "open presence windows", id="ppl-stat-sessions")
            yield StatCard("Today", "0m", "time tracked", tone="secondary", id="ppl-stat-today")
        with Horizontal(id="people-split"):
            with Vertical(id="people-panel", classes="panel"):
                yield Static("PEOPLE  [dim]· Enter adds devices in Devices view[/]", classes="panel-title")
                yield DataTable(id="people-table", cursor_type="row", zebra_stripes=True)
            with Vertical(id="sessions-panel", classes="panel"):
                yield Static("PRESENCE SESSIONS  [dim]· newest first[/]", classes="panel-title")
                yield DataTable(id="sessions-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Define table columns."""
        people = self.query_one("#people-table", DataTable)
        people.add_column("Name", width=16)
        people.add_column("Role", width=12)
        people.add_column("Devices", width=8)
        people.add_column("Online", width=7)
        people.add_column("This month", width=12)
        people.add_column("Added", width=None)
        sessions = self.query_one("#sessions-table", DataTable)
        sessions.add_column("Device", width=18)
        sessions.add_column("Owner", width=12)
        sessions.add_column("Started", width=10)
        sessions.add_column("Duration", width=12)
        sessions.add_column("State", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload people and session tables plus statistics."""
        net_id = self.active_network_id()
        people = self.engine.people()
        sessions = self.engine.presence_sessions(limit=120, network_id=net_id)
        stats = self.engine.presence_stats(net_id)
        self._people = people
        self._sessions = sessions

        self.query_one("#ppl-stat-count", StatCard).update_stat(
            str(len(people)), f"{stats.get('online', 0)} devices online"
        )
        self.query_one("#ppl-stat-online", StatCard).update_stat(
            str(stats.get("online", 0)), f"{stats.get('offline', 0)} offline · {stats.get('active_sessions', 0)} sessions open"
        )
        self.query_one("#ppl-stat-sessions", StatCard).update_stat(
            str(stats.get("active_sessions", 0)), f"{stats.get('today_sessions', 0)} completed today"
        )
        self.query_one("#ppl-stat-today", StatCard).update_stat(
            str(stats.get("today_text") or "0m"), "tracked presence time today"
        )

        table = self.query_one("#people-table", DataTable)
        previous = table_cursor_key(table)
        table.clear()
        for person in people:
            table.add_row(
                Text(str(person.get("name") or "—"), style="bold #c0caf5"),
                str(person.get("role") or "Resident"),
                str(person.get("device_count") or 0),
                Text(str(person.get("online_count") or 0), style="bold #9ece6a"),
                str(person.get("month_text") or "0m"),
                Text(str(person.get("created_ago") or "—"), style="dim"),
                key=str(person.get("id")),
            )
        if not people:
            table.add_row(
                Text("—", style="dim"), Text("No people yet", style="dim"),
                "—", "—", "—", "Press n to add", key="none",
            )
        restore_table_cursor(table, previous)

        sessions_table = self.query_one("#sessions-table", DataTable)
        previous = table_cursor_key(sessions_table)
        sessions_table.clear()
        for row in sessions:
            active = bool(row.get("is_open") or row.get("active"))
            sessions_table.add_row(
                str(row.get("device_name") or row.get("device_mac") or "—"),
                str(row.get("owner") or "Unassigned"),
                Text(str(row.get("started_ago") or "—"), style="dim"),
                str(row.get("duration_text") or "0m"),
                Text("● live" if active else "✓ closed", style="bold #9ece6a" if active else "dim"),
                key=str(row.get("id")),
            )
        if not sessions:
            sessions_table.add_row(
                "—", "—", Text("—", style="dim"), "—",
                Text("No presence sessions recorded yet", style="dim"), key="none",
            )
        restore_table_cursor(sessions_table, previous)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle toolbar buttons."""
        if event.button.id == "ppl-add":
            self.action_add_person()
        elif event.button.id == "ppl-delete":
            self.action_delete_person()

    def action_add_person(self) -> None:
        """Add a person via modal."""
        def _created(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message, _ = self.engine.add_person(
                str(result.get("name") or ""),
                role=str(result.get("role") or "Resident"),
                color=str(result.get("color") or ""),
            )
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(PersonModal(), _created)

    def action_delete_person(self) -> None:
        """Confirm and remove the highlighted person."""
        table = self.query_one("#people-table", DataTable)
        key = table_cursor_key(table)
        if not key or not key.isdigit():
            self.notify("Select a person first", "warning")
            return
        person = next((p for p in self._people if str(p.get("id")) == key), {})
        name = str(person.get("name") or "this person")

        def _confirmed(confirmed: bool | None) -> None:
            if not confirmed:
                return
            ok, message = self.engine.delete_person(int(key))
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(
            ConfirmModal(
                f"Remove {name}?",
                "The person entry is removed. Devices keep their existing owner label.",
                "Remove",
                danger=True,
            ),
            _confirmed,
        )
