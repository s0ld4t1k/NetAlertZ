"""Networks: multi-network workspaces, detail view and members."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Static

from ...engine import Engine
from ..modals import ConfirmModal, MemberModal, NetworkModal
from ..widgets import PlainTable as DataTable, safe
from .base import BaseView, restore_table_cursor, table_cursor_key


class NetworksView(BaseView):
    """Manage networks/workspaces and their local members."""

    view_id = "networks"
    nav_title = "Networks"
    nav_subtitle = "workspaces · detail · members"

    BINDINGS = [
        Binding("n", "add_network", "Add network"),
        Binding("e", "edit_network", "Edit network"),
        Binding("d", "delete_network", "Delete network"),
        Binding("a", "activate_network", "Set active"),
        Binding("m", "add_member", "Add member"),
        Binding("r", "edit_member", "Edit role"),
        Binding("x", "remove_member", "Remove member"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._networks: list[dict[str, Any]] = []
        self._members: list[dict[str, Any]] = []
        self._selected_id: int | None = None

    def compose(self) -> ComposeResult:
        """Compose toolbar, network list and detail panel."""
        with Horizontal(classes="toolbar"):
            yield Static("Networks", classes="toolbar-title")
            yield Button("Add network  n", id="net-add", variant="primary")
            yield Button("Edit  e", id="net-edit")
            yield Button("Set active  a", id="net-active")
            yield Button("Delete  d", id="net-delete", variant="error")
        with Horizontal(classes="subhead"):
            yield Static("", id="net-count", classes="count-label")
            yield Static("Select a network to inspect its details and members", classes="hint")
        with Horizontal(id="networks-split"):
            with Vertical(id="networks-panel", classes="panel"):
                yield Static("WORKSPACES", classes="panel-title")
                yield DataTable(id="networks-table", cursor_type="row", zebra_stripes=True)
            with Vertical(id="network-detail-panel", classes="panel"):
                yield Static("NETWORK DETAIL", classes="panel-title")
                yield Static("", id="network-detail", markup=True)
                yield Static("MEMBERS", classes="panel-title")
                yield DataTable(id="members-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(id="members-actions"):
                    yield Button("Add  m", id="mem-add", variant="primary")
                    yield Button("Role  r", id="mem-edit")
                    yield Button("Remove  x", id="mem-remove", variant="error")

    def on_mount(self) -> None:
        """Define table columns."""
        networks = self.query_one("#networks-table", DataTable)
        networks.add_column("Active", width=6)
        networks.add_column("Name", width=18)
        networks.add_column("CIDR", width=17)
        networks.add_column("Workspace", width=11)
        networks.add_column("Devices", width=7)
        networks.add_column("Role", width=None)
        members = self.query_one("#members-table", DataTable)
        members.add_column("Name", width=14)
        members.add_column("Role", width=8)
        members.add_column("Email", width=None)
        super().on_mount()

    def selected_network(self) -> dict[str, Any] | None:
        """Return the highlighted network row."""
        key = table_cursor_key(self.query_one("#networks-table", DataTable))
        if key and key.isdigit():
            found = next((n for n in self._networks if str(n.get("id")) == key), None)
            if found:
                return found
        if self._selected_id is not None:
            found = next((n for n in self._networks if int(n.get("id") or 0) == self._selected_id), None)
            if found:
                return found
        return self._networks[0] if self._networks else None

    def refresh_data(self) -> None:
        """Reload networks, detail card and members."""
        networks = self.engine.networks()
        self._networks = networks
        table = self.query_one("#networks-table", DataTable)
        key = table_cursor_key(table)
        if key and key.isdigit():
            self._selected_id = int(key)
        elif self._selected_id is None and networks:
            self._selected_id = int(networks[0]["id"])
        table.clear()
        for net in networks:
            active = bool(net.get("is_active"))
            name = ("★ " if active else "  ") + str(net.get("name") or "—")
            table.add_row(
                Text(("● " if active else "○ ") + ("active" if active else "idle"),
                     style="bold #9ece6a" if active else "dim"),
                Text(name, style="bold #c0caf5" if active else ""),
                str(net.get("cidr") or "—"),
                str(net.get("workspace") or "Personal"),
                str(net.get("device_count") or 0),
                str(net.get("role") or "Owner"),
                key=str(net.get("id")),
            )
        if not networks:
            table.add_row(
                Text("—", style="dim"), Text("No networks yet", style="dim"),
                "—", "—", "—", "Press n to add", key="none",
            )
        restore_table_cursor(table, str(self._selected_id) if self._selected_id else None)
        self.query_one("#net-count", Static).update(
            f"[b]{len(networks)}[/] network(s)  [dim]·[/]  "
            f"{sum(int(n.get('device_count') or 0) for n in networks)} devices total  [dim]·[/]  "
            f"{sum(1 for n in networks if n.get('is_active'))} active"
        )
        self._render_detail(self.selected_network())

    def _render_detail(self, net: dict[str, Any] | None) -> None:
        """Render detail text and members table for one network."""
        detail = self.query_one("#network-detail", Static)
        members_table = self.query_one("#members-table", DataTable)
        if not net:
            self._members = []
            members_table.clear()
            detail.update("[dim]No network selected.[/]")
            return
        net_id = int(net["id"])
        self._selected_id = net_id
        members = self.engine.members(net_id)
        self._members = members
        lines = [
            f"[b]{safe(str(net.get('name') or 'Network'))}[/]  "
            + ("[bold #9ece6a]● active[/]" if net.get("is_active") else "[dim]○ idle[/]")
            + (f"  [dim]{safe(str(net.get('icon') or '⌂'))} {safe(str(net.get('workspace') or 'Personal'))}[/]"),
            f"[dim]cidr[/]      {safe(str(net.get('cidr') or '—'))}",
            f"[dim]gateway[/]   {safe(str(net.get('gateway') or '—'))}",
            f"[dim]interface[/] {safe(str(net.get('iface') or '—'))}  [dim]ssid[/] {safe(str(net.get('ssid') or '—'))}",
            f"[dim]monitored[/] {'[#9ece6a]yes[/]' if net.get('is_monitored') else '[dim]no[/]'}  "
            f"[dim]role[/] {safe(str(net.get('role') or 'Owner'))}  "
            f"[dim]last scan[/] {safe(str(net.get('scanned_ago') or 'never'))}",
        ]
        detail.update("\n".join(lines))
        members_table.clear()
        for member in members:
            members_table.add_row(
                Text(str(member.get("name") or "—"), style="bold #c0caf5"),
                Text(str(member.get("role") or "Member"), style="bold #7dcfff" if str(member.get("role")) == "Owner" else ""),
                str(member.get("email") or "—"),
                key=str(member.get("id")),
            )
        if not members:
            members_table.add_row(
                Text("—", style="dim"), "—", Text("No members recorded", style="dim"), key="none",
            )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Switch detail when the highlighted network changes."""
        if event.data_table.id != "networks-table":
            return
        key = str(event.row_key.value or "")
        if not key.isdigit():
            return
        if self._selected_id != int(key):
            net = next((n for n in self._networks if str(n.get("id")) == key), None)
            if net is not None:
                self._selected_id = int(key)
                self._render_detail(net)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Save highlight selection on Enter."""
        if event.data_table.id == "networks-table":
            self.on_data_table_row_highlighted(event)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle toolbar and member buttons."""
        handler = {
            "net-add": self.action_add_network,
            "net-edit": self.action_edit_network,
            "net-active": self.action_activate_network,
            "net-delete": self.action_delete_network,
            "mem-add": self.action_add_member,
            "mem-edit": self.action_edit_member,
            "mem-remove": self.action_remove_member,
        }.get(event.button.id or "")
        if handler:
            handler()

    # ------------------------------------------------------------ network actions
    def action_add_network(self) -> None:
        """Open the create-network modal."""
        def _created(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                new_id = self.engine.add_network(**result)
            except ValueError as exc:
                self.notify(str(exc), "error")
                return
            self._selected_id = int(new_id)
            self.notify(f"Added network {result.get('name')}")
            self.refresh_data()
            self.refresh_chrome()

        self.app.push_screen(NetworkModal(), _created)

    def action_edit_network(self) -> None:
        """Edit the selected network."""
        net = self.selected_network()
        if not net:
            self.notify("No network selected", "warning")
            return

        def _updated(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message = self.engine.update_network(int(net["id"]), **result)
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(NetworkModal(net), _updated)

    def action_activate_network(self) -> None:
        """Make the selected network the active workspace."""
        net = self.selected_network()
        if not net:
            self.notify("No network selected", "warning")
            return
        ok = self.engine.set_active_network(int(net["id"]))
        self.notify(
            f"Active network: {net.get('name')}" if ok else "Could not activate network",
            "information" if ok else "error",
        )
        self.refresh_data()
        self.refresh_chrome()

    def action_delete_network(self) -> None:
        """Confirm and delete the selected network."""
        net = self.selected_network()
        if not net:
            self.notify("No network selected", "warning")
            return
        net_id = int(net["id"])

        def _confirmed(confirmed: bool | None) -> None:
            if not confirmed:
                return
            ok, message = self.engine.delete_network(net_id)
            self.notify(message, "information" if ok else "error")
            if ok:
                self._selected_id = None
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(
            ConfirmModal(
                f"Delete network '{net.get('name')}'?",
                "Its devices, events, alerts and reports are removed from this workspace.",
                "Delete",
                danger=True,
            ),
            _confirmed,
        )

    # ------------------------------------------------------------- member actions
    def _active_member_network(self) -> dict[str, Any] | None:
        return self.selected_network()

    def _selected_member(self) -> dict[str, Any] | None:
        key = table_cursor_key(self.query_one("#members-table", DataTable))
        if not key or not key.isdigit():
            return None
        return next((m for m in self._members if str(m.get("id")) == key), None)

    def action_add_member(self) -> None:
        """Add a member to the selected network."""
        net = self._active_member_network()
        if not net:
            self.notify("Select a network first", "warning")
            return

        def _created(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message, _ = self.engine.add_member(
                name=str(result.get("name") or ""),
                email=str(result.get("email") or ""),
                role=str(result.get("role") or "Member"),
                network_id=int(net["id"]),
            )
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(MemberModal(), _created)

    def action_edit_member(self) -> None:
        """Change the selected member's role."""
        net = self._active_member_network()
        member = self._selected_member()
        if not net or not member:
            self.notify("Select a member first", "warning")
            return

        def _updated(result: dict[str, Any] | None) -> None:
            if not result:
                return
            ok, message = self.engine.update_member_role(int(member["id"]), str(result.get("role") or ""))
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(MemberModal(member), _updated)

    def action_remove_member(self) -> None:
        """Confirm and remove the selected member."""
        member = self._selected_member()
        if not member:
            self.notify("Select a member first", "warning")
            return

        def _confirmed(confirmed: bool | None) -> None:
            if not confirmed:
                return
            ok, message = self.engine.remove_member(int(member["id"]))
            self.notify(message, "information" if ok else "error")
            if ok:
                self.refresh_data()
                self.refresh_chrome()

        self.app.push_screen(
            ConfirmModal(
                f"Remove {member.get('name')} from this workspace?",
                "The member loses access to this workspace. Other workspaces are untouched.",
                "Remove",
                danger=True,
            ),
            _confirmed,
        )
