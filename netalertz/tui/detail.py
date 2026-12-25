"""Full device inspector: overview, activity, presence, sessions, schedules, tools."""

from __future__ import annotations

from typing import Any

from rich.console import Group
from rich.table import Table as RichTable
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, RichLog, Sparkline, Static, TabbedContent, TabPane

from .. import diagnostics
from ..access import LOCAL_ONLY
from ..engine import Engine
from ..utils import human_duration, local_ts
from .modals import ConfirmModal, EditDeviceModal, PromptModal
from .widgets import PlainTable as DataTable, STATUS_COLORS, STATUS_GLYPHS, event_text, level_color, meter_text, safe


class DeviceDetailScreen(ModalScreen):
    """Modal inspector for a single device."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("e", "edit", "Edit"),
        Binding("w", "wake", "Wake"),
        Binding("f", "favorite", "Favourite"),
        Binding("a", "archive", "Archive"),
        Binding("b", "toggle_block", "Block"),
        Binding("p", "ping", "Ping"),
        Binding("t", "traceroute", "Traceroute"),
        Binding("n", "port_scan", "Ports"),
        Binding("d", "delete", "Delete"),
    ]

    def __init__(self, engine: Engine, ref: Any) -> None:
        super().__init__()
        self.engine = engine
        self.ref = ref
        self.device: dict[str, Any] = engine.find_device(ref) or {}

    def compose(self) -> ComposeResult:
        """Compose the detail card."""
        with Container(id="detail-card"):
            with Horizontal(id="detail-head"):
                with Vertical(id="detail-head-text"):
                    yield Static("", id="detail-name")
                    yield Static("", id="detail-meta")
                yield Static("", id="detail-status")
                yield Button("✕", id="detail-close", classes="close-button")
            with TabbedContent(initial="tab-overview", id="detail-tabs"):
                with TabPane("Overview", id="tab-overview"):
                    with VerticalScroll(classes="detail-scroll"):
                        yield Static("", id="detail-overview")
                with TabPane("Activity", id="tab-activity"):
                    yield DataTable(id="detail-events", zebra_stripes=True, cursor_type="row")
                with TabPane("Presence", id="tab-presence"):
                    with VerticalScroll(classes="detail-scroll"):
                        yield Static("", id="detail-presence-summary")
                        yield Sparkline([], id="detail-spark")
                        yield Static("", id="detail-presence-note")
                with TabPane("Sessions", id="tab-sessions"):
                    yield DataTable(id="detail-sessions", zebra_stripes=True, cursor_type="row")
                with TabPane("Schedules", id="tab-schedules"):
                    yield DataTable(id="detail-schedules", zebra_stripes=True, cursor_type="row")
                with TabPane("Tools", id="tab-tools"):
                    with Horizontal(classes="toolbar detail-tools"):
                        yield Static("", id="tool-target", classes="toolbar-title")
                        yield Button("Ping", id="tool-ping")
                        yield Button("Traceroute", id="tool-trace")
                        yield Button("Ports", id="tool-ports", variant="primary")
                    yield RichLog(id="tool-output", wrap=True, markup=True, max_lines=800)
            with Horizontal(id="detail-actions"):
                yield Button("Edit  e", id="detail-edit", variant="primary")
                yield Button("Wake  w", id="detail-wake")
                yield Button("Block  b", id="detail-block", variant="warning")
                yield Button("Favourite  f", id="detail-fav")
                yield Button("Archive  a", id="detail-archive")
                yield Button("Delete  d", id="detail-delete", variant="error")
                yield Button("Close", id="detail-close-2")

    def on_mount(self) -> None:
        """Prepare tables, load the device and seed diagnostics output."""
        self._prepare_tables()
        self._reload()
        try:
            output = self.query_one("#tool-output", RichLog)
            output.write("[dim]Run ping, traceroute or a port scan against this device. Output appears here.[/]")
        except Exception:
            pass

    def _prepare_tables(self) -> None:
        """Create the static table headers."""
        events = self.query_one("#detail-events", DataTable)
        events.add_column("When", width=20)
        events.add_column("Event", width=15)
        events.add_column("Title", width=30)
        events.add_column("Detail", width=None)
        sessions = self.query_one("#detail-sessions", DataTable)
        sessions.add_column("Started", width=20)
        sessions.add_column("Ended", width=20)
        sessions.add_column("Duration", width=12)
        sessions.add_column("State", width=None)
        schedules = self.query_one("#detail-schedules", DataTable)
        schedules.add_column("Name", width=22)
        schedules.add_column("Action", width=10)
        schedules.add_column("Window", width=14)
        schedules.add_column("Days", width=16)
        schedules.add_column("State", width=None)

    def _reload(self) -> None:
        """Reload the device row and refresh every tab."""
        device = None
        if self.device.get("id"):
            device = self.engine.get_device(self.device["id"])
        if device is None:
            device = self.engine.find_device(self.ref)
        if not device:
            self.app.notify("This device no longer exists", severity="error")
            self.dismiss(None)
            return
        self.device = device
        self.ref = device["id"]
        name = str(device.get("name") or device.get("mac"))
        status = str(device.get("status") or "offline")
        color = STATUS_COLORS.get(status, "#7f849c")
        glyph = STATUS_GLYPHS.get(status, "○")
        self.query_one("#detail-name", Static).update(Text(name, style="bold"))
        meta = (
            f"{device.get('ip') or 'no address'}  ·  {device.get('mac')}  ·  "
            f"{device.get('vendor') or 'unknown vendor'}  ·  "
            f"{str(device.get('device_type') or 'unknown').replace('-', ' ')}"
        )
        self.query_one("#detail-meta", Static).update(Text(meta, style="#7f849c"))
        status_line = Text()
        status_line.append(f"{glyph} ", style=f"bold {color}")
        status_line.append(str(device.get("status_label") or status.title()), style=f"bold {color}")
        if int(device.get("is_blocked") or 0):
            status_line.append("  ⊘ blocked", style="bold #f7768e")
        elif int(device.get("is_archived") or 0):
            status_line.append("  ▣ archived", style="bold #bb9af7")
        self.query_one("#detail-status", Static).update(status_line)
        self.query_one("#tool-target", Static).update(
            f"[b]Diagnostics[/]  [dim]target[/] [#7dcfff]{safe(device.get('ip') or 'no IP address')}[/]"
        )
        self._render_overview(device)
        self._render_events(device)
        self._render_presence(device)
        self._render_sessions(device)
        self._render_schedules(device)
        self._update_buttons(device)

    def _render_overview(self, device: dict) -> None:
        """Render the key/value overview grid."""
        flags: list[str] = []
        for key, label in (
            ("is_favorite", "favourite"),
            ("is_authorized", "authorised"),
            ("is_archived", "archived"),
            ("is_blocked", "blocked"),
            ("is_new", "new"),
        ):
            if int(device.get(key) or 0):
                flags.append(label)
        network_name = device.get("network_name") or "—"
        ports = device.get("open_ports") or []
        services = device.get("services") or {}
        port_text = ", ".join(
            f"{port}/{services.get(str(port), 'open')}" for port in ports
        ) or "none"
        risk_level = str(device.get("risk_level") or "low")
        table = RichTable.grid(padding=(0, 2))
        table.add_column(style="dim", justify="left")
        table.add_column(justify="left")
        rows = [
            ("Network", network_name),
            ("IP address", device.get("ip") or "—"),
            ("MAC", device.get("mac") or "—"),
            ("Hostname", device.get("hostname") or "—"),
            ("Vendor", device.get("vendor") or "—"),
            ("Brand / model", " / ".join(x for x in (device.get("brand"), device.get("model")) if x) or "—"),
            ("Operating system", device.get("os_name") or "—"),
            ("Type", str(device.get("device_type") or "—").replace("-", " ")),
            ("Owner", device.get("owner") or "Unassigned"),
            ("Group", device.get("group_name") or "—"),
            ("Risk", f"{risk_level.upper()}  ({int(device.get('risk_score') or 0)})"),
            ("Open ports", port_text),
            ("First seen", f"{local_ts(device.get('first_seen'))}  ({device.get('first_seen_ago') or '—'})"),
            ("Last seen", f"{local_ts(device.get('last_seen'))}  ({device.get('last_seen_ago') or '—'})"),
            ("Block source", device.get("block_source") or "—"),
            ("Flags", ", ".join(flags) or "none"),
        ]
        score = int(device.get("risk_score") or 0)
        for label, value in rows:
            if label == "Risk":
                cell = meter_text(score, 100, level_color(risk_level))
                cell.append(f"  {risk_level.upper()} ({score})", style=f"bold {level_color(risk_level)}")
                table.add_row(label, cell)
                continue
            table.add_row(label, Text(str(value), style="#c0caf5"))
        heading = Text("Device profile", style="bold #7aa2f7")
        body: list[Any] = [heading, Text(""), table]
        notes = str(device.get("notes") or "").strip()
        if notes:
            body.extend([Text(""), Text("Notes", style="bold #7aa2f7"), Text(notes, style="#a9b1d6")])
        body.extend(
            [
                Text(""),
                Text(
                    "Use Edit to change identity, ownership and behaviour flags. "
                    "Tools can ping, trace and probe this host.",
                    style="dim italic",
                ),
            ]
        )
        self.query_one("#detail-overview", Static).update(Group(*body))

    def _render_events(self, device: dict) -> None:
        """Fill the per-device activity table."""
        table = self.query_one("#detail-events", DataTable)
        table.clear()
        events = self.engine.device_timeline(device["id"], limit=120)
        for event in events:
            table.add_row(
                Text(str(event.get("when") or local_ts(event.get("created_at"))), style="dim"),
                event_text(str(event.get("kind") or "")),
                str(event.get("title") or ""),
                str(event.get("detail") or ""),
                key=f"event-{event.get('id')}",
            )
        if not events:
            table.add_row(Text("—", style="dim"), Text("—", style="dim"), "No activity yet", Text(""))

    def _render_presence(self, device: dict) -> None:
        """Draw session sparkline and uptime summary."""
        sessions = self.engine.presence_sessions(limit=250, device_id=device["id"])
        durations = [max(1, int(row.get("live_minutes") or 0)) for row in sessions[:30]]
        durations.reverse()
        spark = self.query_one("#detail-spark", Sparkline)
        spark.data = [float(value) for value in durations] or [0.0]
        total_minutes = sum(int(row.get("live_minutes") or 0) for row in sessions)
        active = next((row for row in sessions if row.get("active")), None)
        table = RichTable.grid(padding=(0, 2))
        table.add_column(style="dim")
        table.add_column()
        table.add_row("Sessions", Text(f"{len(sessions):,}"))
        table.add_row("Total presence", Text(human_duration(total_minutes * 60), style="bold #9ece6a"))
        table.add_row("Current session", Text("online" if active else "offline", style="bold #9ece6a" if active else "#7f849c"))
        if active:
            table.add_row("Online for", Text(str(active.get("duration_text") or "—")))
        table.add_row("Last seen", Text(str(device.get("last_seen_ago") or "never")))
        self.query_one("#detail-presence-summary", Static).update(
            Group(Text("Presence", style="bold #7aa2f7"), Text(""), table)
        )
        note = "No presence sessions recorded yet. Presence is captured when discovery sees the device online."
        if sessions:
            latest = sessions[0]
            note = (
                f"Latest session started {latest.get('started_ago') or '—'} · "
                f"{latest.get('duration_text') or '—'} · {len(sessions)} recorded"
            )
        self.query_one("#detail-presence-note", Static).update(Text("\n" + note, style="dim italic"))

    def _render_sessions(self, device: dict) -> None:
        """Fill the session history table."""
        table = self.query_one("#detail-sessions", DataTable)
        table.clear()
        sessions = self.engine.presence_sessions(limit=150, device_id=device["id"])
        for session in sessions:
            ended = "online now" if session.get("active") else local_ts(session.get("ended_at"))
            table.add_row(
                local_ts(session.get("started_at")),
                ended,
                str(session.get("duration_text") or "—"),
                "active" if session.get("active") else "closed",
                key=f"session-{session.get('id')}",
            )
        if not sessions:
            table.add_row("—", "—", "—", "No sessions recorded", key="none")

    def _render_schedules(self, device: dict) -> None:
        """Fill schedules targeting this device."""
        table = self.query_one("#detail-schedules", DataTable)
        table.clear()
        schedules = self.engine.device_schedules(device["id"])
        for schedule in schedules:
            table.add_row(
                str(schedule.get("name") or "—"),
                str(schedule.get("action") or "—"),
                str(schedule.get("window") or "—"),
                str(schedule.get("days_label") or "—"),
                "active" if schedule.get("active_now") else ("enabled" if int(schedule.get("enabled") or 0) else "disabled"),
                key=f"schedule-{schedule.get('id')}",
            )
        if not schedules:
            table.add_row("—", "—", "—", "—", "No schedules for this device", key="none")

    def _update_buttons(self, device: dict) -> None:
        """Reflect state on the detail action buttons."""
        blocked = bool(int(device.get("is_blocked") or 0))
        block = self.query_one("#detail-block", Button)
        block.label = "Unblock  b" if blocked else "Block  b"
        block.variant = "success" if blocked else "warning"
        fav = self.query_one("#detail-fav", Button)
        fav.label = "Unfavourite  f" if int(device.get("is_favorite") or 0) else "Favourite  f"
        archive = self.query_one("#detail-archive", Button)
        archive.label = "Unarchive  a" if int(device.get("is_archived") or 0) else "Archive  a"

    # ------------------------------------------------------------------ actions
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle detail actions."""
        button = event.button.id or ""
        if button in {"detail-close", "detail-close-2"}:
            self.action_close()
        elif button == "detail-edit":
            self.action_edit()
        elif button == "detail-wake":
            self.action_wake()
        elif button == "detail-block":
            self.action_toggle_block()
        elif button == "detail-fav":
            self.action_favorite()
        elif button == "detail-archive":
            self.action_archive()
        elif button == "detail-delete":
            self.action_delete()
        elif button == "tool-ping":
            self.action_ping()
        elif button == "tool-trace":
            self.action_traceroute()
        elif button == "tool-ports":
            self.action_port_scan()

    def action_close(self) -> None:
        """Close the detail modal."""
        self.dismiss(None)

    def action_edit(self) -> None:
        """Open the edit form."""
        self.app.push_screen(EditDeviceModal(self.engine, self.device), self._edited)

    def _edited(self, changes: dict | None) -> None:
        """Apply edited fields."""
        if not changes:
            return
        ok, message = self.engine.update_device(self.device["id"], **changes)
        self.app.notify(message, severity="information" if ok else "error")
        self._reload()
        if ok:
            refresh = getattr(self.app, "refresh_sidebar", None)
            if callable(refresh):
                refresh()

    def _toggle_flag(self, field: str) -> None:
        """Flip a boolean device flag."""
        new_value = 0 if int(self.device.get(field) or 0) else 1
        ok, message = self.engine.update_device(self.device["id"], **{field: new_value})
        self.app.notify(message, severity="information" if ok else "error")
        self._reload()

    def action_favorite(self) -> None:
        """Toggle the favourite flag."""
        self._toggle_flag("is_favorite")

    def action_archive(self) -> None:
        """Toggle the archived flag."""
        self._toggle_flag("is_archived")

    def action_toggle_block(self) -> None:
        """Block or unblock the device."""
        if int(self.device.get("is_blocked") or 0):
            result = self.engine.unblock_device(self.device["id"])
            self.app.notify(
                str(result.get("message") or "Unblocked"),
                severity="information" if result.get("ok") else "error",
            )
        else:
            self.app.push_screen(
                ConfirmModal(
                    f"Block {self.device.get('name')}?",
                    f"{LOCAL_ONLY} Demo mode only simulates it. "
                    "The requirement depends on your OS privileges — failures are reported transparently.",
                    "Block device",
                    danger=True,
                ),
                self._block_confirmed,
            )

    def _block_confirmed(self, confirmed: bool | None) -> None:
        """Apply blocking after confirmation."""
        if not confirmed:
            return
        self._apply_block(self.engine.block_device(self.device["id"], source="manual"))

    def _apply_block(self, result: dict) -> None:
        """Report a block result, prompting once for the router password if needed."""
        if result.get("needs_password"):
            self.app.push_screen(
                PromptModal(
                    f"{result.get('brand', 'router').title()} router password",
                    "Admin password",
                    placeholder="router admin password",
                    password=True,
                    hint="Stored locally so later blocks need no prompt.",
                ),
                self._password_entered,
            )
            return
        severity = "information" if result.get("ok") else "error"
        self.app.notify(str(result.get("message") or "Block failed"), severity=severity)
        self._reload()
        refresh = getattr(self.app, "refresh_sidebar", None)
        if callable(refresh):
            refresh()

    def _password_entered(self, password: str | None) -> None:
        """Save the router password and retry the block once."""
        if not password:
            return
        self.engine.settings.set("router_password", password)
        self._apply_block(self.engine.block_device(self.device["id"], source="manual"))

    def action_delete(self) -> None:
        """Confirm deletion of the device."""
        self.app.push_screen(
            ConfirmModal(
                "Delete this device?",
                "The device, its presence sessions, schedules and events are permanently removed.",
                "Delete device",
                danger=True,
            ),
            self._deleted,
        )

    def _deleted(self, confirmed: bool | None) -> None:
        """Delete the device and close the modal."""
        if not confirmed:
            return
        ok, message = self.engine.forget_device(self.device["id"])
        self.dismiss(None)
        self.app.notify(message, severity="information" if ok else "error")
        refresh = getattr(self.app, "refresh_sidebar", None)
        if callable(refresh):
            refresh()
        refresh_current = getattr(self.app, "refresh_current", None)
        if callable(refresh_current):
            refresh_current()

    def action_wake(self) -> None:
        """Send a Wake-on-LAN packet in the background."""
        self._wake_worker(self.device.get("mac") or "")

    @work(thread=True, exclusive=True, group="detail-wake")
    def _wake_worker(self, mac: str) -> None:
        """Send WoL without blocking the UI."""
        try:
            ok, message = diagnostics.wake_on_lan(mac)
        except (ValueError, RuntimeError, OSError) as exc:
            ok, message = False, f"Wake-on-LAN failed: {exc}"
        self.app.call_from_thread(
            self.app.notify, message, severity="information" if ok else "error"
        )

    # ------------------------------------------------------------------- tools
    def _run_tool(self, tool: str) -> None:
        """Validate the target and launch a diagnostic."""
        target = str(self.device.get("ip") or "")
        if not target:
            self.app.notify("This device has no IP address to probe", severity="warning")
            return
        try:
            output = self.query_one("#tool-output", RichLog)
        except Exception:
            return
        output.write(f"[#7dcfff]→ {tool} {safe(target)}[/]")
        self._tool_worker(tool, target)

    def action_ping(self) -> None:
        """Ping the device."""
        self._run_tool("ping")

    def action_traceroute(self) -> None:
        """Trace the route to the device."""
        self._run_tool("traceroute")

    def action_port_scan(self) -> None:
        """Probe common TCP ports on the device."""
        self._run_tool("ports")

    @work(thread=True, exclusive=True, group="detail-tool")
    def _tool_worker(self, tool: str, target: str) -> None:
        """Run diagnostics off the UI thread."""
        try:
            if tool == "ping":
                raw = diagnostics.ping(target, count=4)
                lines = [
                    f"{raw.get('sent', 0)} sent · {raw.get('received', 0)} received · "
                    f"{raw.get('loss_pct', 100)}% loss · "
                    f"min/avg/max {raw.get('min_ms')}/{raw.get('avg_ms')}/{raw.get('max_ms')} ms"
                ]
                if raw.get("error"):
                    lines.append(str(raw.get("error")))
                text = "\n".join(lines)
            elif tool == "traceroute":
                raw = diagnostics.traceroute(target, max_hops=20)
                lines = [
                    f"{hop.get('hop'):>2}  {hop.get('host')}  "
                    f"{'/'.join(str(t) for t in (hop.get('times_ms') or [])) or '*'}"
                    for hop in raw.get("hops", [])
                ]
                if raw.get("error"):
                    lines.append(str(raw.get("error")))
                text = "\n".join(lines) or str(raw.get("raw") or "no hops")
            else:
                raw = self.engine.scan_device_ports(self.device["id"], mode="basic")
                if raw.get("ok"):
                    ports = raw.get("open_ports") or {}
                    lines = [f"{port}/tcp  {service}" for port, service in ports.items()]
                    text = "\n".join(lines) or "No open ports found."
                else:
                    text = f"Port scan failed: {raw.get('error') or 'unknown error'}"
        except Exception as exc:
            text = f"error: {exc}"
        self.app.call_from_thread(self._append_tool_output, text, tool == "ports")

    def _append_tool_output(self, text: str, reload: bool = False) -> None:
        """Append tool output to the log pane."""
        try:
            output = self.query_one("#tool-output", RichLog)
            for line in (text or "(no output)").splitlines():
                output.write(Text(line))
            output.write("[dim]— done —[/]")
        except Exception:
            pass
        if reload:
            self._reload()
