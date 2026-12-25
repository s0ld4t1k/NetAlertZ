"""Settings: persisted preferences, runtime facts and the local API/MCP server."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Static

from ...config import APP_NAME, SETTING_META, TAGLINE, VERSION, home, log_path
from ...utils import human_bytes
from ..modals import ConfirmModal, EditSettingModal
from ..widgets import PlainTable as DataTable, safe
from .base import BaseView, restore_table_cursor, table_cursor_key

VISIBLE_SETTINGS = [
    (key, meta) for key, meta in SETTING_META.items() if not meta.get("internal")
]
GROUP_ORDER = [
    "Discovery", "Monitoring", "Access control", "Storage", "Alerts",
    "Integrations", "Schedules", "API", "Interface", "Profile",
]


class SettingsView(BaseView):
    """Edit settings, inspect storage paths and control the local API."""

    view_id = "settings"
    nav_title = "Settings"
    nav_subtitle = "discovery · alerts · storage · local API/MCP"

    BINDINGS = [
        Binding("slash", "focus_search", "Search"),
        Binding("e", "edit_selected", "Edit"),
        Binding("t", "api_start", "Start API"),
        Binding("x", "api_stop", "Stop API"),
    ]

    def __init__(self, engine) -> None:
        super().__init__(engine)
        self._visible: list[tuple[str, dict[str, Any]]] = []
        self._selected: str | None = None
        self._show_token = False

    def compose(self) -> ComposeResult:
        """Compose toolbar, settings table and runtime info panel."""
        with Horizontal(classes="toolbar"):
            yield Static("Settings", classes="toolbar-title")
            yield Input(placeholder="Filter settings…", id="setting-search", classes="search-input")
            yield Button("Edit  e", id="setting-edit", variant="primary")
            yield Button("Reset", id="setting-reset", variant="error")
        with Horizontal(id="settings-body"):
            with Vertical(id="settings-table-panel", classes="panel"):
                yield Static("PREFERENCES  [dim]· Enter edits the highlighted row[/]", classes="panel-title")
                yield DataTable(id="setting-table", cursor_type="row", zebra_stripes=True)
                yield Static("", id="setting-desc", markup=True)
            with Vertical(id="settings-info-panel", classes="panel"):
                yield Static("STORAGE & RUNTIME", classes="panel-title")
                with VerticalScroll(id="setting-info-scroll"):
                    yield Static("", id="setting-info", markup=True)
                yield Static("LOCAL API & MCP", classes="panel-title")
                yield Static("", id="api-detail", markup=True)
                with Horizontal(classes="api-actions"):
                    yield Button("Start", id="api-start", variant="primary")
                    yield Button("Stop", id="api-stop")
                    yield Button("Show", id="api-show")
                    yield Button("Rotate", id="api-token")

    def on_mount(self) -> None:
        """Define table columns."""
        table = self.query_one("#setting-table", DataTable)
        table.add_column("Group", width=14)
        table.add_column("Setting", width=27)
        table.add_column("Value", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload the visible settings rows, descriptions and runtime info."""
        try:
            needle = self.query_one("#setting-search", Input).value.strip().lower()
        except Exception:
            needle = ""
        items = sorted(
            VISIBLE_SETTINGS,
            key=lambda pair: (
                GROUP_ORDER.index(str(pair[1].get("group") or ""))
                if str(pair[1].get("group") or "") in GROUP_ORDER else len(GROUP_ORDER),
                str(pair[1].get("label") or pair[0]),
            ),
        )
        rows: list[tuple[str, dict[str, Any]]] = []
        for key, meta in items:
            haystack = " ".join(
                [key, str(meta.get("label") or ""), str(meta.get("help") or ""),
                 str(meta.get("group") or "")]
            ).lower()
            if needle and needle not in haystack:
                continue
            rows.append((key, meta))
        self._visible = rows

        table = self.query_one("#setting-table", DataTable)
        previous = table_cursor_key(table) or self._selected
        table.clear()
        for key, meta in rows:
            value = self.engine.settings.get(key)
            kind = str(meta.get("type") or "str")
            table.add_row(
                Text(str(meta.get("group") or "General"), style="dim"),
                Text(str(meta.get("label") or key), style="bold #c0caf5"),
                Text(self._display(kind, meta, value), style=self._value_color(kind, value)),
                key=key,
            )
        if not rows:
            table.add_row(
                Text("—", style="dim"),
                Text("No settings match", style="dim"),
                Text("Try another filter", style="dim"),
                key="none",
            )
        if previous and any(key == previous for key, _ in rows):
            self._selected = previous
            restore_table_cursor(table, previous)
        elif rows:
            self._selected = rows[0][0]
            try:
                table.move_cursor(row=0)
            except Exception:
                pass

        self._update_desc(self._selected)
        self._render_info()
        self._render_api()

    @staticmethod
    def _display(kind: str, meta: dict[str, Any], value: Any) -> str:
        """Format one setting value for the table."""
        if kind == "bool":
            return "enabled" if value else "disabled"
        if kind == "secret":
            return "•••••• set" if str(value or "") else "not set"
        if kind == "choice":
            return str(value or "—")
        unit = str(meta.get("unit") or "")
        if unit:
            return f"{value} {unit}"
        text = str(value if value is not None else "")
        if not text:
            return "(blank)"
        return text if len(text) <= 48 else text[:45] + "…"

    @staticmethod
    def _value_color(kind: str, value: Any) -> str:
        """Colour a setting value by state."""
        if kind == "bool":
            return "bold #9ece6a" if value else "dim"
        if kind == "secret":
            return "bold #9ece6a" if str(value or "") else "dim"
        if kind == "choice":
            return "bold #7dcfff" if value not in {"", "off", None} else "dim"
        return "#7dcfff"

    def _update_desc(self, key: str | None) -> None:
        """Show the highlighted setting's label and help text."""
        meta = SETTING_META.get(key or "", {})
        label = str(meta.get("label") or key or "Setting")
        group = str(meta.get("group") or "General")
        help_text = str(meta.get("help") or "Select a setting to see what it controls.")
        self.query_one("#setting-desc", Static).update(
            f"[b]{safe(label)}[/]  [dim]· {safe(group)}[/]\n[dim]{safe(help_text)}[/]"
        )

    def _render_info(self) -> None:
        """Render storage paths, sizes and engine runtime facts."""
        status: dict[str, Any] = {}
        try:
            status = self.engine.status_payload()
        except Exception:
            status = {}
        db_file = Path(self.engine.db.path)
        try:
            db_size = human_bytes(db_file.stat().st_size) if db_file.exists() else "0 B"
        except OSError:
            db_size = "?"
        counts = status.get("counts") or {}
        try:
            method = self.engine.scanner.effective_method()
            targets = ", ".join(self.engine.scanner.plan_targets()) or "auto-detect"
        except Exception:
            method, targets = "?", "auto-detect"
        access = status.get("access") or {}
        api = status.get("api") or {}
        lines = [
            f"[b #7aa2f7]{safe(APP_NAME)}[/]  [dim]v{safe(VERSION)} · {safe(TAGLINE)}[/]",
            "",
            f"[dim]Data folder[/]  {safe(home())}",
            f"[dim]Database[/]     {safe(db_file)}  [dim]({safe(db_size)})[/]",
            f"[dim]File log[/]     {safe(log_path())}",
            f"[dim]Exports[/]      {safe(Path(str(db_file)).parent / 'exports')}",
            "",
            f"[dim]Operator[/]     {safe(str(status.get('operator') or 'Local operator'))}"
            f"  [dim]· role[/] {safe(str(self.engine.settings.get('workspace_role') or 'Owner'))}",
            f"[dim]Devices[/]      {safe(str(counts.get('total', 0)))} total  "
            f"[#9ece6a]{safe(str(counts.get('online', 0)))} online[/]  "
            f"[dim]{safe(str(counts.get('offline', 0)))} offline[/]",
            f"[dim]Networks[/]     {safe(str(status.get('network_count', 0)))}  "
            f"[dim]· active[/] {safe(str((status.get('network') or {}).get('name') or '—'))}",
            f"[dim]Scan method[/]  {safe(str(method))}",
            f"[dim]Targets[/]      {safe(str(targets))}",
            f"[dim]Access mode[/]  "
            + ("[#e0af68]demo simulation[/]" if (access.get("simulated") or access.get("demo_mode")) else "[#9ece6a]live firewall[/]")
            + f"  [dim]· backend[/] {safe(str(access.get('backend') or 'unknown'))}",
            f"[dim]API[/]          "
            + ("[#9ece6a]running[/]" if api.get("running") else "[dim]stopped[/]")
            + f"  [dim]· requests[/] {safe(str(api.get('requests', 0)))}",
            "",
            "[dim]Everything is local: one SQLite file, no daemon or Docker.[/]",
            "[dim]Back up the folder to keep devices, history and reports.[/]",
        ]
        self.query_one("#setting-info", Static).update("\n".join(lines))

    def _render_api(self) -> None:
        """Render local API/MCP server status and token availability."""
        try:
            api = self.engine.api_status()
        except Exception as exc:
            self.query_one("#api-detail", Static).update(
                f"[#f7768e]API status unavailable: {safe(str(exc))}[/]"
            )
            return
        running = bool(api.get("running"))
        token = str(api.get("token") or "")
        masked = ""
        if token:
            masked = token if self._show_token else f"{token[:4]}…{token[-4:]}" if len(token) > 10 else "set"
        lines = [
            f"[dim]state[/] {'[bold #9ece6a]● running[/]' if running else '[dim]○ stopped[/]'}"
            f"   [dim]enabled[/] {'yes' if api.get('enabled') else 'no'}",
            f"[dim]endpoint[/] {safe(str(api.get('url') or '—'))}",
            f"[dim]REST[/] /api/status · [dim]MCP[/] /mcp  [dim](JSON-RPC)[/]",
            f"[dim]token[/] {('[#9ece6a]' + safe(masked) + '[/]') if masked else '[dim]not generated[/]'}"
            f"  [dim]· requests[/] {safe(str(api.get('requests', 0)))}",
        ]
        error = str(api.get("error") or "")
        if error:
            lines.append(f"[#f7768e]error: {safe(error)}[/]")
        self.query_one("#api-detail", Static).update("\n".join(lines))

    # --------------------------------------------------------------- events
    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Show help for the highlighted setting."""
        if event.data_table.id != "setting-table":
            return
        key = str(event.row_key.value or "")
        if key and key != "none":
            self._selected = key
            self._update_desc(key)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Edit the setting on Enter."""
        if event.data_table.id != "setting-table":
            return
        key = str(event.row_key.value or "")
        if key and key != "none":
            self._edit(key)

    def on_input_changed(self, event: Input.Changed) -> None:
        """Filter settings live."""
        if event.input.id == "setting-search":
            self.refresh_data()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Edit the first match when Enter is pressed in the filter."""
        if event.input.id == "setting-search":
            self.action_edit_selected()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch toolbar and API buttons."""
        handler = {
            "setting-edit": self.action_edit_selected,
            "setting-reset": self.action_reset,
            "api-start": self.action_api_start,
            "api-stop": self.action_api_stop,
            "api-show": self.action_api_show,
            "api-token": self.action_api_token,
        }.get(event.button.id or "")
        if handler:
            handler()

    # ----------------------------------------------------------------- actions
    def action_focus_search(self) -> None:
        """Focus the settings filter."""
        self.focus_search("#setting-search")

    def _selected_key(self) -> str | None:
        table = self.query_one("#setting-table", DataTable)
        key = table_cursor_key(table) or self._selected
        return key if key and key != "none" else None

    def action_edit_selected(self) -> None:
        """Open the editor for the highlighted setting."""
        key = self._selected_key()
        if not key or key not in SETTING_META:
            self.notify("Select a setting first", "warning")
            return
        self._edit(key)

    def _edit(self, key: str) -> None:
        meta = SETTING_META.get(key, {})
        value = self.engine.settings.get(key)
        self.app.push_screen(
            EditSettingModal(key, meta, value),
            lambda result, key=key: self._saved(key, result),
        )

    def _saved(self, key: str, result: dict[str, Any] | None) -> None:
        """Persist an edited setting and react to it."""
        if not result:
            return
        changed_key = str(result.get("key") or key)
        value = result.get("value")
        ok, message = self.engine.set_setting(changed_key, value)
        if not ok:
            self.notify(message, "error")
            return
        if changed_key == "theme":
            apply = getattr(self.app, "apply_theme", None)
            if callable(apply):
                apply(str(self.engine.settings.get("theme") or value), persist=False)
        self.notify(f"Updated {SETTING_META.get(changed_key, {}).get('label', changed_key)}")
        self.refresh_data()
        self.refresh_chrome()

    def action_reset(self) -> None:
        """Confirm and restore default settings."""
        self.app.push_screen(
            ConfirmModal(
                "Reset all settings?",
                "Every preference returns to its default value. "
                "Devices, history, reports and the local API token stay intact.",
                "Reset settings",
                danger=True,
            ),
            self._reset_done,
        )

    def _reset_done(self, confirmed: bool | None) -> None:
        """Apply defaults after confirmation."""
        if not confirmed:
            return
        try:
            self.engine.reset_settings()
        except Exception as exc:
            self.notify(f"Reset failed: {exc}", "error")
            return
        apply = getattr(self.app, "apply_theme", None)
        if callable(apply):
            apply(str(self.engine.settings.get("theme") or self.app.theme), persist=False)
        self.refresh_data()
        self.refresh_chrome()
        self.notify("Settings restored to defaults", "warning")

    def action_api_start(self) -> None:
        """Start the token-protected local REST/MCP server."""
        try:
            ok, message = self.engine.start_api()
        except Exception as exc:
            self.notify(f"API start failed: {exc}", "error")
            self._render_api()
            return
        self.notify(message, "information" if ok else "error")
        self.refresh_data()
        self.refresh_chrome()

    def action_api_stop(self) -> None:
        """Stop the local REST/MCP server."""
        try:
            ok, message = self.engine.stop_api()
        except Exception as exc:
            self.notify(f"API stop failed: {exc}", "error")
            self._render_api()
            return
        self.notify(message, "information" if ok else "error")
        self.refresh_data()
        self.refresh_chrome()

    def action_api_show(self) -> None:
        """Reveal or hide the API token; revealing also copies it."""
        token = str(self.engine.api_status().get("token") or "")
        if not token:
            self.notify("Start the API to generate a token", "warning")
            return
        self._show_token = not self._show_token
        if self._show_token:
            self.app.copy_to_clipboard(token)
        self._render_api()

    def action_api_token(self) -> None:
        """Rotate the bearer token used by the local API and MCP."""
        try:
            self.engine.rotate_api_token()
        except Exception as exc:
            self.notify(f"Token rotation failed: {exc}", "error")
            return
        self._render_api()
        self.refresh_data()
        self.notify(f"API token rotated · press Show to see it", "warning")
