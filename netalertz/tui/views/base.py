"""Shared view scaffolding and small rendering helpers."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Static

from ...engine import Engine
from ..widgets import safe


def heading(title: str, note: str = "", classes: str = "") -> Static:
    """Return a compact panel heading widget."""
    markup = f"[b]{safe(title)}[/]"
    if note:
        markup += f"  [dim]{safe(note)}[/]"
    return Static(markup, classes=f"panel-title {classes}".strip())


def panel_header(title: str, note: str = "") -> ComposeResult:
    """Yield a consistent panel heading (used inside panels)."""
    yield heading(title, note)


def table_cursor_key(table) -> str | None:
    """Return the row key under the cursor of a DataTable, if any."""
    if getattr(table, "row_count", 0) == 0:
        return None
    try:
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except Exception:
        try:
            row = table.cursor_row
            key = table.ordered_rows[row].key.value
        except Exception:
            return None
    return None if key is None else str(key)


def restore_table_cursor(table, key: str | None) -> None:
    """Move the cursor back onto a row key after the table was rebuilt."""
    if not key:
        return
    try:
        row = table.get_row_index(key)
        if row >= 0:
            table.move_cursor(row=row)
    except Exception:
        pass


def selected_row(table, rows: list[dict[str, Any]], key_field: str = "id") -> dict[str, Any] | None:
    """Return the row dict matching the cursor of a table."""
    key = table_cursor_key(table)
    if key is None:
        return None
    for row in rows:
        if str(row.get(key_field)) == key:
            return row
    try:
        index = table.cursor_row
        if 0 <= index < len(rows):
            return rows[index]
    except Exception:
        pass
    return None


def fmt_bool(value: Any, on: str = "on", off: str = "off") -> str:
    """Render a truthy value with two short labels."""
    return on if value else off


def styled(value: Any, color: str, bold: bool = False) -> Text:
    """Return a Rich Text value with a colour."""
    style = f"bold {color}" if bold else color
    return Text("" if value is None else str(value), style=style)


def color_for(level: str | None) -> str:
    """Colour name for a risk/severity level (without importing app)."""
    return {
        "high": "#f7768e", "error": "#f7768e", "alert": "#f7768e",
        "medium": "#e0af68", "warn": "#e0af68", "warning": "#e0af68",
        "low": "#7dcfff", "info": "#7dcfff", "success": "#9ece6a",
        "ok": "#9ece6a", "online": "#9ece6a", "offline": "#7f849c",
    }.get(str(level or "info").lower(), "#7dcfff")


class BaseView(Vertical):
    """Base class for content views mounted inside the content switcher."""

    view_id = ""
    nav_title = ""
    nav_subtitle = ""
    auto_refresh = True

    def __init__(self, engine: Engine) -> None:
        super().__init__(id=f"view-{self.view_id}", classes="view")
        self.engine = engine

    def on_mount(self) -> None:
        """Load data the first time the view is mounted."""
        try:
            self.refresh_data()
        except Exception as exc:  # never let a view break the app shell
            self.notify(f"{self.nav_title or self.view_id} failed to load: {exc}", "error")

    def refresh_view(self) -> None:
        """Refresh data when the view becomes visible."""
        if self.is_mounted:
            try:
                self.refresh_data()
            except Exception as exc:
                self.notify(f"Refresh failed: {exc}", "error")

    def refresh_data(self) -> None:
        """Override in subclasses to reload data."""

    def notify(self, message: str, severity: str = "information") -> None:
        """Show an app notification."""
        try:
            self.app.notify(message, severity=severity)
        except Exception:
            pass

    def active_network_id(self) -> int | None:
        """Id of the active workspace network, if any."""
        net = self.engine.active_network()
        try:
            return int(net["id"]) if net else None
        except (TypeError, ValueError, KeyError):
            return None

    def focus_search(self, selector: str) -> None:
        """Focus a search field and select its contents."""
        from textual.widgets import Input

        try:
            field = self.query_one(selector, Input)
        except Exception:
            return
        field.focus()
        try:
            field.action_select_all()
        except Exception:
            pass

    def refresh_chrome(self) -> None:
        """Ask the app shell to refresh sidebar/topbar metadata."""
        for name in ("refresh_sidebar", "update_topbar"):
            method = getattr(self.app, name, None)
            if callable(method):
                try:
                    method()
                except Exception:
                    pass
