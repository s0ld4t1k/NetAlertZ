"""Reports: generate and preview Markdown, HTML, CSV and JSON exports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Static

from ...engine import Engine
from ...utils import human_bytes
from ..widgets import PlainTable as DataTable
from .base import BaseView, restore_table_cursor, table_cursor_key

PREVIEW_LIMIT = 40000


class ReportsView(BaseView):
    """Saved report files and a safe text preview."""

    view_id = "reports"
    nav_title = "Reports"
    nav_subtitle = "markdown · HTML · CSV · JSON"

    BINDINGS = [
        Binding("m", "generate('markdown')", "Markdown"),
        Binding("h", "generate('html')", "HTML"),
        Binding("c", "generate('csv')", "CSV"),
        Binding("j", "generate('json')", "JSON"),
        Binding("g", "preview_selected", "Preview"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._reports: list[dict[str, Any]] = []
        self._preview_id: str | None = None

    def compose(self) -> ComposeResult:
        """Compose toolbar, report table and preview pane."""
        with Horizontal(classes="toolbar"):
            yield Static("Reports", classes="toolbar-title")
            yield Button("Markdown  m", id="rep-md", variant="primary")
            yield Button("HTML  h", id="rep-html")
            yield Button("CSV  c", id="rep-csv")
            yield Button("JSON  j", id="rep-json")
            yield Button("Refresh  r", id="rep-refresh")
        with Horizontal(classes="subhead"):
            yield Static("", id="rep-count", classes="count-label")
            yield Static("Enter previews a saved report · files are stored in the export folder", classes="hint")
        with Horizontal(id="reports-split"):
            with Vertical(id="reports-table-panel", classes="panel"):
                yield Static("GENERATED REPORTS  [dim]· newest first[/]", classes="panel-title")
                yield DataTable(id="reports-table", cursor_type="row", zebra_stripes=True)
            with Vertical(id="reports-preview-panel", classes="panel"):
                yield Static("PREVIEW", classes="panel-title")
                with VerticalScroll(id="report-preview"):
                    yield Static("", id="report-preview-text", markup=False)

    def on_mount(self) -> None:
        """Define report table columns."""
        table = self.query_one("#reports-table", DataTable)
        table.add_column("When", width=10)
        table.add_column("Kind", width=9)
        table.add_column("File", width=None)
        table.add_column("Size", width=9)
        table.add_column("OK", width=4)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload saved reports and keep the preview selection."""
        reports = self.engine.reports(limit=60, network_id=self.active_network_id())
        self._reports = reports
        table = self.query_one("#reports-table", DataTable)
        previous = self._preview_id or table_cursor_key(table)
        table.clear()
        for report in reports:
            exists = bool(report.get("exists"))
            table.add_row(
                Text(str(report.get("ago") or report.get("when") or "—"), style="dim"),
                Text(str(report.get("kind") or "?").upper(), style="bold #7dcfff"),
                str(report.get("filename") or Path(str(report.get("path") or "")).name or "—"),
                human_bytes(int(report.get("size") or 0)),
                Text("✓" if exists else "✗", style="bold #9ece6a" if exists else "bold #f7768e"),
                key=str(report.get("id")),
            )
        if not reports:
            table.add_row(
                Text("—", style="dim"), "—",
                Text("No reports yet · press m, h, c or j", style="dim"),
                "—", "—", key="none",
            )
        restore_table_cursor(table, previous)
        self.query_one("#rep-count", Static).update(
            f"[b]{len(reports)}[/] saved report(s)  [dim]·[/]  "
            f"{sum(1 for r in reports if r.get('exists'))} file(s) present  [dim]·[/]  "
            f"{sum(1 for r in reports if not r.get('exists'))} missing"
        )
        chosen = next((r for r in reports if str(r.get("id")) == str(previous)), None)
        if chosen is None and reports:
            chosen = reports[0]
        self._show_preview(chosen)

    def _show_preview(self, report: dict[str, Any] | None) -> None:
        """Safely load a report file into the preview pane."""
        widget = self.query_one("#report-preview-text", Static)
        if not report:
            self._preview_id = None
            widget.update("No report selected.")
            return
        self._preview_id = str(report.get("id"))
        path = Path(str(report.get("path") or ""))
        if not report.get("exists") or not path.exists():
            widget.update(f"Report file is missing on disk:\n{path}\n\nRegenerate it to restore the export.")
            return
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            widget.update(f"Could not read report:\n{exc}")
            return
        if len(text) > PREVIEW_LIMIT:
            text = text[:PREVIEW_LIMIT] + f"\n\n… preview truncated at {PREVIEW_LIMIT} characters ({path})"
        widget.update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Preview the highlighted report."""
        key = str(event.row_key.value or "")
        if self._preview_id == key or not key.isdigit():
            return
        report = next((r for r in self._reports if str(r.get("id")) == key), None)
        if report is not None:
            self._show_preview(report)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Preview the selected report."""
        self.on_data_table_row_highlighted(event)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Generate or refresh reports."""
        mapping = {
            "rep-md": "markdown",
            "rep-html": "html",
            "rep-csv": "csv",
            "rep-json": "json",
        }
        button_id = event.button.id or ""
        if button_id in mapping:
            self.action_generate(mapping[button_id])
        elif button_id == "rep-refresh":
            self.refresh_data()
            self.notify("Reports refreshed")

    def action_generate(self, kind: str) -> None:
        """Generate one report kind and select it in the table."""
        result = self.engine.generate_report(kind=kind, network_id=self.active_network_id())
        if not result.get("ok"):
            self.notify(f"Report failed: {result.get('error') or 'unknown error'}", "error")
            return
        self._preview_id = str(result.get("id") or "")
        self.refresh_data()
        self.refresh_chrome()
        self.notify(f"{kind.upper()} report saved → {result.get('filename') or result.get('path')}")

    def action_preview_selected(self) -> None:
        """Re-read the selected report from disk."""
        key = table_cursor_key(self.query_one("#reports-table", DataTable))
        report = next((r for r in self._reports if str(r.get("id")) == key), None)
        self._show_preview(report or (self._reports[0] if self._reports else None))
