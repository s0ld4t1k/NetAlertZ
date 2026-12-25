"""Security: router audit, hidden-camera scan, findings and outages."""

from __future__ import annotations

from typing import Any

from rich.markup import escape
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Static

from ...engine import Engine
from ..widgets import StatCard, level_color
from .base import BaseView, restore_table_cursor, selected_row, table_cursor_key


class SecurityView(BaseView):
    """Network security posture and monitoring evidence."""

    view_id = "security"
    nav_title = "Security"
    nav_subtitle = "router audit · cameras · outages"

    BINDINGS = [
        Binding("a", "run_audit", "Run audit"),
        Binding("c", "run_camera", "Camera scan"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._audits: list[dict[str, Any]] = []
        self._cameras: list[dict[str, Any]] = []
        self._outages: list[dict[str, Any]] = []
        self._busy = ""

    def compose(self) -> ComposeResult:
        """Compose toolbar, stats, audit tables, findings and outages."""
        with Horizontal(classes="toolbar"):
            yield Static("Security", classes="toolbar-title")
            yield Button("Run router audit  a", id="sec-audit", variant="primary")
            yield Button("Camera scan  c", id="sec-cameras")
        with Horizontal(id="security-stats"):
            yield StatCard("Grade", "—", "latest router audit", id="sec-stat-grade")
            yield StatCard("Findings", "0", "significant exposures", id="sec-stat-findings")
            yield StatCard("Cameras", "0", "suspicious flagged", tone="error", id="sec-stat-cameras")
            yield StatCard("Outages", "0", "recorded internet drops", id="sec-stat-outages")
        with Horizontal(id="security-tables"):
            with Vertical(id="audits-panel", classes="panel"):
                yield Static("ROUTER AUDITS", classes="panel-title")
                yield DataTable(id="audits-table", cursor_type="row", zebra_stripes=True)
            with Vertical(id="camera-panel", classes="panel"):
                yield Static("HIDDEN CAMERA SCANS  [dim]· Enter previews[/]", classes="panel-title")
                yield DataTable(id="camera-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(id="security-bottom"):
            with Vertical(id="findings-panel", classes="panel"):
                yield Static("FINDINGS PREVIEW  [dim]· select an audit or camera scan[/]", classes="panel-title")
                with VerticalScroll(id="audit-findings-scroll"):
                    yield Static("", id="audit-findings", markup=True)
            with Vertical(id="outages-panel", classes="panel"):
                yield Static("OUTAGE LOG", classes="panel-title")
                yield DataTable(id="outages-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Define table columns."""
        audits = self.query_one("#audits-table", DataTable)
        audits.add_column("When", width=9)
        audits.add_column("Grade", width=6)
        audits.add_column("Risk", width=7)
        audits.add_column("Findings", width=8)
        audits.add_column("Summary", width=None)
        cameras = self.query_one("#camera-table", DataTable)
        cameras.add_column("When", width=9)
        cameras.add_column("Cam", width=4)
        cameras.add_column("Flag", width=5)
        cameras.add_column("Devices", width=None)
        outages = self.query_one("#outages-table", DataTable)
        outages.add_column("When", width=9)
        outages.add_column("Kind", width=9)
        outages.add_column("Duration", width=9)
        outages.add_column("State", width=None)
        super().on_mount()

    def refresh_data(self) -> None:
        """Reload audits, camera scans, outages and KPI cards."""
        net_id = self.active_network_id()
        audits = self.engine.security_audits(limit=30, network_id=net_id)
        cameras = self.engine.camera_scans(limit=30, network_id=net_id)
        outages = self.engine.outages(limit=60, network_id=net_id)
        self._audits, self._cameras, self._outages = audits, cameras, outages

        latest = audits[0] if audits else None
        grade_card = self.query_one("#sec-stat-grade", StatCard)
        if latest:
            level = str(latest.get("risk_level") or "low")
            grade_card.update_stat(
                str(latest.get("grade") or "?"),
                f"risk {level} · score {latest.get('risk_score', 0)} · {latest.get('ago') or ''}",
            )
            grade_card.set_class(True, f"tone-{'error' if level == 'high' else 'warning' if level == 'medium' else 'success'}")
        else:
            grade_card.update_stat("—", "no audit run yet")
        significant = int(latest.get("finding_count") or 0) if latest else 0
        serious = sum(
            1 for finding in (latest.get("findings") or [])
            if str(finding.get("severity") or "") in {"high", "medium"}
        ) if latest else 0
        self.query_one("#sec-stat-findings", StatCard).update_stat(
            str(significant), f"{serious} high/medium"
        )
        flagged = sum(int(cam.get("suspected") or 0) for cam in cameras[:1]) if cameras else 0
        cam_card = self.query_one("#sec-stat-cameras", StatCard)
        cam_card.update_stat(str(flagged), f"{cameras[0].get('cameras_found', 0) if cameras else 0} cameras in latest scan")
        cam_card.set_class(True, "tone-success" if not flagged else "tone-error")
        open_outages = sum(1 for row in outages if row.get("active"))
        self.query_one("#sec-stat-outages", StatCard).update_stat(
            str(open_outages), f"{len(outages)} recorded · {'ongoing' if open_outages else 'all clear'}"
        )

        audits_table = self.query_one("#audits-table", DataTable)
        previous = table_cursor_key(audits_table)
        audits_table.clear()
        for audit in audits:
            level = str(audit.get("risk_level") or "low")
            audits_table.add_row(
                Text(str(audit.get("ago") or audit.get("when") or "—"), style="dim"),
                Text(str(audit.get("grade") or "?"), style=f"bold {level_color(level)}"),
                Text(level.title(), style=f"bold {level_color(level)}"),
                str(audit.get("finding_count") or 0),
                str(audit.get("summary") or "—"),
                key=str(audit.get("id")),
            )
        if not audits:
            audits_table.add_row(
                Text("—", style="dim"), "—", "—", "—",
                Text("No audits yet · press a to run one", style="dim"), key="none",
            )
        restore_table_cursor(audits_table, previous)

        camera_table = self.query_one("#camera-table", DataTable)
        previous = table_cursor_key(camera_table)
        camera_table.clear()
        for cam in cameras:
            names = ", ".join(str(f.get("name") or "—") for f in (cam.get("findings") or [])[:4])
            camera_table.add_row(
                Text(str(cam.get("ago") or cam.get("when") or "—"), style="dim"),
                str(cam.get("cameras_found") or 0),
                Text(str(cam.get("suspected") or 0), style="bold #f7768e" if cam.get("suspected") else "dim"),
                names or "No cameras found",
                key=str(cam.get("id")),
            )
        if not cameras:
            camera_table.add_row(
                Text("—", style="dim"), "—", "—",
                Text("No camera scans yet · press c to run one", style="dim"), key="none",
            )
        restore_table_cursor(camera_table, previous)

        outages_table = self.query_one("#outages-table", DataTable)
        previous = table_cursor_key(outages_table)
        outages_table.clear()
        for outage in outages:
            active = bool(outage.get("active"))
            outages_table.add_row(
                Text(str(outage.get("ago") or outage.get("when") or "—"), style="dim"),
                str(outage.get("kind") or "internet").title(),
                str(outage.get("duration_text") or "—"),
                Text("● ongoing" if active else "✓ recovered", style="bold #f7768e" if active else "dim"),
                key=str(outage.get("id")),
            )
        if not outages:
            outages_table.add_row(
                Text("—", style="dim"), "—", "—",
                Text("No outages recorded", style="dim"), key="none",
            )
        restore_table_cursor(outages_table, previous)
        self._show_audit(audits[0] if audits else None)

    def _show_audit(self, audit: dict[str, Any] | None) -> None:
        """Render one audit's findings into the preview panel."""
        preview = self.query_one("#audit-findings", Static)
        if not audit:
            preview.update("[dim]No audit selected yet. Press [b]a[/b] to probe the router and local risk.[/]")
            return
        lines = [
            f"[b]Audit #{escape(str(audit.get('id') or ''))}[/]  "
            f"[dim]{escape(str(audit.get('when') or audit.get('ago') or ''))}[/]  "
            f"[bold {level_color(str(audit.get('risk_level') or 'low'))}]"
            f"grade {escape(str(audit.get('grade') or '?'))} · risk {escape(str(audit.get('risk_level') or '?'))}"
            f" · score {escape(str(audit.get('risk_score') or 0))}[/]",
            f"[dim]{escape(str(audit.get('summary') or ''))}[/]",
            "",
        ]
        findings = audit.get("findings") or []
        if not findings:
            lines.append("[#9ece6a]✓ No findings recorded for this audit.[/]")
        for item in findings:
            sev = str(item.get("severity") or "info")
            lines.append(
                f"[bold {level_color(sev)}]\\[{escape(sev.upper())}][/] "
                f"[b]{escape(str(item.get('title') or ''))}[/]\n"
                f"   [dim]{escape(str(item.get('detail') or ''))}[/]"
            )
        preview.update("\n".join(lines))

    def _show_camera(self, scan: dict[str, Any] | None) -> None:
        """Render one camera scan's findings into the preview panel."""
        preview = self.query_one("#audit-findings", Static)
        if not scan:
            preview.update("[dim]No camera scan selected. Press [b]c[/b] to classify cameras on the network.[/]")
            return
        lines = [
            f"[b]Camera scan #{escape(str(scan.get('id') or ''))}[/]  "
            f"[dim]{escape(str(scan.get('when') or scan.get('ago') or ''))}[/]",
            f"{escape(str(scan.get('cameras_found') or 0))} camera(s), "
            f"[#f7768e]{escape(str(scan.get('suspected') or 0))} suspicious[/]",
            "",
        ]
        findings = scan.get("findings") or []
        if not findings:
            lines.append("[#9ece6a]✓ No cameras identified on this network.[/]")
        for item in findings:
            flag = bool(item.get("suspected"))
            lines.append(
                f"[bold {'#f7768e' if flag else '#9ece6a'}]{'⚠ suspicious' if flag else '✓ known'}[/] "
                f"[b]{escape(str(item.get('name') or '—'))}[/] "
                f"[dim]{escape(str(item.get('ip') or '—'))} · {escape(str(item.get('vendor') or 'unknown vendor'))} · "
                f"owner {escape(str(item.get('owner') or 'Unassigned'))}[/]\n"
                f"   [dim]{escape(str(item.get('evidence') or ''))}[/]"
            )
        preview.update("\n".join(lines))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Preview the highlighted audit or camera scan."""
        key = str(event.row_key.value or "")
        if event.data_table.id == "audits-table":
            row = next((a for a in self._audits if str(a.get("id")) == key), None)
            if row is not None:
                self._show_audit(row)
        elif event.data_table.id == "camera-table":
            row = next((c for c in self._cameras if str(c.get("id")) == key), None)
            if row is not None:
                self._show_camera(row)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Preview the selected row explicitly."""
        self.on_data_table_row_highlighted(event)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle toolbar buttons."""
        if event.button.id == "sec-audit":
            self.action_run_audit()
        elif event.button.id == "sec-cameras":
            self.action_run_camera()

    def action_run_audit(self) -> None:
        """Start a router/network audit in a worker thread."""
        if self._busy:
            self.notify(f"{self._busy} is already running", "warning")
            return
        self._busy = "Router audit"
        self.notify("Router audit started…")
        self._audit_worker(self.active_network_id())

    @work(thread=True, exclusive=True, group="security")
    def _audit_worker(self, network_id: int | None) -> None:
        try:
            result = self.engine.run_security_audit(network_id=network_id, trigger="manual")
            error = ""
        except Exception as exc:
            result, error = {}, str(exc)
        self.app.call_from_thread(self._audit_done, result, error)

    def _audit_done(self, result: dict[str, Any], error: str) -> None:
        """Refresh after the audit worker finishes."""
        self._busy = ""
        if error:
            self.notify(f"Audit failed: {error}", "error")
        elif result:
            self.notify(
                f"Audit complete: grade {result.get('grade') or '?'} · "
                f"{result.get('finding_count', len(result.get('findings') or []))} finding(s)"
            )
            recent = self.engine.security_audits(
                limit=1, network_id=self.active_network_id()
            )
            self._show_audit(recent[0] if recent else None)
        self.refresh_data()
        self.refresh_chrome()

    def action_run_camera(self) -> None:
        """Start a hidden-camera scan in a worker thread."""
        if self._busy:
            self.notify(f"{self._busy} is already running", "warning")
            return
        self._busy = "Camera scan"
        self.notify("Camera scan started…")
        self._camera_worker(self.active_network_id())

    @work(thread=True, exclusive=True, group="security")
    def _camera_worker(self, network_id: int | None) -> None:
        try:
            result = self.engine.run_camera_scan(network_id=network_id)
            error = ""
        except Exception as exc:
            result, error = {}, str(exc)
        self.app.call_from_thread(self._camera_done, result, error)

    def _camera_done(self, result: dict[str, Any], error: str) -> None:
        """Refresh after the camera worker finishes."""
        self._busy = ""
        if error:
            self.notify(f"Camera scan failed: {error}", "error")
        else:
            self.notify(
                f"Camera scan complete: {result.get('cameras_found', 0)} camera(s), "
                f"{result.get('suspected', 0)} suspicious"
            )
        self.refresh_data()
        self.refresh_chrome()
