"""Modal dialogs used across the FingTUI interface."""

from __future__ import annotations

from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static, Switch, TextArea

from ..engine import DAY_LABELS, DAY_ORDER, DEVICE_TYPES, SCHEDULE_ACTIONS, Engine
from ..utils import is_ip, normalize_mac
from .widgets import FormRow, SwitchRow, safe

MEMBER_ROLES = ["Owner", "Admin", "Member", "Viewer"]


class BaseModal(ModalScreen):
    """Shared modal card scaffold."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    title_text = ""
    subtitle_text = ""
    card_width = 76
    save_label = "Save"

    def compose(self) -> ComposeResult:
        """Compose the card shell; subclasses override body/actions."""
        with Container(id="modal-card", classes=f"w{self.card_width}"):
            yield Static(self.title_text, classes="modal-title")
            if self.subtitle_text:
                yield Static(self.subtitle_text, classes="modal-sub")
            with VerticalScroll(id="modal-body"):
                yield from self.body()
            with Horizontal(classes="modal-actions"):
                yield from self.actions()

    def body(self) -> ComposeResult:
        """Yield modal body widgets."""
        yield Static("")

    def actions(self) -> ComposeResult:
        """Yield modal action buttons."""
        yield Button("Cancel", id="cancel")
        yield Button(self.save_label, id="save", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle cancel/save buttons."""
        if event.button.id == "cancel":
            self.action_cancel()
        elif event.button.id == "save":
            self.save()

    def save(self) -> None:
        """Validate and dismiss with a result."""
        self.dismiss(None)

    def action_cancel(self) -> None:
        """Dismiss the dialog without applying changes."""
        self.dismiss(None)

    def on_mount(self) -> None:
        """Focus the first editable control when the modal opens."""
        for widget_type in (Input, Select, TextArea):
            controls = self.query(widget_type)
            if controls:
                controls.first().focus()
                return

    def warn(self, message: str) -> None:
        """Show a validation warning inside the app."""
        try:
            self.app.notify(message, severity="error")
        except Exception:
            pass


class ConfirmModal(BaseModal):
    """Yes/no confirmation."""

    card_width = 62

    def __init__(
        self,
        title: str,
        message: str,
        confirm_label: str = "Confirm",
        danger: bool = False,
    ) -> None:
        super().__init__()
        self.title_text = title
        self.subtitle_text = ""
        self.message = message
        self.confirm_label = confirm_label
        self.danger = danger

    def body(self) -> ComposeResult:
        """Show the confirmation message."""
        yield Static(self.message, classes="modal-text")

    def actions(self) -> ComposeResult:
        """Render cancel + confirm."""
        yield Button("Cancel", id="cancel")
        yield Button(
            self.confirm_label,
            id="save",
            variant="error" if self.danger else "primary",
        )

    def save(self) -> None:
        """Confirm the action."""
        self.dismiss(True)


class PromptModal(BaseModal):
    """Single-value text or integer prompt."""

    card_width = 64

    def __init__(
        self,
        title: str,
        label: str,
        default: str = "",
        placeholder: str = "",
        int_only: bool = False,
        hint: str = "",
        allow_empty: bool = False,
        password: bool = False,
    ) -> None:
        super().__init__()
        self.password = password
        self.title_text = title
        self.input_label = label
        self.default = default
        self.placeholder = placeholder
        self.int_only = int_only
        self.hint = hint
        self.allow_empty = allow_empty

    def body(self) -> ComposeResult:
        """Render the input field."""
        yield FormRow(
            self.input_label,
            Input(value=str(self.default), placeholder=self.placeholder, password=self.password, id="prompt-input"),
            self.hint,
        )

    def save(self) -> None:
        """Validate and return the value."""
        value = self.query_one("#prompt-input", Input).value.strip()
        if self.int_only:
            try:
                number = int(value)
            except ValueError:
                self.warn("Enter a whole number")
                return
            self.dismiss(number)
            return
        if not value and not self.allow_empty:
            self.warn("A value is required")
            return
        self.dismiss(value)


class NewDeviceModal(BaseModal):
    """Create a manual device entry."""

    card_width = 72
    title_text = "Add device"
    subtitle_text = "Track something discovery cannot see."
    save_label = "Create"

    def body(self) -> ComposeResult:
        """Render identity fields."""
        yield FormRow("Name", Input(placeholder="e.g. Office printer", id="new-name"))
        yield FormRow("IP address", Input(placeholder="192.168.1.50", id="new-ip"))
        yield FormRow(
            "MAC address",
            Input(placeholder="aa:bb:cc:dd:ee:ff (optional)", id="new-mac"),
            "Leave blank to generate a local placeholder MAC.",
        )
        yield FormRow(
            "Type",
            Select(
                options=[(kind.replace("-", " ").title(), kind) for kind in DEVICE_TYPES],
                value="unknown",
                allow_blank=False,
                id="new-type",
            ),
        )
        yield FormRow("Owner", Input(placeholder="Unassigned", id="new-owner"))

    def save(self) -> None:
        """Validate the device fields."""
        name = self.query_one("#new-name", Input).value.strip()
        ip = self.query_one("#new-ip", Input).value.strip()
        mac_raw = self.query_one("#new-mac", Input).value.strip()
        device_type = str(self.query_one("#new-type", Select).value or "unknown")
        owner = self.query_one("#new-owner", Input).value.strip() or "Unassigned"
        if not name:
            self.warn("Name is required")
            return
        if ip and not is_ip(ip):
            self.warn("IP address is not valid")
            return
        mac = normalize_mac(mac_raw) if mac_raw else ""
        if mac_raw and not mac:
            self.warn("MAC address is not valid")
            return
        self.dismiss(
            {
                "name": name,
                "ip": ip,
                "mac": mac,
                "device_type": device_type,
                "owner": owner,
            }
        )


class EditDeviceModal(BaseModal):
    """Edit every user-facing device field."""

    card_width = 82

    def __init__(self, engine: Engine, device: dict) -> None:
        super().__init__()
        self.engine = engine
        self.device = device
        self.title_text = f"Edit · {device.get('name') or device['mac']}"
        self.subtitle_text = f"{device.get('mac')}   {device.get('ip') or 'no address'}"

    def body(self) -> ComposeResult:
        """Render the editable identity and behaviour fields."""
        yield FormRow("Name", Input(value=str(self.device.get("name") or ""), id="f-name"))
        yield FormRow("Owner", Input(value=str(self.device.get("owner") or ""), id="f-owner"))
        yield FormRow(
            "Group",
            Input(value=str(self.device.get("group_name") or ""), id="f-group_name"),
            "Logical grouping or tag, e.g. Family, Work, IoT.",
        )
        current_type = str(self.device.get("device_type") or "unknown")
        options = [(kind.replace("-", " ").title(), kind) for kind in DEVICE_TYPES]
        if current_type not in DEVICE_TYPES:
            options.append((current_type.title(), current_type))
        yield FormRow(
            "Type",
            Select(
                options=options,
                value=current_type,
                allow_blank=False,
                id="f-device_type",
            ),
        )
        yield FormRow("Icon", Input(value=str(self.device.get("icon") or "▪"), id="f-icon"))

        yield Label("Behaviour", classes="section-label")
        yield SwitchRow(
            "Favourite",
            Switch(value=bool(self.device.get("is_favorite")), id="sw-favorite"),
            "Pin to the top of lists and the dashboard.",
        )
        yield SwitchRow(
            "Authorised",
            Switch(value=bool(self.device.get("is_authorized")), id="sw-authorized"),
            "Mark as trusted; unauthorized devices can be auto-blocked.",
        )
        yield SwitchRow(
            "Archived",
            Switch(value=bool(self.device.get("is_archived")), id="sw-archived"),
            "Hide from active device views.",
        )

        yield Label("Notes", classes="section-label")
        yield TextArea(
            str(self.device.get("notes") or ""),
            id="f-notes",
            classes="comments-area",
            soft_wrap=True,
        )

    def save(self) -> None:
        """Validate and return the edited field dictionary."""
        name = self.query_one("#f-name", Input).value.strip()
        if not name:
            self.warn("Name cannot be empty")
            return
        changes: dict[str, Any] = {
            "name": name,
            "owner": self.query_one("#f-owner", Input).value.strip() or "Unassigned",
            "group_name": self.query_one("#f-group_name", Input).value.strip(),
            "device_type": str(self.query_one("#f-device_type", Select).value or "unknown"),
            "icon": self.query_one("#f-icon", Input).value.strip() or "▪",
            "notes": self.query_one("#f-notes", TextArea).text.strip(),
            "is_favorite": 1 if self.query_one("#sw-favorite", Switch).value else 0,
            "is_authorized": 1 if self.query_one("#sw-authorized", Switch).value else 0,
            "is_archived": 1 if self.query_one("#sw-archived", Switch).value else 0,
        }
        self.dismiss(changes)


class EditSettingModal(BaseModal):
    """Edit one application setting."""

    card_width = 72

    def __init__(self, key: str, meta: dict, value: Any) -> None:
        super().__init__()
        self.key = key
        self.meta = meta
        self.value = value
        self.title_text = meta.get("label", key)
        self.subtitle_text = f"{key} · {meta.get('group', 'General')}"

    def body(self) -> ComposeResult:
        """Render the appropriate editor for the setting type."""
        kind = self.meta.get("type", "str")
        hint = self.meta.get("help", "")
        placeholder = str(self.meta.get("placeholder") or "")
        if kind == "bool":
            yield SwitchRow("Enabled", Switch(value=bool(self.value), id="set-bool"), hint)
        elif kind == "choice":
            options = [(str(option).replace("-", " ").title(), str(option)) for option in self.meta.get("options", [])]
            yield FormRow(
                "Value",
                Select(options=options, value=str(self.value), allow_blank=False, id="set-choice"),
                hint,
            )
        elif kind == "int":
            yield FormRow(
                "Value",
                Input(value=str(self.value), placeholder=placeholder, id="set-int", type="integer"),
                hint,
            )
        elif kind == "secret":
            yield FormRow(
                "Value",
                Input(value=str(self.value), placeholder=placeholder, password=True, id="set-secret"),
                hint,
            )
        else:
            yield FormRow(
                "Value",
                Input(value=str(self.value), placeholder=placeholder, id="set-str"),
                hint,
            )

    def save(self) -> None:
        """Validate and return the new value."""
        kind = self.meta.get("type", "str")
        if kind == "bool":
            value: Any = self.query_one("#set-bool", Switch).value
        elif kind == "choice":
            value = self.query_one("#set-choice", Select).value
        elif kind == "int":
            raw = self.query_one("#set-int", Input).value.strip()
            try:
                value = int(raw)
            except ValueError:
                self.warn("Enter a whole number")
                return
            low, high = self.meta.get("min"), self.meta.get("max")
            if low is not None and value < low:
                self.warn(f"Minimum is {low}")
                return
            if high is not None and value > high:
                self.warn(f"Maximum is {high}")
                return
        elif kind == "secret":
            value = self.query_one("#set-secret", Input).value
        else:
            value = self.query_one("#set-str", Input).value.strip()
        self.dismiss({"key": self.key, "value": value})


class ScheduleModal(BaseModal):
    """Create or edit a time-window schedule."""

    card_width = 76

    def __init__(
        self,
        engine: Engine,
        schedule: dict | None = None,
        network_id: int | None = None,
        device_id: int | None = None,
    ) -> None:
        super().__init__()
        self.engine = engine
        self.schedule = schedule or {}
        self.network_id = network_id
        self.device_id = device_id
        editing = bool(schedule)
        self.title_text = f"Edit schedule · {self.schedule.get('name')}" if editing else "New schedule"
        self.subtitle_text = "Block, unblock, pause or notify on a recurring window."
        self.save_label = "Save" if editing else "Create"

    def body(self) -> ComposeResult:
        """Render the schedule fields."""
        sched = self.schedule
        yield FormRow(
            "Name",
            Input(value=str(sched.get("name") or ""), placeholder="e.g. Kids bedtime", id="sched-name"),
        )
        action = str(sched.get("action") or "pause")
        yield FormRow(
            "Action",
            Select(
                options=[(item.replace("-", " ").title(), item) for item in SCHEDULE_ACTIONS],
                value=action if action in SCHEDULE_ACTIONS else "pause",
                allow_blank=False,
                id="sched-action",
            ),
            "pause/block = firewall rule on this computer until the window ends, notify = alert only.",
        )
        yield FormRow("Start time", Input(value=str(sched.get("start_time") or "22:00"), placeholder="HH:MM", id="sched-start"))
        yield FormRow("End time", Input(value=str(sched.get("end_time") or "07:00"), placeholder="HH:MM", id="sched-end"))

        devices = self.engine.list_devices(network_id=self.network_id, status="all")
        options: list[tuple[str, str]] = [("All devices on this network", "0")]
        options.extend(
            (f"{row.get('name') or row.get('mac')}  ·  {row.get('ip') or '—'}", str(row["id"]))
            for row in devices
        )
        target = self.device_id if self.device_id else int(sched.get("device_id") or 0)
        valid_targets = {value for _, value in options}
        target_value = str(target) if str(target) in valid_targets else "0"
        yield FormRow(
            "Target",
            Select(options=options, value=target_value, allow_blank=False, id="sched-target"),
        )
        yield SwitchRow(
            "Enabled",
            Switch(value=bool(sched.get("enabled", True)), id="sched-enabled"),
            "Disabled schedules stay saved but do nothing.",
        )

        yield Label("Days", classes="section-label")
        selected_days = {
            part.strip().lower()[:3]
            for part in str(sched.get("days") or "mon,tue,wed,thu,fri,sat,sun").split(",")
            if part.strip()
        }
        selected_days = selected_days or set(DAY_ORDER)
        for day in DAY_ORDER:
            yield SwitchRow(
                DAY_LABELS[day],
                Switch(value=day in selected_days, id=f"day-{day}"),
            )

    def save(self) -> None:
        """Validate and return the schedule payload."""
        name = self.query_one("#sched-name", Input).value.strip()
        if not name:
            self.warn("Schedule name is required")
            return
        start = self.query_one("#sched-start", Input).value.strip()
        end = self.query_one("#sched-end", Input).value.strip()
        for label, value in (("Start", start), ("End", end)):
            parts = value.split(":")
            if len(parts) != 2 or not all(part.isdigit() for part in parts):
                self.warn(f"{label} time must use HH:MM")
                return
            hour, minute = int(parts[0]), int(parts[1])
            if not (0 <= hour <= 23 and 0 <= minute <= 59):
                self.warn(f"{label} time is out of range")
                return
        if start == end:
            self.warn("Start and end time must differ")
            return
        days = [day for day in DAY_ORDER if self.query_one(f"#day-{day}", Switch).value]
        if not days:
            self.warn("Pick at least one day")
            return
        target = self.query_one("#sched-target", Select).value
        try:
            target_id = int(target or 0)
        except (TypeError, ValueError):
            target_id = 0
        self.dismiss(
            {
                "name": name,
                "action": str(self.query_one("#sched-action", Select).value or "pause"),
                "start_time": start,
                "end_time": end,
                "days": ",".join(days),
                "device_id": target_id,
                "enabled": bool(self.query_one("#sched-enabled", Switch).value),
            }
        )


class PersonModal(BaseModal):
    """Add a person for presence and ownership tracking."""

    card_width = 64
    title_text = "Add person"
    subtitle_text = "Track presence time and assign devices to people."
    save_label = "Add"

    def body(self) -> ComposeResult:
        """Render person fields."""
        yield FormRow("Name", Input(placeholder="e.g. Maya", id="person-name"))
        yield FormRow("Role", Input(value="Resident", placeholder="Resident, Family, Guest…", id="person-role"))
        yield FormRow("Colour", Input(placeholder="#7aa2f7 (optional)", id="person-color"))

    def save(self) -> None:
        """Validate and return the person payload."""
        name = self.query_one("#person-name", Input).value.strip()
        if not name:
            self.warn("Name is required")
            return
        self.dismiss(
            {
                "name": name,
                "role": self.query_one("#person-role", Input).value.strip() or "Resident",
                "color": self.query_one("#person-color", Input).value.strip(),
            }
        )


class NetworkModal(BaseModal):
    """Add or edit a network/workspace."""

    card_width = 76

    def __init__(self, network: dict | None = None) -> None:
        super().__init__()
        self.network = network or {}
        editing = bool(network)
        self.title_text = f"Edit network · {self.network.get('name')}" if editing else "Add network"
        self.subtitle_text = "Networks act as workspaces with their own devices and reports."
        self.save_label = "Save" if editing else "Create"

    def body(self) -> ComposeResult:
        """Render network fields."""
        net = self.network
        yield FormRow("Name", Input(value=str(net.get("name") or ""), placeholder="Home network", id="net-name"))
        yield FormRow("CIDR", Input(value=str(net.get("cidr") or ""), placeholder="192.168.1.0/24", id="net-cidr"))
        yield FormRow("Gateway", Input(value=str(net.get("gateway") or ""), placeholder="192.168.1.1", id="net-gateway"))
        yield FormRow("Interface", Input(value=str(net.get("iface") or ""), placeholder="wlan0 / en0 / Wi-Fi", id="net-iface"))
        yield FormRow("SSID", Input(value=str(net.get("ssid") or ""), placeholder="Wi-Fi name", id="net-ssid"))
        yield FormRow("Icon", Input(value=str(net.get("icon") or "⌂"), id="net-icon"))
        yield FormRow("Workspace", Input(value=str(net.get("workspace") or "Personal"), placeholder="Personal, Work, Family…", id="net-workspace"))
        yield FormRow(
            "Role",
            Select(
                options=[(role, role) for role in MEMBER_ROLES],
                value=str(net.get("role") or "Owner") if str(net.get("role") or "Owner") in MEMBER_ROLES else "Owner",
                allow_blank=False,
                id="net-role",
            ),
        )
        yield SwitchRow(
            "Active workspace",
            Switch(value=bool(net.get("is_active", False)), id="net-active"),
            "The active network is shown by default across the app.",
        )
        yield SwitchRow(
            "Monitored",
            Switch(value=bool(net.get("is_monitored", True)), id="net-monitored"),
            "Include this network in periodic scans and outage probes.",
        )

    def save(self) -> None:
        """Validate and return the network payload."""
        from ..scanner import valid_network

        name = self.query_one("#net-name", Input).value.strip()
        if not name:
            self.warn("Network name is required")
            return
        cidr = self.query_one("#net-cidr", Input).value.strip()
        if cidr and not valid_network(cidr):
            self.warn("CIDR must look like 192.168.1.0/24")
            return
        gateway = self.query_one("#net-gateway", Input).value.strip()
        if gateway and not is_ip(gateway):
            self.warn("Gateway must be an IP address")
            return
        self.dismiss(
            {
                "name": name,
                "cidr": cidr,
                "gateway": gateway,
                "iface": self.query_one("#net-iface", Input).value.strip(),
                "ssid": self.query_one("#net-ssid", Input).value.strip(),
                "icon": self.query_one("#net-icon", Input).value.strip() or "⌂",
                "workspace": self.query_one("#net-workspace", Input).value.strip() or "Personal",
                "role": str(self.query_one("#net-role", Select).value or "Owner"),
                "is_active": 1 if self.query_one("#net-active", Switch).value else 0,
                "is_monitored": 1 if self.query_one("#net-monitored", Switch).value else 0,
            }
        )


class MemberModal(BaseModal):
    """Add a workspace member or change an existing member's role."""

    card_width = 64

    def __init__(self, member: dict | None = None) -> None:
        super().__init__()
        self.member = member or {}
        self.editing = bool(member)
        if self.editing:
            self.title_text = f"Edit member · {self.member.get('name')}"
            self.subtitle_text = "Change this member's workspace role."
            self.save_label = "Save"
        else:
            self.title_text = "Add member"
            self.subtitle_text = "Invite a collaborator to this local workspace."
            self.save_label = "Add"

    def body(self) -> ComposeResult:
        """Render member fields."""
        member = self.member
        if self.editing:
            yield FormRow("Name", Input(value=str(member.get("name") or ""), disabled=True, id="mem-name"))
            yield FormRow("Email", Input(value=str(member.get("email") or ""), disabled=True, id="mem-email"))
        else:
            yield FormRow("Name", Input(placeholder="e.g. Sam", id="mem-name"))
            yield FormRow("Email", Input(placeholder="sam@example.com (optional)", id="mem-email"))
        current_role = str(member.get("role") or "Member")
        options = [(role, role) for role in MEMBER_ROLES]
        if current_role not in MEMBER_ROLES:
            options.append((current_role, current_role))
        yield FormRow(
            "Role",
            Select(
                options=options,
                value=current_role if current_role in MEMBER_ROLES else "Member",
                allow_blank=False,
                id="mem-role",
            ),
            "Owners can manage networks, members and settings.",
        )

    def save(self) -> None:
        """Validate and return the member payload."""
        role = str(self.query_one("#mem-role", Select).value or "Member")
        if self.editing:
            self.dismiss({"edit": True, "id": int(self.member["id"]), "role": role})
            return
        name = self.query_one("#mem-name", Input).value.strip()
        email = self.query_one("#mem-email", Input).value.strip()
        if not name:
            self.warn("Member name is required")
            return
        if email and ("@" not in email or " " in email):
            self.warn("Enter a valid email address or leave it blank")
            return
        self.dismiss({"edit": False, "name": name, "email": email, "role": role})
