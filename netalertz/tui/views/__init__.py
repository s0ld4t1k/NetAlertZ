"""Content views mounted inside the application shell."""

from __future__ import annotations

from .base import BaseView
from .control import ControlView
from .dashboard import DashboardView
from .devices import DevicesView
from .help import HelpView
from .networks import NetworksView
from .people import PeopleView
from .reports import ReportsView
from .security import SecurityView
from .settings import SettingsView
from .timeline import TimelineView
from .tools import ToolsView

VIEW_CLASSES = [
    DashboardView,
    DevicesView,
    TimelineView,
    PeopleView,
    SecurityView,
    ToolsView,
    ControlView,
    ReportsView,
    NetworksView,
    SettingsView,
    HelpView,
]

__all__ = ["BaseView", "VIEW_CLASSES"]
