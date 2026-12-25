"""CRT and Omarchy terminal palettes for FingTUI.

``crt-amber`` is the default. Views are written with the Tokyo Night colours;
``PaletteFilter`` repaints those with the active theme when lines are drawn.
"""

from __future__ import annotations

from functools import lru_cache

from rich.color import Color as RichColor
from rich.segment import Segment
from rich.style import Style
from textual.color import Color
from textual.filter import LineFilter
from textual.theme import Theme


def _theme(
    name: str,
    primary: str,
    secondary: str,
    accent: str,
    success: str,
    warning: str,
    error: str,
    fg: str,
    bg: str,
    surface: str,
    panel: str,
    boost: str,
) -> Theme:
    """Build a Textual theme from the small FingTUI palette contract."""
    muted = Color.parse(bg).blend(Color.parse(fg), 0.6).hex
    return Theme(
        name=name,
        primary=primary,
        secondary=secondary,
        accent=accent,
        success=success,
        warning=warning,
        error=error,
        foreground=fg,
        background=bg,
        surface=surface,
        panel=panel,
        boost=boost,
        dark=True,
        luminosity_spread=0.10,
        # Textual would make these neutral grey, which breaks a phosphor screen.
        variables={"text-muted": muted, "text-disabled": muted},
    )


THEMES: dict[str, Theme] = {
    "crt-amber": _theme(
        "crt-amber", "#ffb000", "#d98c1a", "#ffd580", "#ffc845", "#ff8c1a",
        "#ff5533", "#ffb84d", "#0c0700", "#0c0700", "#120b00", "#2b1b00",
    ),
    "crt-green": _theme(
        "crt-green", "#33ff66", "#1fc45a", "#a6ffbf", "#33ff66", "#d4ff4d",
        "#ff6b4a", "#66e58c", "#010a04", "#010a04", "#021006", "#07290f",
    ),
    "tokyo-night": _theme(
        "tokyo-night", "#7aa2f7", "#bb9af7", "#7dcfff", "#9ece6a", "#e0af68",
        "#f7768e", "#c0caf5", "#1a1b26", "#16161e", "#1f2335", "#292e42",
    ),
    "matte-black": _theme(
        "matte-black", "#e6e6e6", "#b0b0b0", "#ffffff", "#9fdf9f", "#ffd787",
        "#ff6b6b", "#e4e4e4", "#0b0b0b", "#121212", "#0f0f0f", "#1d1d1d",
    ),
    "gruvbox": _theme(
        "gruvbox", "#fabd2f", "#d3869b", "#83a598", "#b8bb26", "#fe8019",
        "#fb4934", "#ebdbb2", "#1d2021", "#282828", "#1b1b1b", "#3c3836",
    ),
    "catppuccin": _theme(
        "catppuccin", "#cba6f7", "#f5c2e7", "#89dceb", "#a6e3a1", "#f9e2af",
        "#f38ba8", "#cdd6f4", "#11111b", "#1e1e2e", "#181825", "#313244",
    ),
    "nord": _theme(
        "nord", "#88c0d0", "#b48ead", "#8fbcbb", "#a3be8c", "#ebcb8b",
        "#bf616a", "#eceff4", "#242933", "#2e3440", "#272c36", "#3b4252",
    ),
    "everforest": _theme(
        "everforest", "#a7c080", "#d699b6", "#7fbbb3", "#a7c080", "#dbbc7f",
        "#e67e80", "#d3c6aa", "#1e2326", "#272e33", "#22272b", "#343f44",
    ),
    "kanagawa": _theme(
        "kanagawa", "#7e9cd8", "#957fb8", "#7fb4ca", "#98bb6c", "#e6c384",
        "#c34043", "#dcd7ba", "#1f1f28", "#2a2a37", "#16161d", "#363646",
    ),
    "rose-pine": _theme(
        "rose-pine", "#c4a7e7", "#ebbcba", "#9ccfd8", "#31748f", "#f6c177",
        "#eb6f92", "#e0def4", "#191724", "#1f1d2e", "#1a1826", "#26233a",
    ),
    "hackerman": _theme(
        "hackerman", "#00ff9c", "#00d4ff", "#7dffb2", "#00ff66", "#ffe066",
        "#ff3860", "#b8ffd9", "#020604", "#041008", "#030b05", "#0a2414",
    ),
    "afterglow": _theme(
        "afterglow", "#ffb86b", "#ff7a90", "#ffd166", "#8bd49c", "#ffd166",
        "#ff6b6b", "#ffe9d6", "#120b08", "#1d120d", "#160e0a", "#2b1a12",
    ),
}

THEME_ORDER = list(THEMES.keys())
DEFAULT_THEME = "crt-amber"

# Colours written in the views, and the theme colour each one stands for.
VIEW_COLORS = {
    "#7aa2f7": "primary",
    "#bb9af7": "secondary",
    "#7dcfff": "accent",
    "#9ece6a": "success",
    "#e0af68": "warning",
    "#f7768e": "error",
    "#c0caf5": "foreground",
    "#a9b1d6": "foreground",
    "#7f849c": "muted",
}


@lru_cache(maxsize=len(THEMES))
def _repaint_map(name: str) -> dict:
    """Map view colours to the colours of one theme."""
    theme = THEMES[name]
    muted = theme.variables["text-muted"]
    return {
        RichColor.parse(source).triplet: RichColor.parse(muted if role == "muted" else getattr(theme, role))
        for source, role in VIEW_COLORS.items()
    }


@lru_cache(maxsize=4096)
def _repaint(style: Style, name: str) -> Style:
    """Return the style with its view colours replaced."""
    colors = _repaint_map(name)
    fg = colors.get(style.color.triplet) if style.color else None
    bg = colors.get(style.bgcolor.triplet) if style.bgcolor else None
    return style + Style(color=fg, bgcolor=bg) if fg or bg else style


class PaletteFilter(LineFilter):
    """Repaint view colours, so a theme changes everything on screen."""

    theme = DEFAULT_THEME

    def apply(self, segments: list[Segment], background: Color) -> list[Segment]:
        """Repaint one rendered line."""
        return [
            Segment(text, _repaint(style, self.theme) if style else style, control)
            for text, style, control in segments
        ]


__all__ = ["DEFAULT_THEME", "PaletteFilter", "THEMES", "THEME_ORDER"]
