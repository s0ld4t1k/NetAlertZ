"""Omarchy-flavoured terminal palettes for FingTUI.

Every palette is dark, flat and high-contrast: no gradients, no glossy
chrome, just crisp terminal phosphor. ``tokyo-night`` is the default.
"""

from __future__ import annotations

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
    )


THEMES: dict[str, Theme] = {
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
DEFAULT_THEME = "tokyo-night"

__all__ = ["DEFAULT_THEME", "THEMES", "THEME_ORDER"]
