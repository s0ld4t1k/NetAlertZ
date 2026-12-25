"""Command line entry point for FingTUI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import APP_NAME, home
from .demo import seed_demo
from .engine import Engine

PROG = "netalertz"


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            f"{APP_NAME} — a Fing-style network discovery, monitoring, security "
            "and diagnostics TUI for the terminal."
        ),
        epilog=(
            "Data lives in ~/.fingtu unless FINGTUI_HOME (or NETALERTZ_HOME) is set. "
            "Keys: 1-0 views · s scan · r refresh · F2 theme · ? help · Ctrl+Q quit."
        ),
    )
    parser.add_argument("--db", metavar="PATH", help="use a specific SQLite database file")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="seed a realistic demo network when the database is empty",
    )
    parser.add_argument(
        "--reset-demo",
        action="store_true",
        help="wipe the database and reload the demo dataset (destructive)",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="run a discovery scan immediately after launch",
    )
    parser.add_argument(
        "--no-scan",
        action="store_true",
        help="disable all automatic and scheduled scanning for this session",
    )
    parser.add_argument(
        "--interval",
        type=int,
        metavar="SECONDS",
        help="override the scheduled scan interval (minimum 15 seconds)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, prepare the database and start the TUI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    database = Path(args.db).expanduser() if args.db else None

    if args.demo or args.reset_demo:
        try:
            with Engine(database) as engine:
                seeded = seed_demo(engine, force=bool(args.reset_demo))
        except Exception as exc:
            print(f"{APP_NAME}: could not prepare the demo database: {exc}", file=sys.stderr)
            return 1
        if seeded:
            print(f"{APP_NAME} demo dataset loaded · {home()}")
        elif not args.reset_demo:
            print(f"{APP_NAME} · database already has devices, demo seed skipped")

    allow_scan = not args.no_scan
    if args.demo and not args.scan and not args.reset_demo:
        # A demo should stay a demo: no surprise traffic on first launch.
        allow_scan = False
    if args.no_scan and args.scan:
        print(f"{APP_NAME}: --scan ignored because --no-scan was also given", file=sys.stderr)
        allow_scan = False

    try:
        from .tui.app import FingTUIApp
    except Exception as exc:  # textual missing or broken install
        print(
            f"{APP_NAME}: cannot load the TUI ({exc}). "
            "Install dependencies with: python3 -m pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 1

    try:
        app = FingTUIApp(
            database,
            allow_scan=allow_scan,
            interval=args.interval,
            scan_on_start=True if args.scan and allow_scan else None,
            demo=bool(args.demo or args.reset_demo),
        )
        app.run()
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        # Textual raises when stdin/stdout is not a terminal; report cleanly.
        message = str(exc) or exc.__class__.__name__
        print(
            f"{APP_NAME}: could not start the interactive TUI ({message}). "
            "Run it from a real terminal (or over SSH with a TTY).",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
