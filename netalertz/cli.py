"""Command line entry point for FingTUI."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import __version__
from .config import APP_NAME, db_path, demo_db_path, legacy_db_path, log_path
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
        help="open a realistic demo network, kept in its own database",
    )
    parser.add_argument(
        "--reset-demo",
        action="store_true",
        help="wipe the demo database (or the --db one) and reload the demo dataset",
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
        "--headless",
        action="store_true",
        help="monitor in the background without the TUI until stopped",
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


def setup_logging() -> None:
    """Write a rotating log next to the database."""
    handler = RotatingFileHandler(log_path(), maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    log_path().chmod(0o600)
    logger = logging.getLogger("netalertz")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def run_headless(database: Path | None, interval: int | None) -> int:
    """Run the scheduler (and the API when enabled) until SIGINT/SIGTERM."""
    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())
    with Engine(database) as engine:
        if interval is not None:
            engine.settings.session["scan_interval"] = max(15, interval)
        if not engine.start_scheduler():
            print(f"{APP_NAME}: another instance is already monitoring this database", file=sys.stderr)
            return 1
        if engine.settings.get_bool("api_enabled"):
            print(engine.start_api()[1], flush=True)
        print(f"{APP_NAME} monitoring · {engine.db.path} · Ctrl+C stops", flush=True)
        stop.wait()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, prepare the database and start the TUI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    demo = args.demo or args.reset_demo
    if args.db:
        database = Path(args.db).expanduser()
    else:
        database = demo_db_path() if demo else db_path()
    setup_logging()

    if not args.db and not demo and not database.exists() and legacy_db_path().exists():
        with Engine(database) as engine:
            try:
                count = engine.import_legacy(legacy_db_path())
                print(f"{APP_NAME}: imported {count} device(s) from {legacy_db_path()}")
            except Exception as exc:
                logging.getLogger(__name__).exception("legacy import failed")
                print(f"{APP_NAME}: could not import {legacy_db_path()}: {exc}", file=sys.stderr)

    if demo:
        try:
            with Engine(database) as engine:
                seeded = seed_demo(engine, force=bool(args.reset_demo))
        except Exception as exc:
            print(f"{APP_NAME}: could not prepare the demo database: {exc}", file=sys.stderr)
            return 1
        if seeded:
            print(f"{APP_NAME} demo dataset loaded · {database}")
        elif not args.reset_demo:
            print(f"{APP_NAME} · database already has devices, demo seed skipped")

    if args.headless:
        return run_headless(database, args.interval)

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
            demo=bool(demo),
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
