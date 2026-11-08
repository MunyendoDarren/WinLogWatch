"""Command-line interface."""
import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .collector import CollectorError, collect_live, read_file
from .demo import build_demo_events, events_to_xml
from .detections import analyze
from .models import Config
from .report import compute_stats, print_console, write_html, write_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="winlogwatch",
        description="Detect suspicious activity in Windows Security event logs.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--live", action="store_true",
                     help="read the local Windows event log (run as Administrator)")
    src.add_argument("--file", metavar="XML", help="analyze an exported XML events file")
    src.add_argument("--demo", action="store_true", help="analyze a built-in attack scenario")
    p.add_argument("--write-demo", metavar="XML", help="write the demo events to an XML file and exit")
    p.add_argument("--hours", type=float, default=24, help="look-back window for --live (default 24)")
    p.add_argument("--fail-threshold", type=int, default=5, help="failed logons to trigger (default 5)")
    p.add_argument("--window", type=int, default=10, help="sliding window in minutes (default 10)")
    p.add_argument("--spray-users", type=int, default=5, help="distinct accounts for password spray (default 5)")
    p.add_argument("--work-start", type=int, default=7, help="business hours start, local (default 7)")
    p.add_argument("--work-end", type=int, default=19, help="business hours end, local (default 19)")
    p.add_argument("--utc-offset", type=float, default=0.0, help="hours from UTC to local time (e.g. 3)")
    p.add_argument("--json", metavar="PATH", help="write a JSON report")
    p.add_argument("--html", metavar="PATH", help="write an HTML report")
    p.add_argument("--no-color", action="store_true", help="plain console output")
    p.add_argument("--exit-zero", action="store_true", help="always exit 0")
    p.add_argument("--version", action="version", version=f"winlogwatch {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.write_demo:
        with open(args.write_demo, "w", encoding="utf-8") as f:
            f.write(events_to_xml(build_demo_events()))
        print(f"Demo events written to {args.write_demo}")
        return 0
    if not (args.live or args.file or args.demo):
        parser.error("choose one source: --live, --file XML or --demo")

    cfg = Config(args.fail_threshold, args.window, args.spray_users,
                 args.work_start, args.work_end, args.utc_offset)
    try:
        if args.live:
            events = collect_live(args.hours)
        elif args.file:
            events = read_file(args.file)
        else:
            events = build_demo_events()
    except CollectorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    alerts = analyze(events, cfg)
    stats = compute_stats(events, alerts)

    color = sys.stdout.isatty() and not args.no_color
    if os.name == "nt":
        os.system("")  # enable ANSI colours on Windows terminals
    print_console(alerts, stats, color)
    if args.json:
        write_json(args.json, alerts, stats)
        print(f"\nJSON report: {args.json}")
    if args.html:
        write_html(args.html, alerts, stats)
        print(f"HTML report: {args.html}")

    serious = any(a.severity in ("CRITICAL", "HIGH") for a in alerts)
    return 1 if (serious and not args.exit_zero) else 0
