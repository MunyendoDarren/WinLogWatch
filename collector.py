"""Getting events in: parse exported XML, or query the live log with wevtutil (Windows)."""
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from .models import Event

# Events we care about, per channel (keeps live queries fast and focused).
CHANNEL_IDS = {
    "Security": [4624, 4625, 4720, 4728, 4732, 4740, 4756, 4697, 4698, 1102],
    "System": [7045, 104],
}


class CollectorError(Exception):
    """Raised when events cannot be collected or parsed."""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_time(text: str) -> datetime:
    """Parse Windows SystemTime like 2026-11-04T08:15:30.123456700Z (UTC)."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?$", text.strip())
    if not m:
        raise ValueError(f"unrecognised timestamp: {text!r}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    micro = int((m.group(2) or "0")[:6].ljust(6, "0"))
    return (base + timedelta(microseconds=micro)).replace(tzinfo=timezone.utc)


def _parse_one(el: ET.Element) -> Optional[Event]:
    event_id, when, computer, channel = None, None, "", ""
    data = {}
    for child in el:
        name = _local(child.tag)
        if name == "System":
            for s in child:
                sn = _local(s.tag)
                if sn == "EventID" and s.text:
                    event_id = int(s.text.strip())
                elif sn == "TimeCreated":
                    stamp = s.get("SystemTime")
                    when = parse_time(stamp) if stamp else None
                elif sn == "Computer":
                    computer = (s.text or "").strip()
                elif sn == "Channel":
                    channel = (s.text or "").strip()
        elif name == "EventData":
            for d in child:
                key = d.get("Name")
                if _local(d.tag) == "Data" and key:
                    data[key] = (d.text or "").strip()
        elif name == "UserData":  # e.g. 1102 and 104 store fields here
            for sub in child.iter():
                if sub is not child and len(sub) == 0 and sub.text:
                    data[_local(sub.tag)] = sub.text.strip()
    if event_id is None or when is None:
        return None
    return Event(event_id, when, computer, channel, data)


def parse_events(text: str) -> List[Event]:
    """Parse one or more <Event> XML records (wevtutil / Get-WinEvent .ToXml() output)."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(f"<Events>{text}</Events>")
    except ET.ParseError as exc:
        raise CollectorError(f"could not parse XML: {exc}") from exc
    events = []
    for el in root.iter():
        if _local(el.tag) == "Event":
            ev = _parse_one(el)
            if ev:
                events.append(ev)
    return events


def read_file(path: str) -> List[Event]:
    """Load events from an XML export. Handles UTF-8 and UTF-16 (PowerShell '>' output)."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise CollectorError(f"cannot read {path}: {exc}") from exc
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return parse_events(text)


def build_query(ids: List[int], hours: float) -> str:
    cond = " or ".join(f"EventID={i}" for i in ids)
    millis = int(hours * 3600 * 1000)
    return f"*[System[({cond}) and TimeCreated[timediff(@SystemTime) <= {millis}]]]"


def collect_live(hours: float = 24, max_events: int = 20000) -> List[Event]:
    """Query the local Windows Event Log with wevtutil. Needs an Administrator terminal."""
    if os.name != "nt":
        raise CollectorError("--live only works on Windows. Use --file or --demo instead.")
    events: List[Event] = []
    for channel, ids in CHANNEL_IDS.items():
        cmd = [
            "wevtutil", "qe", channel,
            f"/q:{build_query(ids, hours)}",
            "/f:xml", f"/c:{max_events}", "/rd:true",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace")
        except FileNotFoundError as exc:
            raise CollectorError("wevtutil not found on this system") from exc
        if proc.returncode != 0:
            raise CollectorError(
                f"wevtutil failed for the {channel} log: {proc.stderr.strip()} "
                "(open the terminal as Administrator to read the Security log)"
            )
        events.extend(parse_events(proc.stdout))
    return events
