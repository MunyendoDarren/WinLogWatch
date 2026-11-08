"""Synthetic attack scenario for demos and tests. Uses reserved documentation IPs."""
from datetime import datetime, timedelta, timezone
from typing import Dict, List
from xml.sax.saxutils import escape

from .models import Event

HOST = "WIN-DEMO01"
BASE = datetime(2026, 11, 4, 9, 0, 0, tzinfo=timezone.utc)  # a Wednesday
USERDATA_IDS = {1102, 104}


def _channel(event_id: int) -> str:
    return "System" if event_id in (7045, 104) else "Security"


def make_event(event_id: int, when: datetime, **data: str) -> Event:
    return Event(event_id, when, HOST, _channel(event_id), {k: str(v) for k, v in data.items()})


def build_demo_events() -> List[Event]:
    ev: List[Event] = []
    t = BASE

    # Normal daytime activity
    ev.append(make_event(4624, t, TargetUserName="alice", LogonType="2", IpAddress="-"))
    ev.append(make_event(4624, t + timedelta(minutes=90), TargetUserName="carol", LogonType="3",
                         IpAddress="192.168.1.20"))

    # Brute force against 'administrator', then a successful logon
    t0 = BASE + timedelta(hours=2)
    for i in range(8):
        ev.append(make_event(4625, t0 + timedelta(seconds=10 * i), TargetUserName="administrator",
                             LogonType="3", IpAddress="203.0.113.50", WorkstationName="ATTACKER"))
    ev.append(make_event(4624, t0 + timedelta(seconds=100), TargetUserName="administrator",
                         LogonType="3", IpAddress="203.0.113.50"))

    # Password spray: one source, many usernames
    t1 = BASE + timedelta(hours=3)
    for i, user in enumerate(["alice", "bob", "carol", "dave", "erin", "frank"]):
        ev.append(make_event(4625, t1 + timedelta(seconds=15 * i), TargetUserName=user,
                             LogonType="3", IpAddress="198.51.100.23"))
    ev.append(make_event(4740, t1 + timedelta(minutes=2), TargetUserName="bob",
                         TargetDomainName="WIN-DEMO01"))

    # Overnight intrusion: RDP from the internet, new admin, persistence, cover tracks
    t2 = datetime(2026, 11, 5, 2, 14, 0, tzinfo=timezone.utc)
    ev.append(make_event(4624, t2, TargetUserName="bob", LogonType="10", IpAddress="203.0.113.77"))
    ev.append(make_event(4720, t2 + timedelta(minutes=6), TargetUserName="svc_backup2",
                         SubjectUserName="bob"))
    ev.append(make_event(4732, t2 + timedelta(minutes=7), TargetUserName="Administrators",
                         MemberName="svc_backup2", SubjectUserName="bob"))
    ev.append(make_event(7045, t2 + timedelta(minutes=11), ServiceName="WindowsUpdateHelper",
                         ImagePath=r"C:\Users\Public\update.exe"))
    ev.append(make_event(4698, t2 + timedelta(minutes=16), TaskName=r"\Updater",
                         SubjectUserName="bob"))
    ev.append(make_event(1102, t2 + timedelta(minutes=26), SubjectUserName="bob"))
    return ev


def events_to_xml(events: List[Event]) -> str:
    """Render events in the same shape as `wevtutil qe /f:xml` output."""
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"
    out = []
    for e in events:
        stamp = e.time.strftime("%Y-%m-%dT%H:%M:%S.%f") + "00Z"
        if e.event_id in USERDATA_IDS:
            fields = "".join(f"<{k}>{escape(v)}</{k}>" for k, v in e.data.items())
            body = f'<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">{fields}</LogFileCleared></UserData>'
        else:
            fields = "".join(f'<Data Name="{k}">{escape(v)}</Data>' for k, v in e.data.items())
            body = f"<EventData>{fields}</EventData>"
        out.append(
            f"<Event xmlns='{ns}'><System><EventID>{e.event_id}</EventID>"
            f"<TimeCreated SystemTime='{stamp}'/><Channel>{e.channel}</Channel>"
            f"<Computer>{escape(e.computer)}</Computer></System>{body}</Event>"
        )
    return "\n".join(out) + "\n"
