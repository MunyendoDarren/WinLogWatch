"""Data models shared across WinLogWatch."""
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Event:
    """One Windows event log record, reduced to the fields we need."""
    event_id: int
    time: datetime              # timezone-aware, UTC
    computer: str
    channel: str
    data: Dict[str, str] = field(default_factory=dict)


@dataclass
class Alert:
    """A detection produced by the rules engine."""
    rule: str
    severity: str               # CRITICAL / HIGH / MEDIUM / LOW
    time: datetime
    host: str
    summary: str
    mitre: str                  # MITRE ATT&CK technique id
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["time"] = self.time.isoformat()
        return d


@dataclass
class Config:
    """Detection thresholds (all tunable from the command line)."""
    fail_threshold: int = 5       # failed logons from one source within the window
    window_minutes: int = 10      # sliding window length
    spray_users: int = 5          # distinct usernames from one source => password spray
    work_start: int = 7           # business hours start (local hour, inclusive)
    work_end: int = 19            # business hours end (local hour, exclusive)
    utc_offset: float = 0.0       # hours to add to UTC to get local time
