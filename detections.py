"""Detection rules. Each alert is mapped to a MITRE ATT&CK technique."""
import ipaddress
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Optional

from .models import Alert, Config, Event, SEVERITY_ORDER

PRIVILEGED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "backup operators", "remote desktop users", "account operators",
}
SUSPICIOUS_PATH_MARKERS = (
    "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\programdata\\",
    "powershell", "cmd.exe /c", "rundll32", "mshta", "wscript", "cscript",
)
SYSTEM_ACCOUNTS = {"system", "anonymous logon", "local service", "network service", "-"}
INTERACTIVE_LOGON_TYPES = {"2", "10", "11"}  # console, RDP, cached


# ----------------------------------------------------------------- helpers
def is_system_account(name: str) -> bool:
    n = (name or "").strip().lower()
    return n in SYSTEM_ACCOUNTS or n.endswith("$") or n.startswith(("dwm-", "umfd-"))


def source_of(e: Event) -> str:
    """Best identifier for where a logon attempt came from."""
    ip = e.data.get("IpAddress", "").strip()
    if ip and ip not in ("-", "::1", "127.0.0.1"):
        return ip
    wk = e.data.get("WorkstationName", "").strip()
    return wk if wk and wk != "-" else "local"


INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
)]


def is_public_ip(value: str) -> bool:
    """True for any address outside private/loopback/link-local ranges."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False  # hostnames etc. are not treated as public IPs
    return not any(ip in net for net in INTERNAL_NETWORKS if net.version == ip.version)


def _prune(dq: Deque, cutoff: datetime, time_of=lambda x: x) -> None:
    while dq and time_of(dq[0]) < cutoff:
        dq.popleft()


def _is_business_hours(e: Event, cfg: Config) -> bool:
    local = e.time + timedelta(hours=cfg.utc_offset)
    return local.weekday() < 5 and cfg.work_start <= local.hour < cfg.work_end


def _alert(e: Event, rule: str, severity: str, summary: str, mitre: str, **details) -> Alert:
    return Alert(rule, severity, e.time, e.computer, summary, mitre, details)


# ------------------------------------------------------------------ engine
def analyze(events: List[Event], cfg: Optional[Config] = None) -> List[Alert]:
    cfg = cfg or Config()
    window = timedelta(minutes=cfg.window_minutes)
    alerts: List[Alert] = []
    fails_by_src: Dict[str, Deque] = defaultdict(deque)   # src  -> (time, user)
    fails_by_user: Dict[str, Deque] = defaultdict(deque)  # user -> time

    for e in sorted(events, key=lambda ev: ev.time):
        eid, d = e.event_id, e.data

        # --- 4625: failed logon -> brute force / password spray
        if eid == 4625:
            user, src = d.get("TargetUserName", "?"), source_of(e)
            dq = fails_by_src[src]
            dq.append((e.time, user))
            _prune(dq, e.time - window, lambda x: x[0])
            fails_by_user[user].append(e.time)
            _prune(fails_by_user[user], e.time - window)
            users = {u for _, u in dq}
            if len(users) >= cfg.spray_users:
                alerts.append(_alert(
                    e, "PASSWORD_SPRAY", "HIGH",
                    f"{len(dq)} failed logons against {len(users)} different accounts from {src}",
                    "T1110.003", source=src, accounts=sorted(users), failures=len(dq)))
                dq.clear()
            elif len(dq) >= cfg.fail_threshold:
                alerts.append(_alert(
                    e, "BRUTE_FORCE", "HIGH",
                    f"{len(dq)} failed logons from {src} within {cfg.window_minutes} min "
                    f"(account: {user})",
                    "T1110", source=src, account=user, failures=len(dq)))
                dq.clear()

        # --- 4624: successful logon
        elif eid == 4624:
            user, ltype, src = d.get("TargetUserName", "?"), d.get("LogonType", ""), source_of(e)
            if is_system_account(user):
                continue
            recent = fails_by_user.get(user)
            if recent is not None:
                _prune(recent, e.time - window)
                if len(recent) >= cfg.fail_threshold:
                    alerts.append(_alert(
                        e, "SUCCESS_AFTER_FAILURES", "CRITICAL",
                        f"'{user}' logged on from {src} right after {len(recent)} failed attempts "
                        "- possible compromised account",
                        "T1078", account=user, source=src, prior_failures=len(recent)))
                    recent.clear()
            if ltype == "10" and is_public_ip(src):
                alerts.append(_alert(
                    e, "RDP_FROM_PUBLIC_IP", "HIGH",
                    f"Remote Desktop logon for '{user}' from public IP {src}",
                    "T1021.001", account=user, source=src))
            if ltype in INTERACTIVE_LOGON_TYPES and not _is_business_hours(e, cfg):
                alerts.append(_alert(
                    e, "OFF_HOURS_LOGON", "MEDIUM",
                    f"Interactive logon (type {ltype}) for '{user}' outside business hours",
                    "T1078", account=user, source=src, logon_type=ltype))

        # --- 4740: lockout
        elif eid == 4740:
            user = d.get("TargetUserName", "?")
            alerts.append(_alert(
                e, "ACCOUNT_LOCKOUT", "MEDIUM", f"Account '{user}' was locked out",
                "T1110", account=user, caller=d.get("TargetDomainName", "")))

        # --- 4720: new user
        elif eid == 4720:
            new, by = d.get("TargetUserName", "?"), d.get("SubjectUserName", "?")
            alerts.append(_alert(
                e, "NEW_USER_ACCOUNT", "MEDIUM", f"User '{new}' was created by '{by}'",
                "T1136.001", new_account=new, created_by=by))

        # --- 4728 / 4732 / 4756: group membership change
        elif eid in (4728, 4732, 4756):
            group = d.get("TargetUserName", "")
            if group.lower() in PRIVILEGED_GROUPS:
                member = d.get("MemberName") or d.get("MemberSid") or "?"
                by = d.get("SubjectUserName", "?")
                alerts.append(_alert(
                    e, "PRIVILEGED_GROUP_CHANGE", "HIGH",
                    f"'{member}' added to '{group}' by '{by}'",
                    "T1098", group=group, member=member, changed_by=by))

        # --- 1102 / 104: audit log cleared
        elif eid in (1102, 104):
            by = d.get("SubjectUserName", "?")
            log = d.get("Channel") or "Security"
            alerts.append(_alert(
                e, "AUDIT_LOG_CLEARED", "HIGH", f"The {log} log was cleared by '{by}'",
                "T1070.001", cleared_by=by, log=log))

        # --- 7045 / 4697: new service
        elif eid in (7045, 4697):
            name = d.get("ServiceName", "?")
            path = d.get("ImagePath") or d.get("ServiceFileName") or ""
            suspicious = any(m in path.lower() for m in SUSPICIOUS_PATH_MARKERS)
            alerts.append(_alert(
                e, "NEW_SERVICE", "HIGH" if suspicious else "MEDIUM",
                f"Service '{name}' installed" + (" from a suspicious path" if suspicious else ""),
                "T1543.003", service=name, path=path))

        # --- 4698: scheduled task
        elif eid == 4698:
            task, by = d.get("TaskName", "?"), d.get("SubjectUserName", "?")
            alerts.append(_alert(
                e, "SCHEDULED_TASK_CREATED", "MEDIUM",
                f"Scheduled task '{task}' created by '{by}'",
                "T1053.005", task=task, created_by=by))

    return sorted(alerts, key=lambda a: (a.time, SEVERITY_ORDER.get(a.severity, 9)))
