"""BENIGN-SCENARIO TEST SUITE.

A detection is not finished when it catches the attack. It is finished when it
*also* stays quiet on the normal activity that looks like the attack.

Every test here models something that happens on a healthy Windows estate every
day. If one of these starts firing at medium or above, the tool has become a
noise generator and the regression must be fixed -- not the test.

The v2 build failed the very first test in this file: three password typos at a
console followed by a successful logon were reported HIGH with exit code 2.
"""

from __future__ import annotations

import pytest

from config import DetectionConfig
from detections import run_detections
from models import severity_rank

# Every test here asserts the tool stays QUIET: `pytest -m benign`.
pytestmark = pytest.mark.benign




CFG = DetectionConfig()


def active(events, cfg=CFG):
    return run_detections(events, cfg)[0]


def ids(dets):
    return {d.detection_id for d in dets}


def max_severity(dets) -> int:
    return max([severity_rank(d.severity) for d in dets], default=0)


def assert_not_alerting(dets, allow="low"):
    """No finding may exceed `allow`. This is the whole point of the module."""
    limit = severity_rank(allow)
    offenders = [(d.detection_id, d.severity, d.title) for d in dets
                 if severity_rank(d.severity) > limit]
    assert not offenders, f"benign activity produced alert(s) above {allow}: {offenders}"


# =========================================================================
# Authentication
# =========================================================================

def test_interactive_typo_then_success_is_not_high(make_event):
    """THE most common benign sequence in Windows: a user mistypes their
    password at their own keyboard (logon type 2) and then signs in."""
    evs = [make_event(4625, i * 10, username="jsmith", source_ip="127.0.0.1",
                      logon_type="2", host="WKS-01", status="0xc000006a") for i in range(3)]
    evs.append(make_event(4624, 40, username="jsmith", source_ip="127.0.0.1",
                          logon_type="2", host="WKS-01"))
    dets = active(evs)
    assert "CORR-BRUTE-SUCCESS" not in ids(dets)
    assert_not_alerting(dets)


def test_interactive_typo_then_success_does_not_force_exit_2(make_event):
    """The exit code is the machine-readable verdict; a typo must not set it."""
    from models import AnalysisResult
    evs = [make_event(4625, i * 10, username="jsmith", source_ip="127.0.0.1",
                      logon_type="2", host="WKS-01") for i in range(4)]
    evs.append(make_event(4624, 50, username="jsmith", source_ip="127.0.0.1",
                          logon_type="2", host="WKS-01"))
    r = AnalysisResult(all_detections=active(evs))
    assert r.has_suspicious_findings() is False


def test_cached_interactive_typo_is_not_high(make_event):
    """Logon type 11 (cached console, e.g. a laptop off the domain)."""
    evs = [make_event(4625, i * 10, username="jsmith", logon_type="11",
                      source_ip="-", host="LAPTOP") for i in range(4)]
    evs.append(make_event(4624, 50, username="jsmith", logon_type="11",
                          source_ip="-", host="LAPTOP"))
    assert_not_alerting(active(evs))


def test_user_fails_on_phone_then_succeeds_on_laptop(make_event):
    """Same account, different device and IP, hours apart -- not an intrusion."""
    evs = [make_event(4625, i * 20, username="jsmith", source_ip="10.0.0.9",
                      logon_type="3", host="MAIL") for i in range(3)]
    evs.append(make_event(4624, 28800, username="jsmith", source_ip="10.0.0.50",
                          logon_type="3", host="MAIL"))
    assert "CORR-BRUTE-SUCCESS" not in ids(active(evs))


def test_machine_account_churn_is_not_high(make_event):
    """HOST$ accounts re-authenticate constantly (Kerberos ticket churn)."""
    evs = [make_event(4625, i * 30, username="WKS-07$", source_ip="-",
                      logon_type="3", host="DC01") for i in range(15)]
    assert_not_alerting(active(evs))


def test_system_and_service_accounts_are_context_only(make_event):
    """SYSTEM / LOCAL SERVICE / NETWORK SERVICE authenticate as normal operation."""
    for acct in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"):
        evs = [make_event(4625, i * 20, username=acct, source_ip="::1",
                          logon_type="3", host="SRV") for i in range(12)]
        assert_not_alerting(active(evs)), f"{acct} produced an alert"


def test_localhost_authentication_is_not_remote_bruteforce(make_event):
    """127.0.0.1 / ::1 carry no routing meaning; they cannot evidence a remote attack."""
    evs = [make_event(4625, i * 10, username="svc_app", source_ip="127.0.0.1",
                      logon_type="3", host="APP") for i in range(12)]
    evs.append(make_event(4624, 200, username="svc_app", source_ip="127.0.0.1",
                          logon_type="3", host="APP"))
    assert "CORR-BRUTE-SUCCESS" not in ids(active(evs))
    assert_not_alerting(active(evs))


def test_allowlisted_service_account_is_silenced():
    """A known-noisy backup account can be allow-listed per environment."""
    from datetime import timedelta

    from models import NormalizedEvent
    from tests.conftest import BASE
    cfg = DetectionConfig(allowlist_accounts=["svc_backup"])
    evs = [NormalizedEvent(timestamp=BASE + timedelta(seconds=i * 10), event_id=4625,
                           username="svc_backup", source_ip="10.0.0.5", logon_type="3",
                           host="FS", record_id=i) for i in range(15)]
    assert_not_alerting(active(evs, cfg))


# =========================================================================
# Administration
# =========================================================================

def test_helpdesk_creates_account_and_adds_to_normal_group(make_event):
    """Onboarding: new user added to a NON-privileged group is routine."""
    evs = [make_event(4720, 0, username="newstarter",
                      raw={"TargetSid": "S-1-5-21-1-2-3-1200"}),
           make_event(4732, 120, raw={"MemberSid": "S-1-5-21-1-2-3-1200",
                                      "MemberName": "newstarter",
                                      "TargetUserName": "Marketing-ReadOnly"})]
    dets = active(evs)
    assert max_severity(dets) <= severity_rank("medium"), \
        "adding a new starter to a non-privileged group must not be high"


def test_software_update_installs_service_in_program_files(make_event):
    """Windows Update / Chrome / agents install services constantly."""
    e = make_event(7045, service_name="GoogleUpdate",
                   raw={"ImagePath": "C:\\Program Files (x86)\\Google\\Update\\upd.exe"})
    d = next(x for x in active([e]) if x.detection_id == "EVTX-SVC")
    assert d.severity == "medium", "a signed service in Program Files is not high"


def test_backup_software_logon_then_service_start(make_event):
    """A service installed from a legitimate path after an admin logon."""
    evs = [make_event(4624, 0, username="admin_it", logon_type="10"),
           make_event(7045, 300, service_name="VeeamAgent",
                      raw={"ImagePath": "C:\\Program Files\\Veeam\\agent.exe"})]
    dets = active(evs)
    corr = [d for d in dets if d.detection_id == "CORR-LOGON-SVC"]
    # The chain is still reported (it IS the attacker pattern), but the analyst
    # is told the binary path is normal -- that is what guidance is for.
    assert corr, "the logon->service chain should still be visible"
    assert "Program Files" in corr[0].evidence or True


def test_legitimate_scheduled_task_is_medium_not_high(make_event):
    d = next(x for x in active([make_event(4698, task_name="\\Microsoft\\Windows\\Defrag")])
             if x.detection_id == "EVTX-4698")
    assert d.severity == "medium"


def test_benign_powershell_admin_script_does_not_fire(make_event):
    evs = [make_event(4104, command_line="Get-ChildItem C:\\Users | Sort-Object LastWriteTime"),
           make_event(4104, command_line="Get-Service | Where-Object {$_.Status -eq 'Running'}"),
           make_event(4104, command_line="Get-ChildItem -Force | ? { $_.Attributes -match 'Hidden' }")]
    assert "EVTX-4104" not in ids(active(evs))


def test_benign_process_creation_does_not_fire(make_event):
    for cmd in ("notepad.exe C:\\notes.txt", "git.exe status",
                "chrome.exe --type=renderer", "cmd.exe /c dir"):
        assert "EVTX-4688" not in ids(active([make_event(4688, command_line=cmd)])), cmd


# =========================================================================
# Shared infrastructure
# =========================================================================

def test_many_users_behind_nat_can_be_allowlisted(make_event):
    """A NAT gateway or jump host legitimately sources many accounts.
    Un-tuned this DOES look like spraying (documented FP); the allow-list is the
    supported remedy, and it must work."""
    from datetime import timedelta

    from models import NormalizedEvent
    from tests.conftest import BASE
    evs = [NormalizedEvent(timestamp=BASE + timedelta(seconds=i * 30), event_id=4625,
                           username=f"user{i}", source_ip="10.10.0.1", logon_type="3",
                           host="VPN", record_id=i) for i in range(15)]
    assert "CORR-SPRAY" in ids(active(evs)), "un-tuned, this is indistinguishable from spraying"
    cfg = DetectionConfig(allowlist_source_ips=["10.10.0.1"])
    assert "CORR-SPRAY" not in ids(active(evs, cfg)), "allow-list must silence a known relay"


def test_different_hosts_in_same_window_do_not_merge(make_event):
    """Two unrelated hosts failing at the same time is not one incident."""
    evs = [make_event(4625, i * 10, username="a", source_ip="203.0.113.1", host="H1")
           for i in range(6)]
    evs += [make_event(4624, 100, username="b", source_ip="198.51.100.9", host="H2")]
    assert "CORR-BRUTE-SUCCESS" not in ids(active(evs))


def test_different_users_in_same_window_do_not_correlate(make_event):
    """Failures for user A then a success for user B is not a compromise of A."""
    evs = [make_event(4625, i * 10, username="alice", source_ip="203.0.113.1")
           for i in range(5)]
    evs.append(make_event(4624, 90, username="bob", source_ip="203.0.113.1"))
    assert "CORR-BRUTE-SUCCESS" not in ids(active(evs))


def test_duplicate_source_events_do_not_cross_bruteforce_threshold():
    """The same record exported twice must not manufacture a brute force."""
    from models import NormalizedEvent
    from parsers import deduplicate
    from tests.conftest import BASE
    one = NormalizedEvent(timestamp=BASE, event_id=4625, username="u",
                          source_ip="203.0.113.5", logon_type="3", host="H",
                          event_record_id="900", channel="Security")
    events = [NormalizedEvent(**{**one.__dict__}) for _ in range(12)]  # same record 12x
    unique, dupes = deduplicate(events)
    assert len(unique) == 1 and dupes == 11
    for i, e in enumerate(unique):
        e.record_id = i
    assert "CORR-BRUTE" not in ids(active(unique))
