"""Kerberos and Windows authentication detections (4768/4769/4771/4740/4648).

These events are extremely high-volume on a domain controller, so the bar for
alerting is deliberately high. Every rule here gets the full matrix: true
positive, benign negative, boundary, missing field, different user/IP/host,
machine account, and duplicates.

The benign cases matter most. Clock skew, stale saved passwords on phones, and
service-discovery tools all produce shapes that superficially resemble attacks.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from config import DetectionConfig
from detections import run_detections
from models import NormalizedEvent, severity_rank

CFG = DetectionConfig()
BASE = datetime(2024, 1, 1)


def E(event_id, offset=0, **kw):
    kw.setdefault("host", "DC01")
    raw = kw.pop("raw", {})
    return NormalizedEvent(timestamp=BASE + timedelta(seconds=offset),
                           event_id=event_id, raw=raw, **kw)


def found(events, cfg=CFG):
    for i, e in enumerate(events):
        if e.record_id is None:
            e.record_id = i
    return {d.detection_id: d for d in run_detections(events, cfg)[0]}


def alerts(events, cfg=CFG):
    """Findings at medium or above -- i.e. things that would disturb an analyst."""
    return {k: v for k, v in found(events, cfg).items()
            if severity_rank(v.severity) >= severity_rank("medium")}


# =========================================================================
# 4771 -- Kerberos pre-authentication failures
# =========================================================================

def test_kerberos_failures_are_aggregated_as_context():
    """Individual failures are context, never one finding per event."""
    evs = [E(4771, i * 10, username="u", source_ip="10.0.0.5", status="0x18") for i in range(8)]
    ctx = [d for d in run_detections(evs, CFG)[0] if d.detection_id == "EVT-KRB-FAIL"]
    assert len(ctx) == 1
    assert ctx[0].event_count == 8
    assert ctx[0].severity == "low"
    assert ctx[0].mitre_technique == "", "a failed pre-auth is not evidence of a technique"


def test_repeated_kerberos_failures_from_one_ip_is_high():
    evs = [E(4771, i * 10, username="admin", source_ip="203.0.113.9", status="0x18")
           for i in range(12)]
    d = alerts(evs)["CORR-KRB-BRUTE"]
    assert d.severity == "high"
    assert d.mitre_technique == "T1110"


def test_kerberos_failures_below_threshold_do_not_alert():
    evs = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status="0x18") for i in range(3)]
    assert "CORR-KRB-BRUTE" not in alerts(evs)


def test_kerberos_boundary_exactly_at_medium_threshold():
    n = CFG.kerberos_failure_medium
    below = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status="0x18")
             for i in range(n - 1)]
    at = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status="0x18") for i in range(n)]
    assert "CORR-KRB-BRUTE" not in alerts(below)
    assert "CORR-KRB-BRUTE" in alerts(at)


def test_clock_skew_failures_are_not_an_attack():
    """0x25 is an infrastructure fault, not credential guessing."""
    evs = [E(4771, i * 10, username="u", source_ip="10.0.0.5", status="0x25") for i in range(20)]
    assert not alerts(evs), "clock-skew failures must not raise an alert"


@pytest.mark.parametrize("code", ["0x25", "0x37", "0x20", "0x10"])
def test_all_benign_kerberos_codes_are_excluded(code):
    evs = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status=code) for i in range(20)]
    assert "CORR-KRB-BRUTE" not in alerts(evs)


def test_machine_account_kerberos_failures_are_context_only():
    """HOST$ accounts re-authenticate constantly; this is routine churn."""
    evs = [E(4771, i * 10, username="WKS-07$", source_ip="-", status="0x18") for i in range(20)]
    assert not alerts(evs)


def test_kerberos_failures_without_routable_ip_are_downgraded():
    evs = [E(4771, i * 10, username="realuser", source_ip="-", status="0x18") for i in range(20)]
    d = found(evs).get("CORR-KRB-BRUTE")
    assert d is None or d.severity == "low"


def test_kerberos_missing_status_field_does_not_crash():
    evs = [E(4771, i * 10, username="u", source_ip="203.0.113.9") for i in range(12)]
    assert "CORR-KRB-BRUTE" in alerts(evs)


def test_kerberos_failures_separate_by_source_ip():
    """Two sources each below threshold must not merge into one finding."""
    evs = [E(4771, i * 10, username="u", source_ip="203.0.113.1", status="0x18") for i in range(4)]
    evs += [E(4771, i * 10, username="u", source_ip="198.51.100.1", status="0x18") for i in range(4)]
    assert "CORR-KRB-BRUTE" not in alerts(evs)


def test_kerberos_failures_separate_by_host():
    a = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status="0x18", host="DC01")
         for i in range(3)]
    b = [E(4771, i * 10, username="u", source_ip="203.0.113.9", status="0x18", host="DC02")
         for i in range(3)]
    ctx = [d for d in run_detections(a + b, CFG)[0] if d.detection_id == "EVT-KRB-FAIL"]
    assert {d.host for d in ctx} == {"DC01", "DC02"}


# --- Kerberos spraying / enumeration ---

def test_kerberos_spray_across_many_accounts_is_high():
    evs = [E(4771, i * 20, username=f"user{i}", source_ip="203.0.113.9", status="0x18")
           for i in range(12)]
    d = alerts(evs)["CORR-KRB-SPRAY"]
    assert d.severity == "high"
    assert d.mitre_technique == "T1110.003"
    assert d.user is None, "spraying targets many accounts; naming one would mislead"


def test_kerberos_spray_suppresses_generic_kerberos_bruteforce():
    evs = [E(4771, i * 20, username=f"user{i}", source_ip="203.0.113.9", status="0x18")
           for i in range(12)]
    active, suppressed = run_detections(evs, CFG)
    ids = {d.detection_id for d in active}
    assert "CORR-KRB-SPRAY" in ids and "CORR-KRB-BRUTE" not in ids
    assert any(d.detection_id == "CORR-KRB-BRUTE" and d.suppressed_by == "CORR-KRB-SPRAY"
               for d in suppressed)


def test_enumeration_code_is_called_out_in_evidence():
    """0x6 means the account does not exist -> enumeration, not guessing."""
    evs = [E(4771, i * 20, username=f"user{i}", source_ip="203.0.113.9", status="0x6")
           for i in range(12)]
    assert "enumeration" in alerts(evs)["CORR-KRB-SPRAY"].evidence.lower()


def test_kerberos_spray_ignores_machine_accounts():
    evs = [E(4771, i * 20, username=f"WKS-{i}$", source_ip="203.0.113.9", status="0x18")
           for i in range(12)]
    assert "CORR-KRB-SPRAY" not in alerts(evs)


def test_duplicate_kerberos_events_do_not_cross_threshold():
    from parsers import deduplicate
    one = E(4771, 0, username="u", source_ip="203.0.113.9", status="0x18",
            event_record_id="500", channel="Security")
    evs = [NormalizedEvent(**dict(one.__dict__)) for _ in range(20)]
    unique, dupes = deduplicate(evs)
    assert len(unique) == 1 and dupes == 19
    assert "CORR-KRB-BRUTE" not in alerts(unique)


# =========================================================================
# 4740 -- account lockout
# =========================================================================

def test_single_lockout_is_medium_context_not_high():
    """The common cause is a stale saved password, not an attack."""
    d = found([E(4740, 0, username="alice", workstation="HER-PHONE")])["EVTX-4740"]
    assert d.severity == "medium"
    assert d.mitre_technique == "", "a lockout alone is not evidence of a technique"


def test_lockout_after_remote_failures_from_one_source_is_high():
    evs = [E(4625, i * 10, username="bob", source_ip="203.0.113.9", logon_type="3")
           for i in range(5)]
    evs.append(E(4740, 120, username="bob", workstation="ATTACKER"))
    d = alerts(evs)["CORR-LOCKOUT-BRUTE"]
    assert d.severity == "high"
    assert d.linkage == "account+ip"


def test_lockout_after_failures_from_many_sources_is_only_medium():
    """A user's phone, laptop, and tablet all holding an old password."""
    evs = [E(4625, i * 10, username="bob", source_ip=f"10.0.0.{i}", logon_type="3")
           for i in range(5)]
    evs.append(E(4740, 120, username="bob"))
    d = alerts(evs)["CORR-LOCKOUT-BRUTE"]
    assert d.severity == "medium"


def test_lockout_without_preceding_failures_does_not_correlate():
    assert "CORR-LOCKOUT-BRUTE" not in alerts([E(4740, 0, username="bob")])


def test_lockout_for_different_user_does_not_correlate():
    evs = [E(4625, i * 10, username="alice", source_ip="203.0.113.9", logon_type="3")
           for i in range(5)]
    evs.append(E(4740, 120, username="bob"))
    assert "CORR-LOCKOUT-BRUTE" not in alerts(evs)


def test_lockout_of_machine_account_is_not_escalated():
    evs = [E(4625, i * 10, username="WKS$", source_ip="203.0.113.9", logon_type="3")
           for i in range(5)]
    evs.append(E(4740, 120, username="WKS$"))
    assert "CORR-LOCKOUT-BRUTE" not in alerts(evs)


def test_multiple_account_lockouts_from_one_window_is_high():
    evs = [E(4740, i * 60, username=f"user{i}") for i in range(4)]
    d = alerts(evs)["CORR-LOCKOUT-MULTI"]
    assert d.severity == "high"
    assert d.mitre_technique == "T1110.003"


def test_two_lockouts_below_threshold_do_not_alert():
    evs = [E(4740, i * 60, username=f"user{i}") for i in range(2)]
    assert "CORR-LOCKOUT-MULTI" not in alerts(evs)


def test_same_account_locked_twice_is_not_multi_account():
    evs = [E(4740, i * 60, username="bob") for i in range(4)]
    assert "CORR-LOCKOUT-MULTI" not in alerts(evs)


def test_lockout_missing_username_does_not_crash():
    assert isinstance(found([E(4740, 0)]), dict)


# =========================================================================
# 4648 -- explicit credential use
# =========================================================================

def test_explicit_credentials_alone_is_low_context():
    d = found([E(4648, 0, subject_user="admin", username="svc_deploy",
                 process_name="mmc.exe")])["EVTX-4648"]
    assert d.severity == "low"
    assert d.mitre_technique == ""


def test_self_referential_explicit_credentials_is_ignored():
    """A process re-authenticating as itself is pure noise."""
    assert "EVTX-4648" not in found([E(4648, 0, subject_user="bob", username="bob")])


def test_explicit_credentials_then_suspicious_process_is_high():
    evs = [E(4648, 0, subject_user="admin", username="svc_x", process_name="cmd.exe"),
           E(4688, 60, username="svc_x",
             command_line="powershell.exe -nop -w hidden -enc SQBFAFgA")]
    d = alerts(evs)["CORR-CREDS-EXEC"]
    assert d.severity == "high"
    assert d.mitre_technique == "T1078"
    assert d.linkage == "account+host"


def test_explicit_credentials_then_benign_process_does_not_correlate():
    evs = [E(4648, 0, subject_user="admin", username="svc_x"),
           E(4688, 60, username="svc_x", command_line="notepad.exe C:\\notes.txt")]
    assert "CORR-CREDS-EXEC" not in alerts(evs)


def test_explicit_credentials_then_service_from_temp_is_high():
    evs = [E(4648, 0, subject_user="admin", username="svc_x"),
           E(7045, 60, service_name="Bad", raw={"ImagePath": "C:\\Windows\\Temp\\x.exe"})]
    assert "CORR-CREDS-EXEC" in alerts(evs)


def test_explicit_credentials_on_different_host_does_not_correlate():
    evs = [E(4648, 0, subject_user="admin", username="svc_x", host="H1"),
           E(4688, 60, username="svc_x", host="H2",
             command_line="powershell -nop -w hidden -enc AAAA")]
    assert "CORR-CREDS-EXEC" not in alerts(evs)


def test_explicit_credentials_outside_window_does_not_correlate():
    evs = [E(4648, 0, subject_user="admin", username="svc_x"),
           E(4688, 60 * 60 * 4, username="svc_x",
             command_line="powershell -nop -w hidden -enc AAAA")]
    assert "CORR-CREDS-EXEC" not in alerts(evs)


# =========================================================================
# 4769 -- service tickets / Kerberoasting
# =========================================================================

def test_normal_service_ticket_activity_is_quiet():
    evs = [E(4769, i * 30, username="alice", service_target=f"cifs/fs{i}",
             ticket_encryption="0x12") for i in range(3)]
    assert not alerts(evs)


def test_service_ticket_burst_across_many_spns_is_detected():
    evs = [E(4769, i * 30, username="svc_low", service_target=f"MSSQLSvc/db{i}",
             ticket_encryption="0x17", source_ip="10.0.0.5") for i in range(10)]
    d = alerts(evs)["CORR-KERBEROAST"]
    assert d.mitre_technique == "T1558.003"
    assert d.mapping_basis == "technique_possible", "must never claim confirmed Kerberoasting"
    assert d.confidence == "low", "identical bursts come from service-discovery tools"


def test_kerberoast_boundary_below_threshold_is_quiet():
    n = CFG.kerberoast_distinct_spns
    evs = [E(4769, i * 30, username="svc", service_target=f"MSSQLSvc/db{i}",
             ticket_encryption="0x17") for i in range(n - 1)]
    assert "CORR-KERBEROAST" not in alerts(evs)


def test_legacy_encryption_alone_is_never_sufficient():
    """RC4 is still common legitimately; encryption type alone must not alert."""
    evs = [E(4769, i * 30, username="alice", service_target="cifs/fs01",
             ticket_encryption="0x17") for i in range(20)]
    assert "CORR-KERBEROAST" not in alerts(evs), "one SPN repeated is not enumeration"


def test_modern_encryption_burst_is_lower_severity_than_legacy():
    modern = [E(4769, i * 30, username="svc", service_target=f"HTTP/app{i}",
                ticket_encryption="0x12") for i in range(10)]
    legacy = [E(4769, i * 30, username="svc", service_target=f"HTTP/app{i}",
                ticket_encryption="0x17") for i in range(10)]
    assert severity_rank(alerts(modern)["CORR-KERBEROAST"].severity) < \
           severity_rank(alerts(legacy)["CORR-KERBEROAST"].severity)


def test_kerberoast_ignores_machine_accounts():
    evs = [E(4769, i * 30, username="DC01$", service_target=f"MSSQLSvc/db{i}",
             ticket_encryption="0x17") for i in range(12)]
    assert "CORR-KERBEROAST" not in alerts(evs)


def test_kerberoast_allowlisted_scanner_is_silenced():
    cfg = DetectionConfig(allowlist_accounts=["svc_scanner"])
    evs = [E(4769, i * 30, username="svc_scanner", service_target=f"MSSQLSvc/db{i}",
             ticket_encryption="0x17") for i in range(12)]
    assert "CORR-KERBEROAST" not in alerts(evs, cfg)


def test_kerberoast_missing_spn_field_is_ignored():
    evs = [E(4769, i * 30, username="svc", ticket_encryption="0x17") for i in range(12)]
    assert "CORR-KERBEROAST" not in alerts(evs)


def test_kerberoast_separates_by_requesting_account():
    """Two accounts each below threshold must not be merged."""
    evs = [E(4769, i * 30, username="a", service_target=f"S/{i}") for i in range(5)]
    evs += [E(4769, i * 30, username="b", service_target=f"T/{i}") for i in range(5)]
    assert "CORR-KERBEROAST" not in alerts(evs)


# =========================================================================
# MITRE integrity
# =========================================================================

def test_all_new_techniques_are_registered_and_well_formed():
    import re

    from detections import MITRE
    for technique, (name, tactic) in MITRE.items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique), technique
        assert name and tactic


def test_no_authentication_context_finding_claims_a_technique():
    """Context findings must carry no technique at all."""
    evs = [E(4771, 0, username="u", source_ip="10.0.0.5", status="0x18"),
           E(4740, 10, username="u"),
           E(4648, 20, subject_user="a", username="b")]
    for det in run_detections(evs, CFG)[0]:
        if det.detection_id in ("EVT-KRB-FAIL", "EVTX-4740", "EVTX-4648"):
            assert det.mitre_technique == "", f"{det.detection_id} over-claims"


def test_kerberos_rules_scale_linearly():
    """These run on every DC log, so they must not be quadratic."""
    import time
    evs = [E(4771, i, username=f"u{i % 200}", source_ip=f"10.0.{i % 250}.5", status="0x18")
           for i in range(20000)]
    for i, e in enumerate(evs):
        e.record_id = i
    start = time.perf_counter()
    run_detections(evs, CFG)
    assert time.perf_counter() - start < 15.0
