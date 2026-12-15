"""Portfolio-safe redaction.

Two properties are being proved here, and they pull in opposite directions:

1. **Nothing identifying survives.** Real usernames, hostnames, IPs, SIDs, and
   credentials must not appear in any output format.
2. **Nothing analytical changes.** Redaction runs on a copy at write time, so the
   findings, severity, risk score, and exit code must be byte-identical to an
   unredacted run.

A redactor that breaks (1) is unsafe; one that breaks (2) is dishonest.
"""

from __future__ import annotations

import json

import pytest

import eventlog_analyzer as cli
from config import DetectionConfig
from redact import Redactor, redact_result
from reports import write_reports

# Redaction is a privacy control and guards real past defects.
pytestmark = [pytest.mark.security, pytest.mark.regression]


# Deliberately identifying values -- none of these may reach a redacted report.
SECRETS = {
    "user": "jsmith",
    "domain_user": "CORP\\jsmith",
    "other_user": "svc_backup",
    "host": "WIN-DC01",
    "public_ip": "198.51.100.77",
    "private_ip": "10.20.30.40",
    "sid": "S-1-5-21-1111111111-2222222222-3333333333-1105",
    "password": "Sup3rSecret!",
    "email": "jsmith@corp.example",
}


def _log_events():
    return [
        {"timestamp": f"2024-01-01T10:0{i}:00Z", "event_id": 4625, "computer": SECRETS["host"],
         "event_data": {"TargetUserName": SECRETS["domain_user"], "IpAddress": SECRETS["public_ip"],
                        "LogonType": "3", "TargetSid": SECRETS["sid"]}}
        for i in range(6)
    ] + [
        {"timestamp": "2024-01-01T10:07:00Z", "event_id": 4624, "computer": SECRETS["host"],
         "event_data": {"TargetUserName": SECRETS["domain_user"], "IpAddress": SECRETS["public_ip"],
                        "LogonType": "3"}},
        {"timestamp": "2024-01-01T10:08:00Z", "event_id": 4688, "computer": SECRETS["host"],
         "event_data": {"SubjectUserName": SECRETS["user"],
                        "CommandLine": f"powershell.exe -nop -w hidden -enc AAAA "
                                       f"-Password {SECRETS['password']} "
                                       f"C:\\Users\\{SECRETS['user']}\\stage.ps1"}},
        {"timestamp": "2024-01-01T10:09:00Z", "event_id": 4720, "computer": SECRETS["host"],
         "event_data": {"TargetUserName": SECRETS["other_user"], "TargetSid": SECRETS["sid"]}},
    ]


@pytest.fixture
def analysed(tmp_path):
    log = tmp_path / "corp_dc01_security.json"
    log.write_text(json.dumps(_log_events()), encoding="utf-8")
    cfg = DetectionConfig()
    result = cli.analyze(str(log), "low", [], cfg)
    result.config_provenance = cfg.provenance()
    return result


def _all_text(directory):
    return "\n".join(p.read_text(encoding="utf-8") for p in directory.iterdir() if p.is_file())


# =========================================================================
# No identifying value survives -- in ANY format
# =========================================================================

@pytest.mark.parametrize("secret_key", ["user", "host", "public_ip", "sid", "password", "email"])
def test_secrets_absent_from_all_redacted_formats(analysed, tmp_path, secret_key):
    out = tmp_path / "red"
    write_reports(redact_result(analysed), out, ["all"])
    text = _all_text(out)
    assert SECRETS[secret_key] not in text, f"{secret_key} leaked into a redacted report"


def test_unredacted_reports_still_contain_real_values(analysed, tmp_path):
    """Redaction must be opt-in; the default must remain forensically faithful."""
    out = tmp_path / "raw"
    write_reports(analysed, out, ["json"])
    text = _all_text(out)
    assert SECRETS["host"] in text and SECRETS["public_ip"] in text


@pytest.mark.parametrize("fmt", ["json", "csv", "html"])
def test_each_format_individually_is_clean(analysed, tmp_path, fmt):
    out = tmp_path / fmt
    write_reports(redact_result(analysed), out, [fmt])
    text = _all_text(out)
    for value in (SECRETS["host"], SECRETS["public_ip"], SECRETS["sid"]):
        assert value not in text


def test_suppressed_findings_are_redacted(analysed, tmp_path):
    out = tmp_path / "s"
    data = json.loads(write_reports(redact_result(analysed), out, ["json"])["json"]
                      .read_text(encoding="utf-8"))
    blob = json.dumps(data.get("suppressed_detections", []))
    assert SECRETS["host"] not in blob and SECRETS["user"] not in blob


def test_timeline_and_story_are_redacted(analysed, tmp_path):
    out = tmp_path / "t"
    data = json.loads(write_reports(redact_result(analysed), out, ["json"])["json"]
                      .read_text(encoding="utf-8"))
    blob = json.dumps(data["timeline"]) + data["incident_story"]
    for value in (SECRETS["host"], SECRETS["public_ip"], SECRETS["user"]):
        assert value not in blob


def test_input_filename_is_redacted_but_extension_kept(analysed, tmp_path):
    out = tmp_path / "m"
    data = json.loads(write_reports(redact_result(analysed), out, ["json"])["json"]
                      .read_text(encoding="utf-8"))
    name = data["metadata"]["input_file"]
    assert "corp_dc01" not in name.lower()
    assert name.endswith(".json"), "the file type is analytically useful and should survive"


# =========================================================================
# Determinism and injectivity
# =========================================================================

def test_same_value_always_maps_to_same_pseudonym():
    r = Redactor()
    assert r.user("jsmith") == r.user("jsmith") == r.user("JSMITH")


def test_different_values_never_collapse():
    r = Redactor()
    assert r.user("alice") != r.user("bob")
    assert r.host("DC01") != r.host("DC02")
    assert r.ip("10.0.0.1") != r.ip("10.0.0.2")


def test_one_actor_remains_followable_through_the_report(analysed, tmp_path):
    """The point of pseudonyms over blanking: you can still track one user."""
    out = tmp_path / "f"
    data = json.loads(write_reports(redact_result(analysed), out, ["json"])["json"]
                      .read_text(encoding="utf-8"))
    users = {d["user"] for d in data["detections"] if d["user"]}
    assert users, "users were blanked instead of pseudonymized"
    assert all(u.startswith(("USER-", "MACHINE-", "DOMAIN-")) for u in users), users


def test_pseudonyms_are_not_reredacted():
    """Regression: `detections` is a view of `all_detections`, so a naive
    implementation redacted each finding twice and pseudonymized the pseudonym."""
    r = Redactor()
    once = r.ip("198.51.100.5")
    assert once.startswith("IP-")
    assert r.ip("198.51.100.5") == once


def test_ip_class_is_preserved():
    r = Redactor()
    assert "PRIVATE" in r.ip("10.0.0.5")
    assert r.ip("127.0.0.1") == "IP-LOOPBACK"
    assert r.ip("-") == "-", "placeholders must stay recognisable"


def test_machine_accounts_stay_recognisable():
    assert Redactor().user("WKS-07$").endswith("$")


def test_well_known_sids_are_preserved():
    """S-1-5-18 is SYSTEM everywhere; it identifies nobody and aids reading."""
    assert Redactor().sid("S-1-5-18") == "S-1-5-18"


def test_structural_placeholders_survive():
    r = Redactor()
    for value in ("-", "N/A", "unknown", "SYSTEM"):
        assert r.user(value) == value


# =========================================================================
# Analysis must be untouched
# =========================================================================

def test_risk_score_and_counts_are_unchanged(analysed):
    red = redact_result(analysed)
    assert red.risk_score == analysed.risk_score
    assert len(red.all_detections) == len(analysed.all_detections)
    assert len(red.suppressed) == len(analysed.suppressed)
    assert red.severity_counts_all == analysed.severity_counts_all


def test_exit_verdict_is_unchanged(analysed):
    assert redact_result(analysed).has_suspicious_findings() == \
           analysed.has_suspicious_findings()


def test_analytical_fields_are_not_redacted(analysed):
    red = redact_result(analysed)
    for original, redacted in zip(analysed.all_detections, red.all_detections):
        assert redacted.detection_id == original.detection_id
        assert redacted.severity == original.severity
        assert redacted.confidence == original.confidence
        assert redacted.mitre_technique == original.mitre_technique
        assert redacted.event_id == original.event_id
        assert redacted.timestamp == original.timestamp


def test_original_result_is_not_mutated(analysed):
    before = [d.host for d in analysed.all_detections]
    redact_result(analysed)
    assert [d.host for d in analysed.all_detections] == before


def test_metadata_records_that_redaction_was_applied(analysed, tmp_path):
    out = tmp_path / "meta"
    data = json.loads(write_reports(redact_result(analysed), out, ["json"])["json"]
                      .read_text(encoding="utf-8"))
    meta = data["metadata"]
    assert meta["redacted"] is True
    assert meta["redaction_profile"] == "portfolio"
    assert "not anonymization" in meta["redaction_note"]


# =========================================================================
# Credential masking (best effort, honestly scoped)
# =========================================================================

@pytest.mark.parametrize("command,secret", [
    ("powershell -Password Sup3rSecret!", "Sup3rSecret!"),
    ("app.exe --api-key=SECRETKEY123", "SECRETKEY123"),
    ("curl --token abc123def", "abc123def"),
    ("sqlcmd -S db -U sa -P MyDbPass1", "MyDbPass1"),
    ("https://user:hunter2@host/api", "hunter2"),
])
def test_named_credential_switches_are_masked(command, secret):
    assert secret not in Redactor().text(command)


def test_executable_name_survives_credential_masking():
    """Redaction must not destroy the analytically useful part of a command."""
    out = Redactor().text("powershell.exe -nop -w hidden -Password hunter2")
    assert "powershell.exe" in out and "-nop" in out and "hidden" in out
    assert "hunter2" not in out


def test_user_profile_path_is_pseudonymized_but_structure_kept():
    out = Redactor().text("C:\\Users\\jsmith\\AppData\\Local\\Temp\\x.exe")
    assert "jsmith" not in out
    assert "C:\\Users\\" in out and "x.exe" in out


# =========================================================================
# Output security still holds after redaction
# =========================================================================

def test_html_escaping_still_applies_to_redacted_reports(tmp_path):
    from datetime import datetime

    from models import AnalysisResult, Detection
    d = Detection("D", "t", "desc", "high", "medium", timestamp=datetime(2024, 1, 1),
                  host="<script>alert('x')</script>", user="bob", evidence="ev")
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=1,
                       detections=[d], all_detections=[d])
    r.incident_story = "story"
    html = write_reports(redact_result(r), tmp_path / "h", ["html"])["html"].read_text(
        encoding="utf-8")
    assert "<script>alert" not in html


def test_csv_injection_protection_still_applies_after_redaction(tmp_path):
    import csv
    from datetime import datetime

    from models import AnalysisResult, Detection
    d = Detection("D", "t", "desc", "high", "medium", timestamp=datetime(2024, 1, 1),
                  user="=cmd|'/C calc'!A1", host="H", evidence="ev")
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=1,
                       detections=[d], all_detections=[d])
    path = write_reports(redact_result(r), tmp_path / "c", ["csv"])["csv"]
    rows = list(csv.reader(path.open(encoding="utf-8")))
    for row in rows[1:]:
        for cell in row:
            assert not cell.startswith(("=", "+", "@")), cell


# =========================================================================
# CLI
# =========================================================================

def test_cli_redact_flag_produces_clean_report(tmp_path):
    log = tmp_path / "corp.json"
    log.write_text(json.dumps(_log_events()), encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main(["-i", str(log), "-o", str(out), "-f", "all", "--redact", "--quiet"])
    assert code == cli.EXIT_FINDINGS
    text = _all_text(out)
    for value in (SECRETS["host"], SECRETS["public_ip"], SECRETS["sid"]):
        assert value not in text


def test_cli_exit_code_identical_with_and_without_redaction(tmp_path):
    log = tmp_path / "corp.json"
    log.write_text(json.dumps(_log_events()), encoding="utf-8")
    plain = cli.main(["-i", str(log), "-o", str(tmp_path / "a"), "-f", "json", "--quiet"])
    redacted = cli.main(["-i", str(log), "-o", str(tmp_path / "b"), "-f", "json",
                         "--redact", "--quiet"])
    assert plain == redacted


def test_cli_risk_score_identical_with_and_without_redaction(tmp_path):
    log = tmp_path / "corp.json"
    log.write_text(json.dumps(_log_events()), encoding="utf-8")
    cli.main(["-i", str(log), "-o", str(tmp_path / "a"), "-f", "json", "--quiet"])
    cli.main(["-i", str(log), "-o", str(tmp_path / "b"), "-f", "json", "--redact", "--quiet"])
    a = json.loads((tmp_path / "a" / "report.json").read_text(encoding="utf-8"))["metadata"]
    b = json.loads((tmp_path / "b" / "report.json").read_text(encoding="utf-8"))["metadata"]
    assert a["risk_score"] == b["risk_score"]
    assert a["total_active_findings"] == b["total_active_findings"]


# =========================================================================
# REGRESSION: quoted secret values
# =========================================================================

@pytest.mark.parametrize("command,secret", [
    ('-Password "quoted secret"', "quoted secret"),
    ("-Password 'single quoted'", "single quoted"),
    ('--token "abc 123 def"', "abc 123 def"),
    ('/Password:"with colon"', "with colon"),
])
def test_quoted_secrets_are_fully_masked(command, secret):
    """Matching only \\S+ masked the first token and leaked the remainder."""
    out = Redactor().text(command)
    assert secret not in out
    for word in secret.split():
        assert word not in out, f"partial leak of {word!r} in {out!r}"


def test_secret_with_punctuation_is_masked():
    assert "P@ss!w0rd#$%" not in Redactor().text("-Password P@ss!w0rd#$%")


def test_secret_at_end_of_command_line_is_masked():
    assert "trailing123" not in Redactor().text("tool.exe --verbose --token trailing123")


def test_multiple_secrets_are_all_masked():
    out = Redactor().text("a.exe -Password one --token two --api-key three")
    for secret in ("one", "two", "three"):
        assert f" {secret}" not in out


def test_already_redacted_value_is_left_alone():
    assert Redactor().text("cmd -Password [REDACTED]") == "cmd -Password [REDACTED]"


@pytest.mark.parametrize("command", [
    "Get-Service -Name passwordsvc",
    "powershell -EncodedCommand AAAA",
    "reg query HKLM\\Software\\Keys",
    "Get-Content C:\\logs\\keyfile.txt",
])
def test_benign_technical_evidence_is_not_over_redacted(command):
    """Redaction must not destroy analytically useful evidence."""
    assert "[REDACTED]" not in Redactor().text(command), command
