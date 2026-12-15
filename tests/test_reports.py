"""Report tests, including the two output-security properties:
HTML escaping of every field, and CSV formula-injection defence."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

import pytest

from detections import run_detections
from models import AnalysisResult, Detection
from parsers import parse_file
from reports import CSV_COLUMNS, _csv_safe, write_reports
from timeline import build_incident_story, build_timeline

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


def _result(name="suspicious_sample.json"):
    events = parse_file(SAMPLES / name)
    active, supp = run_detections(events)
    r = AnalysisResult(input_file=name, input_sha256="a" * 64, scan_time=datetime(2024, 1, 1),
                       total_events=len(events), source_events=len(events),
                       detections=active, all_detections=active, suppressed=supp)
    r.timeline = build_timeline(active)
    r.incident_story = build_incident_story(active, 0, len(events))
    return r


# =========================================================================
# Formats
# =========================================================================

def test_json_report(tmp_path):
    p = write_reports(_result(), tmp_path, ["json"])["json"]
    data = json.loads(p.read_text(encoding="utf-8"))
    m = data["metadata"]
    assert m["tool"] == "EventLog-Analyzer"
    assert m["displayed_findings"] == len(data["detections"])
    assert m["schema_version"] and m["analysis_status"]
    assert m["input_sha256"] and m["ruleset_version"]        # provenance
    assert "risk_score" in m and "correlations_ran" in m
    assert data["timeline"] and data["limitations"] and data["incident_story"]
    assert "suppressed_detections" in data                    # traceability


def test_csv_report_columns(tmp_path):
    p = write_reports(_result(), tmp_path, ["csv"])["csv"]
    with p.open(encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == CSV_COLUMNS
    assert len(rows) - 1 == len(_result().detections)


def test_html_report(tmp_path):
    text = write_reports(_result(), tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in text
    assert "Incident story" in text and "Incident timeline" in text and "MITRE" in text
    assert "Risk score" in text


def test_all_formats(tmp_path):
    w = write_reports(_result(), tmp_path, ["all"])
    assert set(w) == {"json", "csv", "html"} and all(p.exists() for p in w.values())


def test_severity_counts_and_risk_score(tmp_path):
    r = _result()
    assert sum(r.severity_counts.values()) == len(r.detections)
    assert 0 <= r.risk_score <= 100
    data = json.loads(write_reports(r, tmp_path, ["json"])["json"].read_text(encoding="utf-8"))
    assert data["metadata"]["severity_counts"] == r.severity_counts


def test_benign_report_has_no_medium_or_higher(tmp_path):
    c = _result("benign_sample.json").severity_counts
    assert c["medium"] == 0 and c["high"] == 0 and c["critical"] == 0


# =========================================================================
# SECURITY: HTML escaping (log content is attacker-controlled)
# =========================================================================

@pytest.mark.parametrize("field", ["host", "user", "source_ip", "evidence", "title"])
@pytest.mark.security
@pytest.mark.security
@pytest.mark.injection
def test_html_escapes_every_user_controlled_field(tmp_path, field):
    payload = "<script>alert('xss')</script>"
    d = Detection("D", "t", "desc", "high", "medium", timestamp=datetime(2024, 1, 1))
    setattr(d, field, payload)
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=1, detections=[d])
    r.timeline = build_timeline([d])
    r.incident_story = "story"

    text = write_reports(r, tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "<script>alert" not in text, f"{field} was not escaped -- XSS possible"
    assert "&lt;script&gt;" in text


@pytest.mark.security
@pytest.mark.security
@pytest.mark.injection
def test_html_escapes_img_onerror_payload(tmp_path):
    d = Detection("D", "t", "desc", "high", "medium",
                  timestamp=datetime(2024, 1, 1), host="<img src=x onerror=alert(1)>")
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=1, detections=[d])
    r.timeline = build_timeline([d])
    text = write_reports(r, tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "<img src=x" not in text
    assert "&lt;img src=x" in text


@pytest.mark.security
@pytest.mark.security
@pytest.mark.injection
def test_html_escapes_incident_story(tmp_path):
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=0)
    r.incident_story = "<script>alert(1)</script>"
    text = write_reports(r, tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in text


# =========================================================================
# SECURITY: CSV formula injection (CWE-1236)
# =========================================================================

@pytest.mark.parametrize("payload", [
    "=cmd|'/C calc'!A1",
    "+1+1",
    "-1+1",
    "@SUM(1+1)",
])
@pytest.mark.security
@pytest.mark.security
@pytest.mark.injection
def test_csv_safe_neutralizes_formula_prefixes(payload):
    assert _csv_safe(payload).startswith("'")


@pytest.mark.security
@pytest.mark.security
@pytest.mark.injection
def test_csv_report_neutralizes_injection(tmp_path):
    d = Detection("D", "t", "desc", "high", "medium", timestamp=datetime(2024, 1, 1),
                  user="=cmd|'/C calc'!A1", source_ip="@SUM(1+1)", host="+evil()")
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=1, detections=[d])
    p = write_reports(r, tmp_path, ["csv"])["csv"]
    with p.open(encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    header, row = rows[0], rows[1]
    cells = dict(zip(header, row))
    for col in ("user", "source_ip", "host"):
        assert not cells[col].startswith(("=", "+", "-", "@")), \
            f"{col} would execute as a formula in Excel"
        assert cells[col].startswith("'")


@pytest.mark.security
def test_csv_safe_leaves_normal_values_untouched():
    assert _csv_safe("admin") == "admin"
    assert _csv_safe("10.0.0.1") == "10.0.0.1"
    assert _csv_safe(None) == ""


# =========================================================================
# Undated-event warning must reach the reports
# =========================================================================

def test_reports_carry_undated_warning(tmp_path):
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1),
                       total_events=200, events_without_timestamp=200)
    r.incident_story = "s"
    assert r.correlations_ran is False

    data = json.loads(write_reports(r, tmp_path, ["json"])["json"].read_text(encoding="utf-8"))
    assert "WARNING" in data["warning"]
    assert data["metadata"]["correlations_ran"] is False

    html_text = write_reports(r, tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "WARNING" in html_text and "SKIPPED" in html_text


# =========================================================================
# HTML freshness: a stale browser cache must not hide a regenerated report
# =========================================================================

def test_html_sends_no_cache_headers(tmp_path):
    """Browsers cache file:// pages, so refreshing after a re-run showed the OLD
    report. The report must instruct the browser not to cache it."""
    text = write_reports(_result(), tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert 'http-equiv="Cache-Control"' in text
    assert "no-store" in text
    assert 'http-equiv="Pragma"' in text


def test_html_shows_scan_time_for_freshness_check(tmp_path):
    r = _result()
    r.scan_time = datetime(2026, 7, 13, 6, 48, 0)
    text = write_reports(r, tmp_path, ["html"])["html"].read_text(encoding="utf-8")
    assert "Scanned:" in text
    assert "2026-07-13T06:48:00" in text, "user must be able to verify the report is fresh"


def test_html_is_regenerated_with_new_content(tmp_path):
    """Writing twice to the same path must actually change the file."""
    r = _result()
    r.scan_time = datetime(2024, 1, 1, 0, 0, 0)
    p1 = write_reports(r, tmp_path, ["html"])["html"]
    first = p1.read_text(encoding="utf-8")

    r.scan_time = datetime(2024, 6, 6, 12, 0, 0)
    p2 = write_reports(r, tmp_path, ["html"])["html"]
    second = p2.read_text(encoding="utf-8")

    assert p1 == p2
    assert first != second, "report file was not actually rewritten"
    assert "2024-06-06T12:00:00" in second


# =========================================================================
# D6 REGRESSION: risk score independent of the display filter
# =========================================================================

def _result_filtered(min_sev):
    import eventlog_analyzer as cli
    return cli.analyze(str(SAMPLES / "suspicious_sample.json"), min_sev, [])


def test_risk_score_is_independent_of_min_severity():
    scores = {s: _result_filtered(s).risk_score for s in ("low", "medium", "high", "critical")}
    assert len(set(scores.values())) == 1, f"risk score changed with display filter: {scores}"


def test_exit_verdict_is_independent_of_min_severity():
    for s in ("low", "medium", "high", "critical"):
        assert _result_filtered(s).has_suspicious_findings() is True


def test_severity_counts_all_unaffected_by_filter():
    low = _result_filtered("low").severity_counts_all
    crit = _result_filtered("critical").severity_counts_all
    assert low == crit


def test_displayed_findings_shrink_with_filter():
    assert len(_result_filtered("critical").detections) < len(_result_filtered("low").detections)


# =========================================================================
# D7 REGRESSION: config provenance recorded in the report
# =========================================================================

def test_report_records_config_provenance(tmp_path):
    import eventlog_analyzer as cli
    from config import DetectionConfig
    cfg_path = tmp_path / "c.json"
    cfg_path.write_text('{"brute_force_high": 8, "allowlist_accounts": ["svc_backup"]}',
                        encoding="utf-8")
    cfg = DetectionConfig.load(cfg_path)
    result = cli.analyze(str(SAMPLES / "suspicious_sample.json"), "low", [], cfg)
    result.config_provenance = cfg.provenance()
    data = json.loads(write_reports(result, tmp_path, ["json"])["json"].read_text(encoding="utf-8"))
    m = data["metadata"]
    assert m["config_applied"] is True
    assert m["config_sha256"]
    assert m["allowlisted_accounts"] == 1
    assert m["thresholds"]["brute_force_high"] == 8


@pytest.mark.security
def test_report_does_not_leak_allowlist_values(tmp_path):
    import eventlog_analyzer as cli
    from config import DetectionConfig
    cfg = DetectionConfig(allowlist_accounts=["ceo_secret_admin"],
                          allowlist_source_ips=["10.9.9.9"])
    result = cli.analyze(str(SAMPLES / "benign_sample.json"), "low", [], cfg)
    result.config_provenance = cfg.provenance()
    text = write_reports(result, tmp_path, ["json"])["json"].read_text(encoding="utf-8")
    assert "ceo_secret_admin" not in text
    assert "10.9.9.9" not in text


# =========================================================================
# Atomic writes and dedup metadata
# =========================================================================

def test_reports_are_written_atomically(tmp_path):
    """No .tmp file should survive a successful write."""
    write_reports(_result(), tmp_path, ["all"])
    assert not list(tmp_path.glob("*.tmp"))


def test_metadata_reports_dedup_counts(tmp_path):
    from models import AnalysisResult
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1),
                       source_events=100, duplicate_events=8, total_events=92)
    data = json.loads(write_reports(r, tmp_path, ["json"])["json"].read_text(encoding="utf-8"))
    m = data["metadata"]
    assert m["source_events_read"] == 100
    assert m["duplicate_events_dropped"] == 8
    assert m["total_events_parsed"] == 92


# =========================================================================
# ALLOW-LIST TRANSPARENCY: a tuned run must never look like a clean one
# =========================================================================

def _noisy_service_account_events():
    return [{"timestamp": f"2024-01-01T10:{i:02d}:00Z", "event_id": 4625, "computer": "FS01",
             "event_data": {"TargetUserName": "svc_backup", "IpAddress": "10.0.0.5",
                            "LogonType": "3"}} for i in range(15)]


def _run_with_config(tmp_path, cfg_dict):
    import eventlog_analyzer as cli
    from config import DetectionConfig
    log = tmp_path / "log.json"
    log.write_text(json.dumps(_noisy_service_account_events()), encoding="utf-8")
    if cfg_dict is None:
        cfg = DetectionConfig()
    else:
        cfg_file = tmp_path / "c.json"
        cfg_file.write_text(json.dumps(cfg_dict), encoding="utf-8")
        cfg = DetectionConfig.load(cfg_file)
    result = cli.analyze(str(log), "low", [], cfg)
    result.config_provenance = cfg.provenance()
    return result


def test_allowlist_suppressed_findings_are_recorded(tmp_path):
    """The finding the allow-list removed must be retained, not silently dropped."""
    plain = _run_with_config(tmp_path, None)
    tuned = _run_with_config(tmp_path, {"allowlist_accounts": ["svc_backup"]})

    assert any(d.detection_id == "CORR-BRUTE" for d in plain.all_detections)
    assert not any(d.detection_id == "CORR-BRUTE" for d in tuned.all_detections)
    assert any(d.detection_id == "CORR-BRUTE" for d in tuned.allowlist_suppressed), \
        "the allow-list hid a finding without recording it"


def test_report_states_what_the_allowlist_hid(tmp_path):
    tuned = _run_with_config(tmp_path, {"allowlist_accounts": ["svc_backup"]})
    data = json.loads(write_reports(tuned, tmp_path / "out", ["json"])["json"]
                      .read_text(encoding="utf-8"))
    assert data["metadata"]["allowlist_suppressed_findings"] == 1
    assert "ALLOW-LIST ACTIVE" in data["config_notice"]
    assert "CORR-BRUTE" in data["config_notice"]
    assert data["allowlist_suppressed_detections"], "hidden findings must be retained in full"


def test_html_shows_a_visible_tuning_banner(tmp_path):
    tuned = _run_with_config(tmp_path, {"allowlist_accounts": ["svc_backup"]})
    html = write_reports(tuned, tmp_path / "out", ["html"])["html"].read_text(encoding="utf-8")
    assert "ALLOW-LIST ACTIVE" in html
    assert 'class="tuned"' in html


def test_default_run_has_no_tuning_notice(tmp_path):
    plain = _run_with_config(tmp_path, None)
    data = json.loads(write_reports(plain, tmp_path / "out", ["json"])["json"]
                      .read_text(encoding="utf-8"))
    assert data["config_notice"] == ""
    assert data["metadata"]["allowlist_suppressed_findings"] == 0
    assert data["metadata"]["config_weakens_detection"] is False


def test_report_warns_when_thresholds_weaken_detection(tmp_path):
    tuned = _run_with_config(tmp_path, {"brute_force_medium": 40, "brute_force_high": 90})
    data = json.loads(write_reports(tuned, tmp_path / "out", ["json"])["json"]
                      .read_text(encoding="utf-8"))
    assert data["metadata"]["config_weakens_detection"] is True
    assert "brute_force_high" in data["config_notice"]


def test_allowlist_values_never_appear_in_the_report(tmp_path):
    """Transparency about the EFFECT must not leak the sensitive VALUES."""
    tuned = _run_with_config(tmp_path, {"allowlist_accounts": ["svc_backup"],
                                        "allowlist_source_ips": ["10.9.9.9"]})
    text = write_reports(tuned, tmp_path / "out", ["json"])["json"].read_text(encoding="utf-8")
    assert "10.9.9.9" not in text


# =========================================================================
# REGRESSION: a failed run must not leave a trusted partial report set
# =========================================================================

def test_failed_format_removes_reports_written_in_the_same_call(tmp_path):
    """With --format all, a late failure used to leave report.json and
    report.csv on disk beside a non-zero exit code. A script globbing for
    report.json would find and trust output from a run that failed."""
    from unittest import mock

    import reports as reports_module

    def boom(result, out):
        raise OSError("simulated disk failure")

    with mock.patch.object(reports_module, "write_html", boom):
        with pytest.raises(OSError):
            write_reports(_result(), tmp_path, ["all"])

    leftovers = sorted(p.name for p in tmp_path.iterdir()) if tmp_path.exists() else []
    assert leftovers == [], f"failed run left a partial report set: {leftovers}"


def test_cli_reports_write_failure_leaves_no_files(tmp_path):
    from unittest import mock

    import eventlog_analyzer as cli
    import reports as reports_module

    def boom(result, out):
        raise OSError("simulated disk failure")

    with mock.patch.object(reports_module, "write_html", boom):
        code = cli.main(["-i", str(SAMPLES / "benign_sample.json"),
                         "-f", "all", "-o", str(tmp_path / "out"), "--quiet"])
    assert code == 1
    out = tmp_path / "out"
    leftovers = sorted(p.name for p in out.iterdir()) if out.exists() else []
    assert leftovers == []


def test_successful_write_still_produces_every_format(tmp_path):
    """The all-or-nothing guard must not break the normal path."""
    written = write_reports(_result(), tmp_path, ["all"])
    assert set(written) == {"json", "csv", "html"}
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "report.csv", "report.html", "report.json"]


def test_preexisting_reports_survive_a_failed_run(tmp_path):
    """Only artefacts of the FAILED run are cleaned up."""
    from unittest import mock

    import reports as reports_module
    (tmp_path / "unrelated.txt").write_text("keep me", encoding="utf-8")

    def boom(result, out):
        raise OSError("nope")

    with mock.patch.object(reports_module, "write_html", boom):
        with pytest.raises(OSError):
            write_reports(_result(), tmp_path, ["all"])
    assert (tmp_path / "unrelated.txt").read_text(encoding="utf-8") == "keep me"
