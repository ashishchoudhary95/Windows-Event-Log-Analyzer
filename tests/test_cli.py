"""CLI tests: help, exit codes, formats, filtering, config, error handling."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import eventlog_analyzer as cli
from tests.conftest import wevtutil_bytes, win_event

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "sample_logs"
SCRIPT = ROOT / "eventlog_analyzer.py"


def run(args):
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          capture_output=True, text=True, cwd=ROOT)


def test_help_works():
    r = run(["--help"])
    assert r.returncode == 0 and "--input" in r.stdout and "usage" in r.stdout.lower()


def test_version_works():
    r = run(["--version"])
    assert r.returncode == 0 and "EventLog-Analyzer" in r.stdout


def test_missing_input_is_clean_error():
    r = run([])
    assert r.returncode == cli.EXIT_ERROR and "required" in r.stderr.lower()


def test_missing_file_is_clean_error_without_traceback():
    r = run(["--input", "nope.json"])
    assert r.returncode == cli.EXIT_ERROR
    assert "not found" in r.stderr.lower()
    assert "Traceback" not in r.stderr


def test_unsupported_extension(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hi", encoding="utf-8")
    r = run(["-i", str(p)])
    assert r.returncode == cli.EXIT_ERROR and "Unsupported" in r.stderr


def test_suspicious_sample_exits_with_findings(tmp_path):
    r = run(["-i", str(SAMPLES / "suspicious_sample.json"), "-o", str(tmp_path), "-f", "json"])
    assert r.returncode == cli.EXIT_FINDINGS
    assert (tmp_path / "report.json").exists()


def test_benign_sample_exits_clean(tmp_path):
    r = run(["-i", str(SAMPLES / "benign_sample.json"), "-o", str(tmp_path), "-f", "json"])
    assert r.returncode == cli.EXIT_OK


def test_all_formats_written(tmp_path):
    run(["-i", str(SAMPLES / "suspicious_sample.json"), "-o", str(tmp_path), "-f", "all"])
    for name in ("report.json", "report.csv", "report.html"):
        assert (tmp_path / name).exists()


def test_min_severity_filters(tmp_path):
    run(["-i", str(SAMPLES / "suspicious_sample.json"), "-o", str(tmp_path),
         "-f", "json", "--min-severity", "high"])
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert data["detections"]
    assert all(d["severity"] in ("high", "critical") for d in data["detections"])


def test_quiet_mode_is_silent(tmp_path):
    r = run(["-i", str(SAMPLES / "suspicious_sample.json"), "-o", str(tmp_path),
             "-f", "json", "--quiet"])
    assert r.returncode == cli.EXIT_FINDINGS
    assert r.stdout.strip() == ""


def test_empty_file_is_ok(tmp_path):
    p = tmp_path / "e.json"
    p.write_text("", encoding="utf-8")
    r = run(["-i", str(p), "-o", str(tmp_path), "-f", "json"])
    assert r.returncode == cli.EXIT_OK


def test_output_dir_with_spaces(tmp_path):
    out = tmp_path / "output with spaces"
    r = run(["-i", str(SAMPLES / "suspicious_sample.json"), "-o", str(out), "-f", "json"])
    assert r.returncode == cli.EXIT_FINDINGS
    assert (out / "report.json").exists()


# =========================================================================
# Real Windows export end-to-end (the file shape v1 could not read)
# =========================================================================

def test_real_shaped_utf16_export_end_to_end(tmp_path):
    frags = [win_event(4625, f"2026-03-04T22:10:{i:02d}.5031704Z",
                       [("TargetUserName", "svc"), ("IpAddress", "203.0.113.9"),
                        ("LogonType", "3")], record_id=1000 + i)
             for i in range(11)]
    frags.append(win_event(1102, "2026-03-04T22:30:00.1234567Z",
                           [("SubjectUserName", "svc")], record_id=2000))
    p = tmp_path / "real.xml"
    p.write_bytes(wevtutil_bytes(frags))

    r = run(["-i", str(p), "-o", str(tmp_path / "out"), "-f", "json", "--summary"])
    assert r.returncode == cli.EXIT_FINDINGS, r.stderr
    data = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
    assert data["metadata"]["events_without_timestamp"] == 0
    assert data["metadata"]["correlations_ran"] is True
    assert any(d["detection_id"] == "CORR-BRUTE" for d in data["detections"])
    assert data["metadata"]["analysis_status"] == "completed"


def test_cli_warns_loudly_when_all_timestamps_missing(tmp_path):
    """v1 printed 'no suspicious findings' and exited 0 in this exact case."""
    p = tmp_path / "nots.json"
    p.write_text('[{"event_id":4624,"computer":"H","event_data":{"TargetUserName":"u"}}]',
                 encoding="utf-8")
    r = run(["-i", str(p), "-o", str(tmp_path / "o"), "-f", "json"])
    assert "WARNING" in r.stdout
    assert "SKIPPED" in r.stdout
    data = json.loads((tmp_path / "o" / "report.json").read_text(encoding="utf-8"))
    assert data["metadata"]["correlations_ran"] is False


# =========================================================================
# Config
# =========================================================================

def test_config_file_changes_thresholds(tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"brute_force_medium": 2, "brute_force_high": 3}), encoding="utf-8")
    events = [{"timestamp": f"2024-01-01T00:0{i}:00Z", "event_id": 4625, "computer": "H",
               "event_data": {"TargetUserName": "u", "IpAddress": "1.2.3.4"}} for i in range(3)]
    log = tmp_path / "l.json"
    log.write_text(json.dumps(events), encoding="utf-8")

    r = run(["-i", str(log), "-o", str(tmp_path / "o"), "-f", "json", "-c", str(cfg)])
    assert r.returncode == cli.EXIT_FINDINGS
    data = json.loads((tmp_path / "o" / "report.json").read_text(encoding="utf-8"))
    assert any(d["detection_id"] == "CORR-BRUTE" for d in data["detections"])
    assert data["metadata"]["analysis_status"] == "completed"


def test_encoding_failure_never_returns_clean_exit(tmp_path):
    """A file that cannot yield events must be exit 1, never a clean exit 0."""
    p = tmp_path / "junk.xml"
    p.write_text("<Root>" + ("<Thing>x</Thing>" * 20) + "</Root>", encoding="utf-8")
    r = run(["-i", str(p), "-o", str(tmp_path / "o"), "-f", "json"])
    assert r.returncode == cli.EXIT_ERROR
    assert "no <Event> elements" in r.stderr
    assert "Traceback" not in r.stderr


def test_parser_error_shows_traceback_only_with_debug(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{ nope", encoding="utf-8")
    normal = run(["-i", str(p)])
    assert normal.returncode == cli.EXIT_ERROR and "Traceback" not in normal.stderr
    debug = run(["-i", str(p), "--debug"])
    assert debug.returncode == cli.EXIT_ERROR and "Traceback" in debug.stderr


def test_config_error_shows_traceback_only_with_debug(tmp_path):
    c = tmp_path / "c.json"
    c.write_text('{"brute_force_medium": -5}', encoding="utf-8")
    normal = run(["-i", str(SAMPLES / "benign_sample.json"), "-c", str(c)])
    assert normal.returncode == cli.EXIT_ERROR and "Traceback" not in normal.stderr
    debug = run(["-i", str(SAMPLES / "benign_sample.json"), "-c", str(c), "--debug"])
    assert "Traceback" in debug.stderr


def test_bad_config_key_is_clean_error(tmp_path):
    cfg = tmp_path / "bad.json"
    cfg.write_text('{"not_a_real_key": 1}', encoding="utf-8")
    r = run(["-i", str(SAMPLES / "benign_sample.json"), "-c", str(cfg)])
    assert r.returncode == cli.EXIT_ERROR and "Unknown config key" in r.stderr


def test_missing_config_file_is_clean_error():
    r = run(["-i", str(SAMPLES / "benign_sample.json"), "-c", "no_such_config.json"])
    assert r.returncode == cli.EXIT_ERROR and "not found" in r.stderr.lower()


def test_analyze_function_directly():
    result = cli.analyze(str(SAMPLES / "suspicious_sample.json"), "low", [])
    assert result.total_events == 19
    assert result.detections and result.incident_story
    assert result.input_sha256
    assert result.correlations_ran is True


# =========================================================================
# In-process coverage of main() dispatch (subprocess tests can't be measured)
# =========================================================================

def test_main_in_process_suspicious(tmp_path):
    """Call main() directly so coverage sees the dispatch/report/exit path."""
    code = cli.main(["-i", str(SAMPLES / "suspicious_sample.json"),
                     "-o", str(tmp_path), "-f", "all", "--summary", "--timeline"])
    assert code == cli.EXIT_FINDINGS
    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "report.csv").exists()
    assert (tmp_path / "report.html").exists()


def test_main_in_process_benign(tmp_path):
    code = cli.main(["-i", str(SAMPLES / "benign_sample.json"),
                     "-o", str(tmp_path), "-f", "json", "--summary"])
    assert code == cli.EXIT_OK


def test_main_in_process_missing_input():
    assert cli.main([]) == cli.EXIT_ERROR


def test_main_in_process_parser_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{ not json", encoding="utf-8")
    assert cli.main(["-i", str(p), "-o", str(tmp_path)]) == cli.EXIT_ERROR


def test_main_in_process_config_error(tmp_path):
    c = tmp_path / "c.json"
    c.write_text('{"brute_force_medium": -1}', encoding="utf-8")
    assert cli.main(["-i", str(SAMPLES / "benign_sample.json"),
                     "-o", str(tmp_path), "-c", str(c)]) == cli.EXIT_ERROR


def test_main_in_process_quiet(tmp_path, capsys):
    code = cli.main(["-i", str(SAMPLES / "suspicious_sample.json"),
                     "-o", str(tmp_path), "-f", "json", "--quiet"])
    assert code == cli.EXIT_FINDINGS
    assert capsys.readouterr().out.strip() == ""


def test_main_in_process_min_severity(tmp_path):
    code = cli.main(["-i", str(SAMPLES / "suspicious_sample.json"),
                     "-o", str(tmp_path), "-f", "json", "--min-severity", "critical"])
    assert code == cli.EXIT_FINDINGS


def test_main_in_process_undated_warns(tmp_path, capsys):
    p = tmp_path / "nots.json"
    p.write_text('[{"event_id":4624,"computer":"H","event_data":{"TargetUserName":"u"}}]',
                 encoding="utf-8")
    cli.main(["-i", str(p), "-o", str(tmp_path)])
    out = capsys.readouterr().out
    assert "WARNING" in out and "SKIPPED" in out


# =========================================================================
# REGRESSION: the final console line must not imply a clean result when
# nothing was actually analyzed.
# =========================================================================

def test_zero_event_run_does_not_print_a_clean_result(tmp_path, capsys):
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    code = cli.main(["-i", str(empty), "-o", str(tmp_path / "o"), "-f", "json"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK, "an empty file is not an execution error"
    assert "NO EVENTS were analyzed" in out
    assert "not a clean result" in out


def test_undated_run_does_not_print_a_clean_result(tmp_path, capsys):
    p = tmp_path / "nots.json"
    p.write_text('[{"event_id":4624,"computer":"H","event_data":{"TargetUserName":"u"}}]',
                 encoding="utf-8")
    cli.main(["-i", str(p), "-o", str(tmp_path / "o"), "-f", "json"])
    out = capsys.readouterr().out
    assert "correlation rules were SKIPPED" in out or "SKIPPED" in out
    assert "not a clean result" in out


def test_normal_clean_run_still_reports_no_findings(tmp_path, capsys):
    """The corrected wording must not fire on a genuinely analyzed clean log."""
    cli.main(["-i", str(SAMPLES / "benign_sample.json"), "-o", str(tmp_path), "-f", "json"])
    out = capsys.readouterr().out
    assert "no suspicious (medium+) findings" in out
    assert "NO EVENTS were analyzed" not in out
