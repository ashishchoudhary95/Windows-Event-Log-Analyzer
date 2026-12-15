"""HTML report search and filtering.

The report is a single self-contained file with no external resources, so the
filter logic is plain JavaScript embedded in the page. That creates one risk
worth testing hard: log content is attacker-controlled, and it now flows into
``data-*`` attributes as well as cell text.

The security design is that the script only ever *reads* pre-escaped attributes
and toggles visibility. It never writes log content into the DOM. These tests
assert both halves: the controls exist and are wired to real values, and no
payload can escape escaping in any of the new places.
"""

from __future__ import annotations

import re
from datetime import datetime

import pytest

from detections import run_detections
from models import AnalysisResult, Detection
from parsers import parse_file
from reports import write_reports
from timeline import build_timeline

# Whole module is output-safety relevant: `pytest -m security` / `-m injection`.
pytestmark = [pytest.mark.security, pytest.mark.injection]


SAMPLES = __import__("pathlib").Path(__file__).resolve().parent.parent / "sample_logs"


def _render(result, tmp_path):
    return write_reports(result, tmp_path, ["html"])["html"].read_text(encoding="utf-8")


def _sample_result(name="suspicious_sample.json"):
    events = parse_file(SAMPLES / name)
    active, suppressed = run_detections(events)
    r = AnalysisResult(input_file=name, input_sha256="a" * 64, input_size_bytes=4096,
                       scan_time=datetime(2024, 1, 1),
                       total_events=len(events), source_events=len(events),
                       detections=active, all_detections=active, suppressed=suppressed)
    r.timeline = build_timeline(active)
    r.incident_story = "story"
    return r


def _detection(**kw):
    base = {"detection_id": "EVTX-TEST", "title": "t", "description": "d",
            "severity": "high", "confidence": "medium", "timestamp": datetime(2024, 1, 1)}
    base.update(kw)
    return Detection(**base)


def _result_with(dets, suppressed=None):
    r = AnalysisResult(input_file="x", scan_time=datetime(2024, 1, 1), total_events=len(dets),
                       detections=dets, all_detections=dets, suppressed=suppressed or [])
    r.timeline = build_timeline(dets)
    r.incident_story = "story"
    return r


# =========================================================================
# Controls exist and are wired
# =========================================================================

@pytest.mark.parametrize("control_id", [
    "f-text", "f-sev", "f-conf", "f-host", "f-user", "f-ip",
    "f-eid", "f-did", "f-mitre", "f-state", "f-sort", "f-reset", "f-count", "f-empty",
])
def test_every_required_control_is_present(tmp_path, control_id):
    assert f'id="{control_id}"' in _render(_sample_result(), tmp_path)


def test_filter_options_are_populated_from_actual_findings(tmp_path):
    html = _render(_sample_result(), tmp_path)
    # The suspicious sample runs on WIN-HOST01 with account 'admin'.
    assert 'value="WIN-HOST01"' in html
    assert 'value="admin"' in html
    assert 'value="EVTX-1102"' in html or 'value="CORR-PS-CLEAR"' in html


def test_every_finding_row_carries_filterable_attributes(tmp_path):
    html = _render(_sample_result(), tmp_path)
    rows = re.findall(r'<tr class="finding"[^>]*>', html)
    assert rows
    for row in rows:
        for attr in ("data-sev", "data-conf", "data-did", "data-state",
                     "data-time", "data-search"):
            assert attr in row


def test_suppressed_findings_are_rendered_and_labelled(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert 'data-state="suppressed"' in html
    assert "Suppressed by" in html, "a reader must see what suppressed each child"


def test_active_and_suppressed_rows_are_distinguishable(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert 'data-state="active"' in html and 'data-state="suppressed"' in html


def test_search_haystack_includes_useful_evidence_fields(tmp_path):
    d = _detection(host="SRV9", user="bob", source_ip="10.1.2.3",
                   evidence="unique-evidence-token", mitre_technique="T1110")
    html = _render(_result_with([d]), tmp_path)
    haystack = re.search(r'data-search="([^"]*)"', html).group(1)
    for term in ("srv9", "bob", "10.1.2.3", "unique-evidence-token", "t1110"):
        assert term in haystack


# =========================================================================
# Security -- log content reaches new places, so re-test escaping there
# =========================================================================

PAYLOADS = [
    "<script>alert('x')</script>",
    "<img src=x onerror=alert(1)>",
    '" onmouseover="alert(1)',
    "'; alert(1); //",
    "</td></tr><tr><td>injected",
    "&lt;script&gt;",
]


def _has_unescaped_markup(html: str) -> bool:
    """True if any payload rendered as REAL markup rather than escaped text.

    Note what is deliberately NOT asserted: that the string "onerror=alert" is
    absent. It legitimately survives inside `&lt;img src=x onerror=alert(1)&gt;`,
    which is inert text. The security property is that the angle brackets and
    quotes are escaped, not that the characters never appear.
    """
    # Strip the report's own (trusted, static) filter script before checking --
    # otherwise its legitimate <script> tag trips the detector.
    body = re.sub(r"<script>.*?</script>", "", html, flags=re.DOTALL)
    return bool(re.search(r"<\s*(script|img|iframe|svg|object|embed)\b", body, re.IGNORECASE))


@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("field", ["host", "user", "source_ip", "evidence", "title"])
def test_payloads_cannot_escape_any_field(tmp_path, payload, field):
    html = _render(_result_with([_detection(**{field: payload})]), tmp_path)
    assert not _has_unescaped_markup(html), f"{field} payload rendered as live markup"
    # Only payloads containing escapable characters can demonstrate escaping;
    # `'; alert(1); //` is already inert as text and needs no transformation.
    if "<" in payload or '"' in payload:
        assert "&lt;" in html or "&quot;" in html, "payload was not escaped at all"


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payloads_in_filter_option_values_are_escaped(tmp_path, payload):
    """Filter <option> values come straight from log data."""
    html = _render(_result_with([_detection(host=payload, user=payload)]), tmp_path)
    options = re.findall(r"<option[^>]*>.*?</option>", html)
    joined = "".join(options)
    assert not _has_unescaped_markup(joined)
    # A raw quote inside value="..." would terminate the attribute early.
    for opt in options:
        value = re.search(r'value="([^"]*)"', opt)
        if value:
            assert "<" not in value.group(1) and ">" not in value.group(1)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payloads_in_data_attributes_are_escaped(tmp_path, payload):
    """A quote escaping data-search would break out of the attribute."""
    html = _render(_result_with([_detection(evidence=payload, host=payload)]), tmp_path)
    for row in re.findall(r'<tr class="finding"[^>]*>', html):
        quotes = row.count('"')
        assert quotes % 2 == 0, f"unbalanced quotes suggest attribute escape: {row[:200]}"


def test_command_line_payload_is_safe(tmp_path):
    evil = "powershell -enc AAA <script>alert('cmd')</script> \" onload=\"x"
    html = _render(_result_with([_detection(evidence=evil)]), tmp_path)
    assert "<script>alert('cmd')" not in html
    assert 'onload="x' not in html


def test_task_content_payload_is_safe(tmp_path):
    evil = "<Task><Exec><Command><script>alert(1)</script></Command></Exec></Task>"
    html = _render(_result_with([_detection(evidence=evil)]), tmp_path)
    assert "<script>alert(1)" not in html


def test_suppressed_finding_payload_is_safe(tmp_path):
    d = _detection(host="<script>alert('supp')</script>")
    d.suppressed_by = "CORR-TEST"
    html = _render(_result_with([], suppressed=[d]), tmp_path)
    assert "<script>alert('supp')" not in html


def test_report_loads_no_external_resources(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert not re.search(r'(src|href)\s*=\s*"https?://', html)
    assert "cdn." not in html
    assert "@import" not in html


def test_script_does_not_use_dangerous_apis(tmp_path):
    html = _render(_sample_result(), tmp_path)
    script = html[html.index("<script>"):]
    for api in ("eval(", "new Function", "document.write", "insertAdjacentHTML"):
        assert api not in script, f"unsafe API in filter script: {api}"
    # innerHTML must not be ASSIGNED to (a comment mentioning it is fine).
    assert not re.search(r"innerHTML\s*=", script)


# =========================================================================
# Accessibility and degradation
# =========================================================================

def test_controls_have_accessible_labels(tmp_path):
    html = _render(_sample_result(), tmp_path)
    for control_id in ("f-text", "f-sev", "f-conf", "f-host", "f-user", "f-ip",
                       "f-eid", "f-did", "f-mitre", "f-state", "f-sort"):
        assert (f'for="{control_id}"' in html) or ("aria-label" in html)
    assert 'aria-live="polite"' in html, "result count must be announced"
    assert 'role="search"' in html


def test_report_is_readable_without_javascript(tmp_path):
    """Rows must render visible by default; JS only ever hides them."""
    html = _render(_sample_result(), tmp_path)
    rows = re.findall(r'<tr class="finding"[^>]*>', html)
    assert rows
    # A literal `hidden` ATTRIBUTE would hide the row without JS. The word may
    # legitimately appear inside data-search (e.g. "powershell -w hidden"), so
    # match the attribute position specifically.
    for row in rows:
        # Strip quoted attribute VALUES first: data-search legitimately contains
        # the word "hidden" (e.g. from `powershell -w hidden`), and a naive scan
        # would read that as a `hidden` attribute on the row.
        skeleton = re.sub(r'"[^"]*"', '""', row)
        assert not re.search(r"\shidden(\s|>|=)", skeleton), \
            "rows must render visible without JavaScript"


def test_print_layout_hides_controls_and_shows_all_rows(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert "@media print" in html
    printed = html[html.index("@media print"):html.index("@media print") + 200]
    assert "filters" in printed and "display:none" in printed


def test_empty_result_message_exists(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert 'id="f-empty"' in html
    assert "No findings match the current filters" in html


# =========================================================================
# Scale
# =========================================================================

def test_large_report_renders_in_reasonable_time_and_size(tmp_path):
    import time
    dets = [_detection(detection_id=f"D-{i % 9}", host=f"H{i % 25}", user=f"u{i % 40}",
                       source_ip=f"10.0.{i % 250}.1", evidence=f"evidence {i}",
                       event_id=4625, mitre_technique="T1110")
            for i in range(2000)]
    start = time.perf_counter()
    html = _render(_result_with(dets), tmp_path)
    elapsed = time.perf_counter() - start
    assert elapsed < 10.0, f"rendering 2000 findings took {elapsed:.1f}s"
    assert html.count('class="finding"') == 2000
    # Filter dropdowns must summarize, not list one option per finding.
    assert html.count("<option") < 400


def test_filter_summary_reports_totals(tmp_path):
    html = _render(_sample_result(), tmp_path)
    assert 'id="f-count"' in html
    assert "Risk score" in html
    assert "Status" in html or "analysis_status" in html or "status" in html.lower()


# =========================================================================
# REGRESSION: the header must not expose the operator's local path
# =========================================================================

@pytest.mark.regression
def test_header_shows_filename_not_full_path(tmp_path):
    """A real run put C:\\Users\\<name>\\... at the very top of the report --
    precisely the region someone screenshots for a portfolio."""
    r = _sample_result()
    r.input_file = "C:\\Users\\someone\\Documents\\exports\\security.xml"
    html = _render(r, tmp_path)
    header = html[html.index("<header>"):html.index("</header>")]
    assert "security.xml" in header
    assert "Users" not in header and "Documents" not in header


@pytest.mark.regression
def test_full_path_is_still_available_in_provenance(tmp_path):
    """Presentation only: nothing forensic may be lost."""
    r = _sample_result()
    r.input_file = "C:\\Users\\someone\\Documents\\exports\\security.xml"
    html = _render(r, tmp_path)
    assert "Provenance" in html
    body = html[html.index("</header>"):]
    assert "Users" in body, "the full path must remain recoverable in provenance"


def test_provenance_section_lists_key_technical_metadata(tmp_path):
    html = _render(_sample_result(), tmp_path)
    for label in ("Input SHA-256", "Analysis status", "Ruleset version",
                  "Schema version", "Correlations ran", "Risk-score basis"):
        assert label in html, f"provenance is missing {label}"


@pytest.mark.security
def test_provenance_values_are_escaped(tmp_path):
    r = _sample_result()
    r.input_file = "<script>alert('prov')</script>.xml"
    html = _render(r, tmp_path)
    assert "<script>alert('prov')" not in html
