"""Report generation: JSON (machine-readable), CSV (analyst-friendly), and a
self-contained HTML report (executive-readable).

Two safety properties are enforced here and covered by tests:

* **HTML escaping** -- every user-controlled value (host, user, IP, command
  line, evidence, title) passes through :func:`_esc`. Log content is attacker
  controlled: a username can contain ``<script>``.
* **CSV formula-injection defence** -- a cell beginning ``=``, ``+``, ``-``,
  ``@``, tab or CR is prefixed with an apostrophe. Otherwise a username like
  ``=cmd|'/C calc'!A1`` executes when the analyst opens the CSV in Excel
  (CWE-1236). A security tool must not hand its user a loaded gun.
"""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from config import RULESET_VERSION, SCHEMA_VERSION
from models import AnalysisResult

__version__ = "5.0.0"

LIMITATIONS = [
    "Analyzes exported/sample logs only. Read-only: no live monitoring, collection, blocking, or response.",
    "Detection is rule-based and NOT exhaustive. It covers a limited set of event IDs and will miss "
    "techniques it has no rule for. It cannot prove the absence of an intrusion.",
    "Keyword-based rules (PowerShell, process command lines) are shallow and evadable by obfuscation.",
    "MITRE ATT&CK mappings are indicative. See 'mitre_mapping_basis' on each finding: 'event_observed' "
    "means the event merely happened, not that the technique was confirmed.",
    "Correlation is time-based. Events that follow one another are not proof of causation.",
    "Correlation rules require parseable timestamps; undated events are excluded and reported in metadata.",
    "Findings require analyst validation against other telemetry (EDR, SIEM, network).",
    "This is not a SIEM, EDR, or antivirus and does not replace them.",
]

SEVERITY_COLORS = {
    "critical": "#7c1d1d",
    "high": "#b91c1c",
    "medium": "#c2740c",
    "low": "#2563a8",
}

BASIS_LABEL = {
    "event_observed": "event observed (no abuse implied)",
    "technique_possible": "consistent with technique",
    "technique_likely": "technique likely (multi-signal)",
}


# ---------------------------------------------------------------------------
# Metadata / provenance
# ---------------------------------------------------------------------------

def _metadata(result: AnalysisResult) -> dict:
    """Full provenance: enough to reproduce the run, without leaking allow-list
    contents (which can name real accounts and IPs)."""
    meta = {
        "schema_version": SCHEMA_VERSION,
        "tool": "EventLog-Analyzer",
        "version": __version__,
        "ruleset_version": RULESET_VERSION,
        "analysis_status": result.analysis_status,
        "input_file": result.input_file,
        "input_sha256": result.input_sha256,
        "input_size_bytes": result.input_size_bytes,
        "scan_time": (result.scan_time or datetime.now()).isoformat(),
        "source_events_read": result.source_events,
        "duplicate_events_dropped": result.duplicate_events,
        "total_events_parsed": result.total_events,
        "events_without_timestamp": result.events_without_timestamp,
        "correlations_ran": result.correlations_ran,
        "timestamp_assumption": "Windows XML SystemTime is UTC; naive CSV/JSON "
                                "timestamps are treated as UTC.",
        "min_severity_filter": result.min_severity,
        "total_active_findings": len(result.all_detections or result.detections),
        "displayed_findings": len(result.detections),
        "suppressed_findings": len(result.suppressed),
        "allowlist_suppressed_findings": len(result.allowlist_suppressed),
        "severity_counts": result.severity_counts,
        "severity_counts_all": result.severity_counts_all,
        "risk_score": result.risk_score,
        "risk_score_basis": "all active (unsuppressed) findings, independent of "
                            "--min-severity display filtering",
    }
    meta.update(result.config_provenance or {})
    return meta


def _config_notice(result: AnalysisResult) -> str:
    """A prominent statement of how tuning affected THIS report.

    Provenance buried in metadata is not enough: a reader skimming the summary
    must be told that a non-default configuration was applied and what it hid.
    """
    prov = result.config_provenance or {}
    parts: list = []

    hidden = len(result.allowlist_suppressed)
    if hidden:
        ids = sorted({d.detection_id for d in result.allowlist_suppressed})
        parts.append(
            f"ALLOW-LIST ACTIVE: {hidden} finding(s) were excluded from this report "
            f"({', '.join(ids)}). They are retained in full under "
            "'allowlist_suppressed_detections'."
        )
    for warning in prov.get("config_warnings", []):
        parts.append(warning)

    deviations = prov.get("config_deviations_from_default") or {}
    if deviations and not parts:
        parts.append(
            "Non-default configuration applied: "
            + ", ".join(sorted(deviations)) + "."
        )
    return " ".join(parts)


def _warning_text(result: AnalysisResult) -> str:
    if result.total_events == 0:
        return ("No events were parsed from this input. This is NOT evidence that nothing "
                "happened -- verify the file is a Windows Event Log export.")
    if result.total_events and not result.correlations_ran:
        return (
            f"WARNING: all {result.total_events} events lack usable timestamps. Every correlation "
            "rule was SKIPPED. Do not read this report as evidence that nothing happened."
        )
    if result.events_without_timestamp:
        return (
            f"Note: {result.events_without_timestamp} of {result.total_events} events had unparseable "
            "timestamps and were excluded from correlation."
        )
    return ""


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def _atomic_write(path: Path, text: str) -> Path:
    """Write via a temp file + rename, so a failure never leaves a truncated or
    half-written report that an analyst might trust."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return path


def write_json(result: AnalysisResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": _metadata(result),
        "warning": _warning_text(result),
        "config_notice": _config_notice(result),
        "incident_story": result.incident_story,
        "detections": [d.to_dict() for d in result.detections],
        "suppressed_detections": [d.to_dict() for d in result.suppressed],
        # Findings removed by the ALLOW-LIST, retained in full. A reader can see
        # precisely what tuning hid, rather than trusting that it was harmless.
        "allowlist_suppressed_detections": [d.to_dict() for d in result.allowlist_suppressed],
        "timeline": result.timeline,
        "parser_warnings": list(result.parser_warnings),
        "limitations": LIMITATIONS,
    }
    path = output_dir / "report.json"
    return _atomic_write(path, json.dumps(payload, indent=2))


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

CSV_COLUMNS = [
    "timestamp", "severity", "confidence", "detection_id", "title", "event_id",
    "event_count", "host", "user", "source_ip", "mitre_technique", "mitre_tactic",
    "mitre_mapping_basis", "linkage", "evidence", "recommended_first_step",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236).

    Log fields are attacker-controlled: a username of ``=cmd|'/C calc'!A1`` will
    execute if Excel treats the cell as a formula. Prefixing an apostrophe forces
    Excel to treat it as text.
    """
    s = "" if value is None else str(value)
    if s[:1] in _FORMULA_PREFIXES:
        return "'" + s
    return s


def write_csv(result: AnalysisResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "report.csv"
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)
        for d in result.detections:
            row = [
                d.iso_time, d.severity, d.confidence, d.detection_id, d.title,
                d.event_id if d.event_id is not None else "",
                d.event_count, d.host or "", d.user or "", d.source_ip or "",
                d.mitre_technique, d.mitre_tactic, d.mapping_basis, d.linkage,
                d.evidence, d.recommended_first_step,
            ]
            writer.writerow([_csv_safe(v) for v in row])
    tmp.replace(path)
    return path


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

def _esc(value: Any) -> str:
    """Escape EVERY user-controlled value. Log content is attacker-controlled."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _badge(severity: str) -> str:
    color = SEVERITY_COLORS.get((severity or "").lower(), "#555")
    return f'<span class="badge" style="background:{color}">{_esc((severity or "").upper())}</span>'


def _style() -> str:
    return """<style>
  :root { --panel:#fff; --ink:#1f2937; --muted:#64748b; --line:#e2e8f0; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
         color:var(--ink); background:#f1f5f9; line-height:1.5; }
  header { background:linear-gradient(135deg,#0f172a,#1e3a5f); color:#fff; padding:28px 32px; }
  header h1 { margin:0 0 4px; font-size:24px; }
  header .sub { color:#cbd5e1; font-size:13px; word-break:break-all; }
  main { max-width:1120px; margin:0 auto; padding:24px 20px 60px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:10px;
            padding:20px 22px; margin:18px 0; }
  h2 { font-size:16px; margin:0 0 14px; padding-bottom:8px; border-bottom:1px solid var(--line);
       text-transform:uppercase; letter-spacing:.6px; color:#334155; }
  .warn { background:#fef2f2; border-left:4px solid #b91c1c; color:#7f1d1d; padding:12px 14px;
          border-radius:6px; margin:0 0 14px; font-weight:600; }
  .tuned { background:#fffbeb; border-left:4px solid #c2740c; color:#78350f; padding:12px 14px;
           border-radius:6px; margin:0 0 14px; font-size:13px; }
  .filters { background:#f8fafc; border:1px solid var(--line); border-radius:8px;
             padding:12px 14px; margin:0 0 14px; }
  .frow { display:flex; flex-wrap:wrap; gap:8px 14px; align-items:center; margin-bottom:8px; }
  .frow label { font-size:12px; font-weight:600; color:#475569; }
  .frow input, .frow select { font:inherit; font-size:13px; padding:4px 6px;
             border:1px solid #cbd5e1; border-radius:5px; background:#fff; color:var(--ink); }
  .frow input[type=search] { min-width:280px; }
  .frow button { font:inherit; font-size:13px; padding:5px 12px; border:1px solid #cbd5e1;
             border-radius:5px; background:#fff; cursor:pointer; }
  .frow button:hover { background:#f1f5f9; }
  .frow input:focus, .frow select:focus, .frow button:focus { outline:2px solid #2563a8;
             outline-offset:1px; }
  .prov { margin-top:14px; }
  .prov summary { font-size:13px; color:#334155; }
  .provtable { margin-top:8px; font-size:12px; }
  .provtable th { width:210px; text-align:left; background:#f8fafc; font-weight:600;
             text-transform:none; letter-spacing:0; color:#334155; }
  .fcount { margin:4px 0 0; font-size:12px; color:var(--muted); }
  .suppnote { font-size:11px; color:#78350f; background:#fffbeb; border-radius:4px;
             padding:3px 6px; margin-top:4px; display:inline-block; }
  tr.finding[hidden] { display:none; }
  @media print { .filters { display:none; } tr.finding[hidden] { display:table-row !important; } }
  .cards { display:flex; gap:12px; flex-wrap:wrap; }
  .card { flex:1; min-width:120px; border-radius:10px; padding:16px; color:#fff; }
  .card .n { font-size:30px; font-weight:700; }
  .card .l { font-size:12px; text-transform:uppercase; letter-spacing:.6px; opacity:.9; }
  .story { font-size:15px; background:#f8fafc; border-left:4px solid #1e3a5f; padding:14px 16px;
           border-radius:6px; }
  .badge { display:inline-block; color:#fff; font-size:11px; font-weight:700; padding:2px 8px;
           border-radius:10px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { background:#f8fafc; font-size:11px; text-transform:uppercase; color:#475569; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px;
          word-break:break-word; }
  .tl { list-style:none; margin:0; padding:0; }
  .tl li { position:relative; padding:10px 0 12px 22px; border-left:2px solid var(--line); margin-left:6px; }
  .tl li::before { content:''; position:absolute; left:-7px; top:14px; width:12px; height:12px;
                   border-radius:50%; background:#1e3a5f; border:2px solid #fff; }
  .tl .t { font-family:ui-monospace,monospace; font-size:12px; color:var(--muted); }
  .mitre { display:inline-block; background:#eef2ff; color:#3730a3; font-size:11px; padding:1px 7px;
           border-radius:6px; font-family:ui-monospace,monospace; }
  .basis { font-size:11px; color:var(--muted); font-style:italic; }
  ul.steps { margin:6px 0 0; padding-left:18px; font-size:13px; color:#334155; }
  .muted { color:var(--muted); font-size:12px; }
  footer { max-width:1120px; margin:0 auto; padding:0 20px 40px; color:var(--muted); font-size:12px; }
  summary { cursor:pointer; font-weight:600; }
</style>"""


def _display_name(path: Any) -> str:
    """Just the filename, for the report header.

    A full path leaks the operating user: a real run shows
    ``C:\\Users\\<name>\\Documents\\export.xml`` at the very top of the report, which
    is exactly the region someone screenshots for a portfolio. The complete path
    is still recorded in the provenance section and in the JSON metadata, so
    nothing forensic is lost -- this is presentation, not redaction.
    """
    text = "" if path is None else str(path)
    if not text:
        return ""
    return text.replace("\\", "/").rstrip("/").split("/")[-1] or text


def _provenance_html(result: AnalysisResult) -> str:
    """Collapsed technical detail, so the top of the report stays readable."""
    meta = _metadata(result)
    rows = [
        ("Input file (full path)", meta.get("input_file")),
        ("Input SHA-256", meta.get("input_sha256")),
        ("Input size (bytes)", meta.get("input_size_bytes")),
        ("Scan time", meta.get("scan_time")),
        ("Analysis status", meta.get("analysis_status")),
        ("Tool version", meta.get("version")),
        ("Ruleset version", meta.get("ruleset_version")),
        ("Schema version", meta.get("schema_version")),
        ("Source events read", meta.get("source_events_read")),
        ("Duplicate events dropped", meta.get("duplicate_events_dropped")),
        ("Unique events analyzed", meta.get("total_events_parsed")),
        ("Events without timestamp", meta.get("events_without_timestamp")),
        ("Correlations ran", meta.get("correlations_ran")),
        ("Timestamp assumption", meta.get("timestamp_assumption")),
        ("Minimum severity filter", meta.get("min_severity_filter")),
        ("Risk-score basis", meta.get("risk_score_basis")),
        ("Configuration applied", meta.get("config_applied")),
        ("Configuration SHA-256", meta.get("config_sha256") or "(defaults)"),
        ("Redacted", meta.get("redacted", False)),
    ]
    body = "".join(
        f"<tr><th scope='row'>{_esc(label)}</th><td class='mono'>{_esc(value)}</td></tr>"
        for label, value in rows if value not in (None, "")
    )
    return ("<details class='prov'><summary>Provenance &amp; technical metadata</summary>"
            f"<table class='provtable'>{body}</table></details>")


def _cards(result: AnalysisResult) -> str:
    c = result.severity_counts
    out = [
        f'<div class="card" style="background:#0f172a"><div class="n">{result.risk_score}</div>'
        f'<div class="l">Risk score</div></div>',
        f'<div class="card" style="background:#334155"><div class="n">{result.total_events}</div>'
        f'<div class="l">Events parsed</div></div>',
        f'<div class="card" style="background:#475569"><div class="n">{len(result.detections)}</div>'
        f'<div class="l">Findings</div></div>',
    ]
    for sev in ("critical", "high", "medium", "low"):
        out.append(
            f'<div class="card" style="background:{SEVERITY_COLORS[sev]}"><div class="n">{c[sev]}</div>'
            f'<div class="l">{sev}</div></div>'
        )
    return '<div class="cards">' + "".join(out) + "</div>"


def _timeline_html(result: AnalysisResult) -> str:
    if not result.timeline:
        return '<p class="muted">No timeline entries.</p>'
    items = []
    for r in result.timeline:
        mitre = ""
        if r.get("mitre_technique"):
            mitre = (f'<span class="mitre">{_esc(r["mitre_technique"])}</span> '
                     f'<span class="basis">{_esc(BASIS_LABEL.get(r.get("mitre_mapping_basis"), ""))}</span>')
        meta = " · ".join(x for x in [
            f'user {_esc(r["user"])}' if r.get("user") else "",
            f'host {_esc(r["host"])}' if r.get("host") else "",
            f'ip {_esc(r["source_ip"])}' if r.get("source_ip") else "",
            f'{_esc(r["event_count"])} events' if r.get("event_count", 1) > 1 else "",
        ] if x)
        items.append(
            f'<li><div class="t">{_esc(r["time"])}</div>'
            f'<div>{_badge(r["severity"])} <strong>{_esc(r["title"])}</strong></div>'
            f'<div class="muted">{meta}</div>'
            f'<div>{_esc(r["explanation"])} {mitre}</div>'
            f'<div class="mono muted">{_esc(r["evidence"])}</div></li>'
        )
    return '<ul class="tl">' + "".join(items) + "</ul>"


def _filter_controls(result: AnalysisResult) -> str:
    """Filter widgets, populated from the values actually present in this report.

    Option values come from log data, so every one is escaped. They are inserted
    as element TEXT and as quoted attributes -- never as raw markup.
    """
    everything = list(result.detections) + list(result.suppressed)

    def options(values, label):
        opts = "".join(f'<option value="{_esc(v)}">{_esc(v)}</option>'
                       for v in sorted({str(x) for x in values if x}))
        return opts or f'<option value="" disabled>no {label}</option>'

    return f"""
<div class="filters" role="search">
  <div class="frow">
    <label for="f-text">Search</label>
    <input type="search" id="f-text" placeholder="title, evidence, user, host, IP&hellip;"
           aria-label="Free text search across findings" autocomplete="off">
  </div>
  <div class="frow">
    <label for="f-sev">Severity</label>
    <select id="f-sev" aria-label="Filter by severity">
      <option value="">any</option><option value="critical">critical</option>
      <option value="high">high</option><option value="medium">medium</option>
      <option value="low">low</option>
    </select>

    <label for="f-conf">Confidence</label>
    <select id="f-conf" aria-label="Filter by confidence">
      <option value="">any</option><option value="high">high</option>
      <option value="medium">medium</option><option value="low">low</option>
    </select>

    <label for="f-host">Host</label>
    <select id="f-host" aria-label="Filter by host">
      <option value="">any</option>{options((d.host for d in everything), "hosts")}
    </select>

    <label for="f-user">User</label>
    <select id="f-user" aria-label="Filter by user">
      <option value="">any</option>{options((d.user for d in everything), "users")}
    </select>

    <label for="f-ip">Source IP</label>
    <select id="f-ip" aria-label="Filter by source IP">
      <option value="">any</option>{options((d.source_ip for d in everything), "IPs")}
    </select>
  </div>
  <div class="frow">
    <label for="f-eid">Event ID</label>
    <select id="f-eid" aria-label="Filter by Windows Event ID">
      <option value="">any</option>{options((d.event_id for d in everything), "event IDs")}
    </select>

    <label for="f-did">Detection</label>
    <select id="f-did" aria-label="Filter by detection rule">
      <option value="">any</option>{options((d.detection_id for d in everything), "rules")}
    </select>

    <label for="f-mitre">MITRE</label>
    <select id="f-mitre" aria-label="Filter by MITRE ATT&amp;CK technique">
      <option value="">any</option>{options((d.mitre_technique for d in everything), "techniques")}
    </select>

    <label for="f-state">Show</label>
    <select id="f-state" aria-label="Show active or suppressed findings">
      <option value="active">active only</option>
      <option value="all">active + suppressed</option>
      <option value="suppressed">suppressed only</option>
    </select>

    <label for="f-sort">Sort</label>
    <select id="f-sort" aria-label="Sort findings">
      <option value="time">time</option>
      <option value="severity">severity</option>
      <option value="confidence">confidence</option>
    </select>

    <button type="button" id="f-reset">Reset filters</button>
  </div>
  <p class="fcount" id="f-count" role="status" aria-live="polite"></p>
</div>"""


def _finding_row(d, suppressed: bool = False) -> str:
    """One findings-table row.

    Every field is escaped. The searchable text is duplicated into a
    ``data-search`` attribute so filtering never has to read or rebuild markup.
    """
    mitre = (f'<span class="mitre">{_esc(d.mitre_technique)}</span>'
             if d.mitre_technique else '<span class="muted">none</span>')
    basis = f'<div class="basis">{_esc(BASIS_LABEL.get(d.mapping_basis, d.mapping_basis))}</div>'
    steps = "".join(f"<li>{_esc(s)}</li>" for s in d.investigation_steps)
    causes = "".join(f"<li>{_esc(c)}</li>" for c in d.possible_causes)
    ip_html = f'<div class="muted">{_esc(d.source_ip)}</div>' if d.source_ip else ""

    supp_note = ""
    if suppressed:
        supp_note = (f'<div class="suppnote">Suppressed by '
                     f'<strong>{_esc(d.suppressed_by)}</strong> &mdash; retained for audit, '
                     "excluded from headline counts.</div>")

    haystack = " ".join(str(x) for x in (
        d.title, d.detection_id, d.description, d.evidence, d.host, d.user,
        d.source_ip, d.event_id, d.mitre_technique, d.severity, d.confidence,
        d.severity_reason, d.confidence_reason) if x)

    return (
        f'<tr class="finding" data-sev="{_esc(d.severity)}" data-conf="{_esc(d.confidence)}" '
        f'data-host="{_esc(d.host or "")}" data-user="{_esc(d.user or "")}" '
        f'data-ip="{_esc(d.source_ip or "")}" data-eid="{_esc(d.event_id or "")}" '
        f'data-did="{_esc(d.detection_id)}" data-mitre="{_esc(d.mitre_technique or "")}" '
        f'data-state="{"suppressed" if suppressed else "active"}" '
        f'data-time="{_esc(d.iso_time)}" data-search="{_esc(haystack.lower())}">'
        f"<td>{_badge(d.severity)}<div class='muted'>conf: {_esc(d.confidence)}</div></td>"
        f"<td>{_esc(d.title)}<div class='muted'>{_esc(d.detection_id)} &middot; "
        f"evt {_esc(d.event_id)}</div>{supp_note}</td>"
        f"<td class='mono'>{_esc(d.iso_time)}</td>"
        f"<td>{_esc(d.host)}<div class='muted'>{_esc(d.user)}</div>{ip_html}</td>"
        f"<td>{mitre}<div class='muted'>{_esc(d.mitre_tactic)}</div>{basis}</td>"
        f"<td><div class='mono'>{_esc(d.evidence)}</div>"
        f"<details><summary>Guidance</summary>"
        f"<div><strong>Why this severity:</strong> {_esc(d.severity_reason)}</div>"
        f"<div><strong>Why this confidence:</strong> {_esc(d.confidence_reason)}</div>"
        f"<div><strong>First step:</strong> {_esc(d.recommended_first_step)}</div>"
        f"<div><strong>Benign causes:</strong><ul class='steps'>{causes}</ul></div>"
        f"<div><strong>Investigate:</strong><ul class='steps'>{steps}</ul></div>"
        f"</details></td></tr>"
    )


def _findings_html(result: AnalysisResult) -> str:
    if not result.detections and not result.suppressed:
        return '<p class="muted">No findings.</p>'
    rows = "".join(_finding_row(d) for d in result.detections)
    rows += "".join(_finding_row(d, suppressed=True) for d in result.suppressed)
    return (_filter_controls(result)
            + "<table id='findings'><thead><tr><th>Severity</th><th>Finding</th>"
              "<th>Time (UTC)</th><th>Host / User / IP</th><th>MITRE</th>"
              "<th>Evidence &amp; guidance</th></tr></thead>"
              f"<tbody>{rows}</tbody></table>"
              '<p class="muted" id="f-empty" hidden>No findings match the current filters. '
              'Use <em>Reset filters</em> to show everything again.</p>')


def _filter_script() -> str:
    """Filtering logic: vanilla JS, no dependencies, no network, no eval.

    Security design: this script only ever reads pre-escaped ``data-*``
    attributes and toggles ``hidden``/row order. It never writes log content into
    the DOM, so there is no path from attacker-controlled log data to markup.
    The only text it sets is a numeric count, via ``textContent``.

    Without JavaScript the report degrades to a plain table with every finding
    visible, which is the safe default for printing and for archival.
    """
    return r"""<script>
(function () {
  "use strict";
  var SEV = { critical: 4, high: 3, medium: 2, low: 1, "": 0 };
  var CONF = { high: 3, medium: 2, low: 1, "": 0 };
  var table = document.getElementById("findings");
  if (!table) { return; }
  var body = table.tBodies[0];
  var rows = Array.prototype.slice.call(body.querySelectorAll("tr.finding"));
  var ids = ["f-text","f-sev","f-conf","f-host","f-user","f-ip","f-eid","f-did","f-mitre","f-state","f-sort"];
  var el = {};
  ids.forEach(function (id) { el[id] = document.getElementById(id); });
  var count = document.getElementById("f-count");
  var empty = document.getElementById("f-empty");

  function matches(row) {
    var state = el["f-state"].value;
    var rowState = row.getAttribute("data-state");
    if (state === "active" && rowState !== "active") { return false; }
    if (state === "suppressed" && rowState !== "suppressed") { return false; }
    var pairs = [["f-sev","data-sev"],["f-conf","data-conf"],["f-host","data-host"],
                 ["f-user","data-user"],["f-ip","data-ip"],["f-eid","data-eid"],
                 ["f-did","data-did"],["f-mitre","data-mitre"]];
    for (var i = 0; i < pairs.length; i++) {
      var want = el[pairs[i][0]].value;
      if (want && row.getAttribute(pairs[i][1]) !== want) { return false; }
    }
    var q = el["f-text"].value.trim().toLowerCase();
    if (q) {
      var hay = row.getAttribute("data-search") || "";
      var terms = q.split(/\s+/);
      for (var t = 0; t < terms.length; t++) {
        if (hay.indexOf(terms[t]) === -1) { return false; }
      }
    }
    return true;
  }

  function sortRows(visible) {
    var mode = el["f-sort"].value;
    visible.sort(function (a, b) {
      if (mode === "severity") {
        return (SEV[b.getAttribute("data-sev")] || 0) - (SEV[a.getAttribute("data-sev")] || 0);
      }
      if (mode === "confidence") {
        return (CONF[b.getAttribute("data-conf")] || 0) - (CONF[a.getAttribute("data-conf")] || 0);
      }
      return (a.getAttribute("data-time") || "").localeCompare(b.getAttribute("data-time") || "");
    });
    var frag = document.createDocumentFragment();
    visible.forEach(function (r) { frag.appendChild(r); });
    body.appendChild(frag);
  }

  function apply() {
    var shown = [];
    for (var i = 0; i < rows.length; i++) {
      var ok = matches(rows[i]);
      rows[i].hidden = !ok;
      if (ok) { shown.push(rows[i]); }
    }
    sortRows(shown);
    // textContent, never innerHTML: nothing from the log reaches the DOM here.
    count.textContent = "Showing " + shown.length + " of " + rows.length + " finding(s).";
    empty.hidden = shown.length !== 0;
  }

  ids.forEach(function (id) {
    var node = el[id];
    if (!node) { return; }
    node.addEventListener("input", apply);
    node.addEventListener("change", apply);
  });
  document.getElementById("f-reset").addEventListener("click", function () {
    ids.forEach(function (id) {
      if (id === "f-state") { el[id].value = "active"; }
      else if (id === "f-sort") { el[id].value = "time"; }
      else { el[id].value = ""; }
    });
    apply();
  });
  apply();
})();
</script>"""


def write_html(result: AnalysisResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    meta = _metadata(result)
    warn = _warning_text(result)
    warn_html = f'<div class="warn">{_esc(warn)}</div>' if warn else ""
    notice = _config_notice(result)
    notice_html = f'<div class="tuned">{_esc(notice)}</div>' if notice else ""
    limits = "".join(f"<li>{_esc(x)}</li>" for x in LIMITATIONS)
    suppressed_note = ""
    if result.suppressed:
        suppressed_note = (
            f'<p class="muted">{len(result.suppressed)} finding(s) were suppressed as duplicates '
            "because a correlation rule already reports the same behaviour. They remain in the JSON "
            "report under <span class='mono'>suppressed_detections</span> for traceability.</p>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<!-- Browsers cache local file:// pages aggressively, so a plain refresh after
     re-running the tool would show the OLD report. These headers force a
     re-read from disk. The "Scanned" timestamp below is the freshness check. -->
<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">
<meta http-equiv="Pragma" content="no-cache">
<meta http-equiv="Expires" content="0">
<title>EventLog-Analyzer Report</title>
{_style()}
</head><body>
<header>
  <h1>EventLog-Analyzer &mdash; Incident Report</h1>
  <div class="sub">Input: {_esc(_display_name(meta['input_file']))} &nbsp;·&nbsp;
  SHA-256: {_esc(meta['input_sha256'][:16])}&hellip; &nbsp;·&nbsp;
  Scanned: {_esc(meta['scan_time'])} &nbsp;·&nbsp; tool v{_esc(meta['version'])} /
  rules v{_esc(meta['ruleset_version'])} &nbsp;·&nbsp; read-only investigation assistant</div>
</header>
<main>
  <section>
    <h2>Executive summary</h2>
    {warn_html}
    {notice_html}
    {_cards(result)}
    {suppressed_note}
  </section>
  <section>
    <h2>Incident story</h2>
    <div class="story">{_esc(result.incident_story)}</div>
  </section>
  <section>
    <h2>Incident timeline</h2>
    {_timeline_html(result)}
  </section>
  <section>
    <h2>Findings &amp; recommended investigation steps</h2>
    {_findings_html(result)}
  </section>
  <section>
    <h2>Limitations</h2>
    <ul class="steps">{limits}</ul>
    {_provenance_html(result)}
  </section>
</main>
<footer>
  Generated by EventLog-Analyzer v{_esc(meta['version'])} (ruleset {_esc(meta['ruleset_version'])}).
  MITRE ATT&amp;CK references are indicative, not exhaustive or confirmed.
  Review this report before sharing &mdash; it may contain usernames, hostnames, and IP addresses.
</footer>
{_filter_script()}
</body></html>"""
    path = output_dir / "report.html"
    return _atomic_write(path, doc)


def write_reports(result: AnalysisResult, output_dir: Path, formats: list) -> dict:
    """Write the requested formats. ``formats`` may contain json/csv/html/all.

    The whole set is written ALL-OR-NOTHING. Individual writers are already
    atomic (temp file + rename), but that is not sufficient on its own: with
    ``--format all``, a failure part-way through used to leave report.json and
    report.csv on disk alongside a non-zero exit code. A later reader -- or a
    script globbing for report.json -- would find those files and trust them,
    with no indication the run had failed.

    So if any writer raises, everything this call created is removed before the
    error propagates. Files that already existed from a previous successful run
    are left alone; only artefacts of the failed run are cleaned up.
    """
    output_dir = Path(output_dir)
    wanted = {"json", "csv", "html"} if "all" in formats else set(formats)

    writers = (("json", write_json), ("csv", write_csv), ("html", write_html))
    written: dict = {}
    try:
        for name, writer in writers:
            if name in wanted:
                written[name] = writer(result, output_dir)
    except Exception:
        for path in written.values():
            try:
                Path(path).unlink()
            except OSError:
                pass          # best effort: the original error is what matters
        raise
    return written
