#!/usr/bin/env python3
"""EventLog-Analyzer -- a safe, read-only Windows Event Log investigation assistant.

Reads exported Windows Event Log data (XML / CSV / JSON, and .evtx when
``python-evtx`` is installed), applies rule-based detections and correlations,
reconstructs an incident timeline, and writes JSON/CSV/HTML reports plus a
plain-language incident story.

This tool never touches a live system. It does not monitor, block, disable,
delete, or modify anything. It only reads the file you point it at.

Exit codes:
    0  scan completed, no suspicious (medium+) findings
    1  an error occurred
    2  scan completed with suspicious (medium+) findings
"""

from __future__ import annotations

import argparse
import logging
import sys
import traceback
from datetime import datetime
from pathlib import Path
from typing import Optional

from config import ConfigurationError, DetectionConfig
from detections import run_detections
from models import SEVERITY_ORDER, AnalysisResult, severity_rank
from parsers import ParserError, deduplicate, file_sha256, parse_file
from redact import redact_result
from reports import __version__, write_reports
from timeline import build_incident_story, build_timeline

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

log = logging.getLogger("eventlog_analyzer")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eventlog_analyzer.py",
        description="Analyze exported Windows Event Logs and reconstruct an incident timeline "
                    "(safe, read-only).",
        epilog="Example: python eventlog_analyzer.py --input sample_logs/suspicious_sample.json "
               "--format all --summary --timeline",
    )
    p.add_argument("--input", "-i", help="Path to an exported log file (.xml, .csv, .json, or .evtx).")
    p.add_argument("--output", "-o", default="reports",
                   help="Directory to write reports into (default: reports).")
    p.add_argument("--format", "-f", default="json", choices=["json", "csv", "html", "all"],
                   help="Report format(s) to generate (default: json).")
    p.add_argument("--min-severity", default="low", choices=["low", "medium", "high", "critical"],
                   help="Only include findings at or above this severity (default: low).")
    p.add_argument("--config", "-c",
                   help="JSON file overriding detection thresholds, keywords, and allow-lists.")
    p.add_argument("--timeline", action="store_true", help="Print the chronological timeline.")
    p.add_argument("--summary", action="store_true", help="Print the plain-language incident story.")
    p.add_argument("--redact", action="store_true",
                   help="Replace usernames, hostnames, IPs and SIDs in the REPORTS with "
                        "deterministic pseudonyms (USER-001, HOST-001, IP-PUBLIC-001). "
                        "Analysis, severity, risk score and exit code are unchanged. "
                        "Pseudonymization, not anonymization -- see README.")
    p.add_argument("--quiet", action="store_true", help="Suppress non-essential console output.")
    p.add_argument("--debug", action="store_true",
                   help="Verbose logging and full tracebacks on unexpected errors.")
    p.add_argument("--version", action="version", version=f"EventLog-Analyzer {__version__}")
    return p


def _setup_logging(quiet: bool, debug: bool) -> None:
    level = logging.DEBUG if debug else (logging.ERROR if quiet else logging.INFO)
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s", stream=sys.stderr)


def analyze(
    input_path: str,
    min_severity: str = "low",
    warnings: Optional[list] = None,
    cfg: Optional[DetectionConfig] = None,
) -> AnalysisResult:
    """Parse -> deduplicate -> detect -> score -> filter -> timeline & story.

    Note the ORDER: the risk score and the exit-code decision are computed from
    ALL active findings, *before* ``--min-severity`` is applied. A display filter
    must never change the incident's headline risk or the exit code.
    """
    warnings = warnings if warnings is not None else []
    cfg = cfg or DetectionConfig()

    events = parse_file(input_path, warnings)
    source_count = len(events)
    events, duplicates = deduplicate(events)
    if duplicates:
        warnings.append(f"Dropped {duplicates} duplicate source event(s).")
        for i, e in enumerate(events):
            e.record_id = i

    active, suppressed = run_detections(events, cfg)

    # An allow-list silently drops findings, which makes a tuned report look like
    # a clean one. Analyze the same events again with allow-lists cleared and
    # diff, so the report can name exactly what was hidden. Only runs when an
    # allow-list is actually configured, so the default path is unaffected.
    allowlist_hidden: list = []
    if cfg.has_allowlists:
        baseline, _ = run_detections(events, cfg.without_allowlists())

        def _identity(d):
            return (d.detection_id, tuple(sorted(d.related_records)))

        shown = {_identity(d) for d in active}
        allowlist_hidden = [d for d in baseline if _identity(d) not in shown]

    p = Path(input_path)
    result = AnalysisResult(
        input_file=str(input_path),
        input_sha256=file_sha256(p) if p.is_file() else "",
        input_size_bytes=p.stat().st_size if p.is_file() else 0,
        scan_time=datetime.now(),
        source_events=source_count,
        duplicate_events=duplicates,
        total_events=len(events),
        events_without_timestamp=sum(1 for e in events if e.timestamp is None),
        all_detections=active,                       # everything, for scoring
        suppressed=suppressed,
        allowlist_suppressed=allowlist_hidden,
        parser_warnings=list(warnings),
        min_severity=min_severity,
        config_provenance=cfg.provenance(),
    )

    threshold = SEVERITY_ORDER[min_severity]
    result.detections = [d for d in active if severity_rank(d.severity) >= threshold]

    result.timeline = build_timeline(result.detections)
    result.incident_story = build_incident_story(
        result.detections, result.events_without_timestamp, result.total_events
    )
    return result


def _wrap(text: str, width: int) -> list:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines


def _print_console(result: AnalysisResult, args) -> None:
    if args.quiet:
        return

    counts = result.severity_counts_all
    total = len(result.all_detections or result.detections)
    print()
    dup = f" ({result.duplicate_events} duplicate source event(s) dropped)" if result.duplicate_events else ""
    print(f"  Parsed {result.total_events} event(s){dup}; produced {total} finding(s).")
    if len(result.detections) != total:
        print(f"  Displaying {len(result.detections)} at --min-severity {result.min_severity}.")
    if result.suppressed:
        print(f"  ({len(result.suppressed)} duplicate finding(s) suppressed by correlations.)")
    print(f"  Severity: critical={counts['critical']} high={counts['high']} "
          f"medium={counts['medium']} low={counts['low']}   Risk score: {result.risk_score}/100")
    print(f"  Status: {result.analysis_status}")

    # Tuning must be visible without opening a report file: a run with an
    # allow-list should never be mistaken for a clean default run.
    prov = result.config_provenance or {}
    if result.allowlist_suppressed:
        ids = sorted({d.detection_id for d in result.allowlist_suppressed})
        print(f"  ALLOW-LIST: {len(result.allowlist_suppressed)} finding(s) excluded "
              f"({', '.join(ids)}) -- see allowlist_suppressed_detections in the JSON report.")
    for warning in prov.get("config_warnings", []):
        if "allow-list entr" in warning:
            continue                       # already stated above, with detail
        print(f"  CONFIG: {warning}")
    deviations = prov.get("config_deviations_from_default") or {}
    if deviations:
        print(f"  Config differs from defaults in: {', '.join(sorted(deviations))}")

    # Loud warning: undated events mean correlations could not run.
    if result.total_events and not result.correlations_ran:
        print()
        print("  " + "!" * 66)
        print(f"  !! WARNING: all {result.total_events} events lack usable timestamps.")
        print("  !! Every correlation rule was SKIPPED. This is NOT proof the log is clean.")
        print("  !! Check the timestamp format of the source log.")
        print("  " + "!" * 66)
    elif result.events_without_timestamp:
        print(f"  Note: {result.events_without_timestamp} event(s) had unparseable timestamps "
              "and were excluded from correlation.")

    if args.summary:
        print("\n  Incident story")
        print("  " + "-" * 66)
        for line in _wrap(result.incident_story, 76):
            print("  " + line)

    if args.timeline:
        print("\n  Timeline")
        print("  " + "-" * 66)
        for r in result.timeline:
            extras = []
            if r["user"]:
                extras.append(f"user={r['user']}")
            if r["mitre_technique"]:
                extras.append(r["mitre_technique"])
            suffix = ("  (" + ", ".join(extras) + ")") if extras else ""
            print(f"  [{r['severity'].upper():8}] {r['time']}  {r['title']}{suffix}")


def main(argv: Optional[list] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    _setup_logging(args.quiet, args.debug)

    if not args.input:
        print("error: --input is required. Try --help for usage.", file=sys.stderr)
        return EXIT_ERROR

    try:
        cfg = DetectionConfig.load(args.config)
    except ConfigurationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return EXIT_ERROR

    warnings: list = []
    try:
        result = analyze(args.input, args.min_severity, warnings, cfg)
    except ParserError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return EXIT_ERROR
    except Exception as exc:
        # Clean message for users; a real traceback when --debug is set, so the
        # tool stays debuggable instead of swallowing the cause.
        print(f"error: unexpected failure while analyzing '{args.input}': {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        else:
            print("       re-run with --debug for a full traceback.", file=sys.stderr)
        return EXIT_ERROR

    for w in warnings:
        log.debug("parser warning: %s", w)

    # Redaction is applied to a COPY at write time only: the analysis above --
    # findings, severity, risk score, exit code -- is entirely unaffected.
    report_result = redact_result(result) if args.redact else result

    try:
        written = write_reports(report_result, Path(args.output), [args.format])
    except OSError as exc:
        print(f"error: could not write reports to '{args.output}': {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return EXIT_ERROR

    _print_console(result, args)

    if args.redact and not args.quiet:
        print("  REDACTED: reports use pseudonyms (USER-001, HOST-001, ...). "
              "Analysis and risk score are unchanged.")

    if written and not args.quiet:
        print("\n  Reports written:")
        for fmt, path in written.items():
            # Absolute path: makes it unambiguous which file to open, and is
            # clickable in most terminals (VS Code included).
            print(f"    {fmt.upper():5} -> {Path(path).resolve()}")
        if "html" in written:
            print("\n  Tip: if the browser shows an old report, hard-refresh "
                  "(Ctrl+F5) or check the 'Scanned' time in the header.")

    if result.has_suspicious_findings():
        if not args.quiet:
            print("\n  Result: suspicious activity found (medium or higher). Review the report.")
        return EXIT_FINDINGS

    if not args.quiet:
        # The LAST line is the one people read. For a run that analyzed nothing --
        # or one where every correlation was skipped for want of timestamps --
        # "no suspicious findings" reads as an all-clear. Say what actually
        # happened instead. The exit code is unchanged (0 = no medium+ finding);
        # only the wording is corrected.
        if result.total_events == 0:
            print("\n  Result: NO EVENTS were analyzed. This is not a clean result -- "
                  "check that the input is a Windows Event Log export.")
        elif not result.correlations_ran:
            print("\n  Result: no suspicious (medium+) findings, but correlation rules were "
                  "SKIPPED (no usable timestamps). This is not a clean result.")
        else:
            low = result.severity_counts_all["low"]
            print("\n  Result: no suspicious (medium+) findings"
                  + (f" ({low} low-severity context finding(s) recorded)." if low else "."))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
