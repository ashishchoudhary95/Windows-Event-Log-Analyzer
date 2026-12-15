"""Incident timeline reconstruction and plain-language story generation.

Builds a chronological timeline from the detections, and writes a short
narrative a junior analyst can read.

The narrative is deliberately cautious. It describes what a sequence *may*
indicate and never asserts causation: events that merely follow one another in
time are not proof that one caused the other, and activity spread across
several hosts or users is flagged as such rather than being welded into a
single story.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from models import Detection


def build_timeline(detections: List[Detection]) -> list:
    """Return detections as chronological timeline rows (undated ones last)."""
    ordered = sorted(detections, key=lambda d: (d.timestamp is None, d.timestamp or datetime.min))
    rows = []
    for d in ordered:
        rows.append(
            {
                "time": d.iso_time or "unknown",
                "severity": d.severity,
                "confidence": d.confidence,
                "title": d.title,
                "detection_id": d.detection_id,
                "event_id": d.event_id,
                "event_count": d.event_count,
                "user": d.user or "",
                "host": d.host or "",
                "source_ip": d.source_ip or "",
                "mitre_technique": d.mitre_technique,
                "mitre_tactic": d.mitre_tactic,
                "mitre_mapping_basis": d.mapping_basis,
                "explanation": d.description,
                "evidence": d.evidence,
                "related_records": list(d.related_records),
            }
        )
    return rows


def _fmt(dt: Optional[datetime]) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "an unknown time"


def build_incident_story(
    detections: List[Detection],
    events_without_timestamp: int = 0,
    total_events: int = 0,
) -> str:
    """Compose a cautious, plain-language narrative from the detections."""
    # Loud, explicit warning: if nothing has a timestamp, correlation rules
    # could not run at all. Silence here would be a false negative.
    if total_events and events_without_timestamp >= total_events:
        return (
            f"WARNING: none of the {total_events} parsed events carried a usable timestamp, so the "
            "timeline and every correlation rule were skipped. This report shows single-event "
            "findings ONLY and must not be read as evidence that nothing happened. Check the "
            "timestamp format of the source log and re-run."
        )

    if not detections:
        return (
            "No security-relevant detections were produced from this log. That may mean the "
            "activity was benign, or that the relevant events were not present in the export. "
            "It is not proof the host is clean."
        )

    dated = [d for d in detections if d.timestamp is not None]
    dated.sort(key=lambda d: d.timestamp or datetime.min)
    if not dated:
        return (
            "Findings were produced but none carried usable timestamps, so no chronological story "
            "could be reconstructed. Review the findings table directly."
        )

    start, end = dated[0].timestamp, dated[-1].timestamp
    span = (f"between {_fmt(start)} and {_fmt(end)}" if start != end
            else f"at approximately {_fmt(start)}")

    hosts = sorted({d.host for d in dated if d.host})
    users = sorted({d.user for d in dated if d.user})
    ids = {d.detection_id for d in detections}
    keys = {d.guidance_key for d in detections if d.severity != "low"}

    if len(hosts) == 1:
        host_txt = f" on host '{hosts[0]}'"
    elif len(hosts) > 1:
        host_txt = f" across {len(hosts)} hosts ({', '.join(hosts[:3])}{'...' if len(hosts) > 3 else ''})"
    else:
        host_txt = ""

    phases: list = []
    if "CORR-SPRAY" in ids:
        phases.append("a single source attempted logons against many different accounts (password spraying)")
    if "CORR-BRUTE" in ids:
        phases.append("repeated failed logons were observed from a single source")
    if "CORR-BRUTE-SUCCESS" in ids:
        phases.append("a successful REMOTE logon followed those failures from the same source IP, "
                      "suggesting the credentials may have been guessed")
    if "EVTX-4720" in ids:
        phases.append("a new user account was created")
    if "CORR-NEWADMIN" in ids or "EVTX-GRPADD" in ids:
        phases.append("an account was added to a privileged group")
    if "EVTX-SVC" in ids or "CORR-LOGON-SVC" in ids:
        phases.append("a new service was installed (a persistence mechanism)")
    if "EVTX-4698" in ids:
        phases.append("a scheduled task was created")
    if "EVTX-4104" in ids:
        phases.append("suspicious PowerShell was executed")
    if "EVTX-4688" in ids:
        phases.append("a process was launched with a suspicious command line")
    if "EVTX-1102" in ids or "CORR-PS-CLEAR" in ids:
        phases.append("the security event log was cleared, which can hide activity")

    if not phases:
        return (
            f"{span.capitalize()}{host_txt}, only low-severity context activity (logons) was recorded. "
            "No suspicious behaviour was detected by the current rule set. Note this tool only covers "
            "a limited set of event IDs and cannot prove the absence of an intrusion."
        )

    interpretation = _interpret(ids, keys)

    caveats = ""
    if len(hosts) > 1 or len(users) > 3:
        caveats = (
            " Note: these findings span multiple hosts or accounts and may be unrelated -- "
            "the tool groups by time, not by verified causation."
        )
    if events_without_timestamp:
        caveats += (
            f" Note: {events_without_timestamp} event(s) had unparseable timestamps and were "
            "excluded from correlation."
        )

    return (
        f"{span.capitalize()}{host_txt}, " + "; ".join(phases) + f". {interpretation}{caveats} "
        "This is an automated interpretation of exported logs. Events that follow one another in "
        "time are not proof of causation; confirm with an analyst against additional telemetry."
    )


def _interpret(ids: set, keys: set) -> str:
    stages = []
    if {"CORR-BRUTE", "CORR-SPRAY", "CORR-BRUTE-SUCCESS"} & ids:
        stages.append("credential access")
    if "CORR-BRUTE-SUCCESS" in ids:
        stages.append("account access")
    if {"EVTX-4720", "EVTX-GRPADD", "CORR-NEWADMIN", "EVTX-SVC",
        "CORR-LOGON-SVC", "EVTX-4698"} & ids:
        stages.append("persistence")
    if {"EVTX-4104", "EVTX-4688"} & ids:
        stages.append("execution")
    if {"EVTX-1102", "CORR-PS-CLEAR"} & ids:
        stages.append("defense evasion")

    if len(stages) >= 3:
        return ("Taken together, this sequence is consistent with a multi-stage intrusion ("
                + " -> ".join(stages) + ") and warrants prompt investigation.")
    if stages:
        return ("This may indicate " + " and ".join(stages)
                + "; review in context before drawing conclusions.")
    return "Review these events in context before drawing conclusions."
