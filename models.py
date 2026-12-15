"""Data models for EventLog-Analyzer.

Raw log records are normalized by ``parsers.py`` into :class:`NormalizedEvent`.
``detections.py`` turns those into :class:`Detection` objects, and
:class:`AnalysisResult` bundles a whole run for ``reports.py``.

Everything here is plain data -- no I/O, no side effects.

Two concepts added in v2 matter for interpreting output:

* **mapping_basis** -- how strongly a finding supports its MITRE technique.
  A logon happening is not the same as a technique being confirmed.
* **suppressed_by** -- a single-event finding that a correlation already
  reports is suppressed, so one real behaviour is counted once, not twice.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

# ---------------------------------------------------------------------------
# Severity / confidence
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"low": 1, "medium": 2, "high": 3}

# Weight each finding contributes to the overall incident risk score.
SEVERITY_WEIGHT = {"low": 1, "medium": 5, "high": 15, "critical": 40}

# How strongly a finding supports its MITRE mapping.
BASIS_EVENT_OBSERVED = "event_observed"      # the event happened; no abuse implied
BASIS_TECHNIQUE_POSSIBLE = "technique_possible"  # consistent with the technique
BASIS_TECHNIQUE_LIKELY = "technique_likely"      # multi-signal; abuse likely


def severity_rank(severity: str) -> int:
    """Numeric rank for a severity label (unknown -> 0)."""
    return SEVERITY_ORDER.get((severity or "").lower(), 0)


@dataclass
class NormalizedEvent:
    """A single Windows event after normalization.

    Nearly everything is optional because exported logs routinely omit fields.
    ``timestamp`` is a naive UTC ``datetime`` so events from mixed sources sort
    together without timezone errors.
    """

    timestamp: Optional[datetime] = None
    event_id: Optional[int] = None
    host: Optional[str] = None
    provider: Optional[str] = None
    channel: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    logon_type: Optional[str] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    service_name: Optional[str] = None
    task_name: Optional[str] = None
    message: str = ""
    raw: dict = field(default_factory=dict)
    # 4625 Status/SubStatus, e.g. '0xc000006a' (bad password) vs '0xc0000064'
    # (user does not exist -> account enumeration). Not all 4625s are equal.
    status: Optional[str] = None
    # Windows logon/session id: gives IDENTITY linkage instead of time-only.
    logon_id: Optional[str] = None
    # TargetSid / MemberSid: needed because real logs often write MemberName='-'.
    target_sid: Optional[str] = None
    # Stable Windows record identity, used for duplicate detection.
    event_record_id: Optional[str] = None
    # --- Kerberos / explicit-credential fields (4768/4769/4771/4648) ---
    service_target: Optional[str] = None      # 4769 SPN requested
    ticket_encryption: Optional[str] = None   # 0x17 RC4-HMAC, 0x12 AES256
    pre_auth_type: Optional[str] = None       # 4771 pre-auth method
    target_server: Optional[str] = None       # 4648 target server
    workstation: Optional[str] = None         # source workstation name
    logon_guid: Optional[str] = None          # links 4648 to 4624/4768
    subject_user: Optional[str] = None        # the account performing the action
    # Original timestamp text, preserved for forensic traceability.
    raw_timestamp: str = ""
    # Position in the parsed file; links findings back to source records.
    record_id: Optional[int] = None

    @property
    def iso_time(self) -> str:
        return self.timestamp.isoformat() if self.timestamp else ""


@dataclass
class Detection:
    """A security finding produced by a detection or correlation rule."""

    detection_id: str
    title: str
    description: str
    severity: str            # low | medium | high | critical
    confidence: str          # low | medium | high
    mitre_technique: str = ""
    mitre_technique_name: str = ""
    mitre_tactic: str = ""
    mapping_basis: str = BASIS_EVENT_OBSERVED
    event_id: Optional[int] = None
    host: Optional[str] = None
    user: Optional[str] = None
    source_ip: Optional[str] = None
    timestamp: Optional[datetime] = None
    evidence: str = ""
    severity_reason: str = ""
    confidence_reason: str = ""
    recommended_first_step: str = ""
    possible_causes: list = field(default_factory=list)
    investigation_steps: list = field(default_factory=list)
    guidance_key: str = ""

    # Traceability / deduplication
    related_records: list = field(default_factory=list)  # record_ids of source events
    event_count: int = 1                                 # events aggregated into this finding
    suppresses: list = field(default_factory=list)       # rule ids this finding subsumes
    suppressed_by: str = ""                              # set when a correlation covers it
    # How the events in a correlation were linked: session > ip > account > time.
    linkage: str = ""

    @property
    def iso_time(self) -> str:
        return self.timestamp.isoformat() if self.timestamp else ""

    def to_dict(self) -> dict:
        """Serialize for JSON output (timestamp rendered as ISO string)."""
        return {
            "detection_id": self.detection_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "mitre_technique": self.mitre_technique,
            "mitre_technique_name": self.mitre_technique_name,
            "mitre_tactic": self.mitre_tactic,
            "mitre_mapping_basis": self.mapping_basis,
            "event_id": self.event_id,
            "event_count": self.event_count,
            "host": self.host,
            "user": self.user,
            "source_ip": self.source_ip,
            "timestamp": self.iso_time,
            "evidence": self.evidence,
            "severity_reason": self.severity_reason,
            "confidence_reason": self.confidence_reason,
            "recommended_first_step": self.recommended_first_step,
            "possible_causes": list(self.possible_causes),
            "investigation_steps": list(self.investigation_steps),
            "related_records": list(self.related_records),
            "suppressed_by": self.suppressed_by,
            "linkage": self.linkage,
        }


# Explicit analysis outcomes. "0 findings" means nothing unless you also know
# WHY -- a clean log and a failed parse must never look the same.
STATUS_COMPLETED = "completed"
STATUS_NO_EVENTS = "completed_no_events"
STATUS_NO_CORRELATIONS = "completed_without_correlations"
STATUS_FAILED_PARSE = "failed_parse"


@dataclass
class AnalysisResult:
    """Everything produced by a single analysis run."""

    input_file: str = ""
    input_sha256: str = ""
    input_size_bytes: int = 0
    scan_time: Optional[datetime] = None
    total_events: int = 0                 # unique events analyzed
    source_events: int = 0                # records read from the file
    duplicate_events: int = 0             # exact duplicates dropped
    events_without_timestamp: int = 0
    detections: list = field(default_factory=list)   # findings AFTER display filter
    all_detections: list = field(default_factory=list)  # every active finding
    suppressed: list = field(default_factory=list)   # covered by a correlation
    # Findings that the ALLOW-LIST removed. Recorded so a tuned run can never be
    # mistaken for a clean one: the report states what was silenced, not merely
    # that a list exists.
    allowlist_suppressed: list = field(default_factory=list)
    timeline: list = field(default_factory=list)
    incident_story: str = ""
    parser_warnings: list = field(default_factory=list)
    min_severity: str = "low"
    config_provenance: dict = field(default_factory=dict)

    @property
    def severity_counts(self) -> dict:
        counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for d in self.detections:
            key = (d.severity or "").lower()
            if key in counts:
                counts[key] += 1
        return counts

    @property
    def risk_score(self) -> int:
        """0-100 incident risk, computed from ALL active findings.

        Deliberately NOT computed from the displayed subset: ``--min-severity``
        is a presentation filter, and a display filter must never change the
        headline risk of the incident. Suppressed findings are excluded because
        a parent correlation already scores that behaviour.
        """
        findings = self.all_detections or self.detections
        score = sum(SEVERITY_WEIGHT.get((d.severity or "").lower(), 0) for d in findings)
        return min(100, score)

    @property
    def severity_counts_all(self) -> dict:
        counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for d in (self.all_detections or self.detections):
            key = (d.severity or "").lower()
            if key in counts:
                counts[key] += 1
        return counts

    @property
    def correlations_ran(self) -> bool:
        """Correlation rules need timestamps. With none, they silently do
        nothing -- callers must be able to detect this and warn."""
        if self.total_events == 0:
            return False
        return self.events_without_timestamp < self.total_events

    @property
    def analysis_status(self) -> str:
        """Explicit outcome, so 'no findings' can never be confused with
        'analysis did not actually happen'."""
        if self.total_events == 0:
            return STATUS_NO_EVENTS
        if not self.correlations_ran:
            return STATUS_NO_CORRELATIONS
        return STATUS_COMPLETED

    def has_suspicious_findings(self) -> bool:
        """True if ANY active finding is medium+ -- independent of the display
        filter, so the exit code is stable."""
        findings = self.all_detections or self.detections
        return any(severity_rank(d.severity) >= SEVERITY_ORDER["medium"] for d in findings)
