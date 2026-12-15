"""Portfolio-safe redaction.

A report generated from a real Windows log contains usernames, hostnames, SIDs,
IP addresses, and command lines. That makes it useful to an analyst and unsafe to
publish -- which is a problem when the whole point of a portfolio project is
showing people the output.

This module replaces identifying values with **deterministic pseudonyms** so a
report can be screenshotted or committed without leaking anything:

    admin, svc_backup      -> USER-001, USER-002
    WIN-DC01               -> HOST-001
    203.0.113.9            -> IP-PUBLIC-001
    10.0.0.5               -> IP-PRIVATE-001
    S-1-5-21-...-1105      -> SID-001

Three properties matter:

* **Deterministic within a report.** The same username always maps to the same
  pseudonym, so a reader can still follow one actor through the timeline.
* **Injective.** Two different users never collapse into one pseudonym, so the
  analysis remains readable.
* **Output only.** Redaction runs at report-writing time on a copy. Parsing,
  detection, correlation, scoring, and the exit code are untouched -- the
  redacted report describes exactly the same incident.

Analytical meaning is preserved on purpose: event IDs, detection IDs, MITRE
techniques, severity, confidence, timestamps, and the *kind* of each value
(public vs private IP, executable name vs user path) all survive.

**Command-line credential removal is best effort.** Secrets passed as explicitly
named switches (``-Password``, ``--token``, ``--api-key``, URLs with embedded
credentials, ``sqlcmd -P``, ``net use``) are masked, but a credential passed
positionally to an arbitrary tool is indistinguishable from any other argument.
Review command lines by eye before publishing a report.

**This is pseudonymization, not anonymization.** Anyone holding the original log
can trivially re-identify these values, and structure alone (event ordering,
timing) can be identifying. It is intended to make portfolio output safe to
share, not to defeat a determined analyst.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any, Optional

from models import AnalysisResult

REDACTION_PROFILE = "portfolio"

# --- patterns for values that appear inside free text -----------------------
_SID_RE = re.compile(r"\bS-1-(?:\d+-){2,}\d+\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# C:\Users\<name>\... -- the profile name is identifying, the rest is not.
_USERPROFILE_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\\s\"']+)", re.IGNORECASE)
# Credential-bearing switches; keep the switch, drop the value.
_SECRET_ARG_RE = re.compile(
    # NOTE: no leading \b -- a word boundary never matches between a space and a
    # '-', which silently let "-Password hunter2" through in an early version.
    r"(?i)(?<![\w])(/|-{1,2})"
    r"(pass(?:word)?|pwd|secret|token|apikey|api[-_]?key|key|cred(?:ential)?s?)"
    # The value may be quoted: `-Password "two words"`. Matching only \S+ masked
    # the first token and leaked the rest ("[REDACTED] words\"").
    r"""([:=]\s*|\s+)("[^"]*"|'[^']*'|\S+)"""
)
# Tool-specific conventions worth covering explicitly.
_SQLCMD_PW_RE = re.compile(r"(?i)(?<![\w])(-P)(\s+)(\S+)")          # sqlcmd / mysql
# NOTE: no pattern for positionally-passed passwords (e.g. `net use \\srv\share
# <password> /user:X`). An early attempt matched the wrong token -- redacting the
# username while leaving the password -- which is worse than not trying, because
# it destroys evidence AND leaks the secret. Positional credentials are covered
# by the documented "review command lines by eye" limitation instead.
_URL_CRED_RE = re.compile(r"(?i)\b(https?://)[^\s:@/]+:[^\s@/]+@")


def _is_private(ip: str) -> Optional[bool]:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local


class Redactor:
    """Assigns stable pseudonyms for one report.

    A fresh Redactor is created per report, so numbering restarts each run and no
    mapping is ever persisted to disk. The mapping exists only in memory for the
    duration of the write.
    """

    def __init__(self) -> None:
        self._maps: dict = {"user": {}, "host": {}, "ip": {}, "sid": {}, "email": {}}
        self._counters: dict = {}

    # -- pseudonym allocation ------------------------------------------------

    def _next(self, prefix: str) -> str:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        return f"{prefix}-{self._counters[prefix]:03d}"

    def _assign(self, kind: str, value: str, prefix: str) -> str:
        table = self._maps[kind]
        key = value.lower()
        if key not in table:
            table[key] = self._next(prefix)
        return table[key]

    def user(self, value: Any) -> Any:
        text = _text(value)
        if not text or _is_structural(text):
            return value
        # Machine accounts stay recognisable as machine accounts.
        if text.endswith("$"):
            return self._assign("user", text, "MACHINE") + "$"
        if "\\" in text:                       # DOMAIN\user -> DOMAIN-001\USER-001
            domain, _, name = text.rpartition("\\")
            return f"{self._assign('host', domain, 'DOMAIN')}\\{self._assign('user', name, 'USER')}"
        return self._assign("user", text, "USER")

    def host(self, value: Any) -> Any:
        text = _text(value)
        if not text or _is_structural(text):
            return value
        return self._assign("host", text, "HOST")

    def ip(self, value: Any) -> Any:
        """Preserve the *kind* of address: public vs private vs loopback."""
        text = _text(value)
        if not text or _is_structural(text):
            return value
        private = _is_private(text)
        if private is None:
            return self._assign("ip", text, "ADDR")
        if text in ("127.0.0.1", "::1"):
            return "IP-LOOPBACK"
        prefix = "IP-PRIVATE" if private else "IP-PUBLIC"
        return self._assign("ip", text, prefix)

    def sid(self, value: Any) -> Any:
        text = _text(value)
        if not text or _is_structural(text):
            return value
        # Well-known SIDs carry no personal information and aid interpretation.
        if text in ("S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-0-0"):
            return text
        return self._assign("sid", text, "SID")

    # -- free text -----------------------------------------------------------

    def text(self, value: Any) -> Any:
        """Redact identifying values inside prose (evidence, story, guidance).

        Structured fields are redacted first, so this pass mainly catches the
        same values re-embedded in sentences, plus anything only ever seen in
        free text (SIDs, emails, user profile paths, secret arguments).
        """
        if not isinstance(value, str) or not value:
            return value
        out = value

        out = _SECRET_ARG_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]", out)
        out = _SQLCMD_PW_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", out)
        out = _URL_CRED_RE.sub(lambda m: f"{m.group(1)}[REDACTED]@", out)
        out = _EMAIL_RE.sub(lambda m: self._assign("email", m.group(0), "EMAIL"), out)
        out = _SID_RE.sub(lambda m: str(self.sid(m.group(0))), out)
        out = _IPV4_RE.sub(lambda m: str(self.ip(m.group(0))), out)
        out = _USERPROFILE_RE.sub(
            lambda m: f"{m.group(1)}{self._assign('user', m.group(2), 'USER')}", out)

        # Replace already-known identifiers wherever they appear in prose.
        # Longest first, so 'admin_svc' is not clobbered by 'admin'.
        for kind in ("user", "host"):
            for original in sorted(self._maps[kind], key=len, reverse=True):
                if len(original) < 3:
                    continue           # too short to match safely
                replacement = self._maps[kind][original]
                out = re.sub(rf"(?i)(?<![\w-]){re.escape(original)}(?![\w-])",
                             replacement, out)
        return out


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _is_structural(text: str) -> bool:
    """Placeholders and analytic labels that must survive redaction."""
    return text.lower() in ("-", "n/a", "unknown", "none", "null", "", "system",
                            "local service", "network service", "anonymous logon")


# ---------------------------------------------------------------------------
# Applying redaction to a whole result
# ---------------------------------------------------------------------------

def redact_result(result: AnalysisResult) -> AnalysisResult:
    """Return a redacted COPY of an analysis result.

    The original is never modified: callers keep the raw result for anything that
    must stay faithful, and only the report writer sees the redacted view.
    """
    red = Redactor()
    out = copy.deepcopy(result)

    # `detections` is a filtered VIEW of `all_detections`, so the two lists share
    # objects. Redacting per-list would process a finding twice and pseudonymize
    # the pseudonym ("203.0.113.9" -> "IP-PUBLIC-001" -> "ADDR-001"), breaking the
    # guarantee that one value maps to one pseudonym. Deduplicate by identity.
    seen_ids: set = set()
    unique_detections: list = []
    for bucket in (out.all_detections, out.detections, out.suppressed,
                   out.allowlist_suppressed):
        for det in bucket:
            if id(det) not in seen_ids:
                seen_ids.add(id(det))
                unique_detections.append(det)

    # Structured identifiers first, so free-text passes can reuse the mapping.
    for det in unique_detections:
        det.user = red.user(det.user)
        det.host = red.host(det.host)
        det.source_ip = red.ip(det.source_ip)

    # Free text second: by now every structured identifier is in the mapping, so
    # the same value embedded in prose resolves to the same pseudonym.
    for det in unique_detections:
        det.evidence = red.text(det.evidence)
        det.description = red.text(det.description)
        det.title = red.text(det.title)
        det.severity_reason = red.text(det.severity_reason)
        det.confidence_reason = red.text(det.confidence_reason)
        det.recommended_first_step = red.text(det.recommended_first_step)
        det.investigation_steps = [red.text(step) for step in det.investigation_steps]
        det.possible_causes = [red.text(cause) for cause in det.possible_causes]

    for row in out.timeline:
        for field in ("user", "host", "source_ip"):
            if field in row:
                row[field] = (red.user(row[field]) if field == "user"
                              else red.host(row[field]) if field == "host"
                              else red.ip(row[field]))
        for field in ("title", "explanation", "evidence"):
            if field in row:
                row[field] = red.text(row[field])

    out.incident_story = red.text(out.incident_story)
    out.parser_warnings = [red.text(w) for w in out.parser_warnings]

    # Metadata: the input filename can name a host or a person.
    out.input_file = _redact_path(out.input_file, red)

    prov = dict(out.config_provenance or {})
    if prov.get("config_file"):
        prov["config_file"] = _redact_path(prov["config_file"], red)
    prov["redacted"] = True
    prov["redaction_profile"] = REDACTION_PROFILE
    prov["redaction_note"] = (
        "Identifying values were replaced with deterministic pseudonyms for safe sharing. "
        "This is pseudonymization, not anonymization: anyone holding the original log can "
        "re-identify these values. Detection logic, severity, risk score, and exit code are "
        "unaffected by redaction."
    )
    out.config_provenance = prov
    return out


def _redact_path(path: Any, red: Redactor) -> str:
    """Keep the file extension (analytically useful), pseudonymize the name."""
    text = _text(path)
    if not text:
        return text
    import os
    base = os.path.basename(text.replace("\\", "/"))
    stem, dot, ext = base.rpartition(".")
    if not dot:
        stem, ext = base, ""
    return f"{red._assign('host', stem, 'INPUT')}{'.' + ext if ext else ''}"
