"""Rule-based detection engine.

Three kinds of rule run over the normalized events:

* **Single-event rules** inspect one event (e.g. a 4720 account creation, or a
  4104 script block containing suspicious keywords).
* **Aggregate rules** collapse high-volume, low-signal events (logons) into one
  *context* finding per account/host/IP, instead of one finding per event. A
  real log has tens of thousands of logons; emitting one finding each is noise,
  not analysis.
* **Correlation rules** look across events for sequences (failed logons then a
  success; an account created then elevated).

Two design decisions worth understanding:

**Deduplication.** When a correlation already reports a behaviour, the
single-event finding for the same record is *suppressed* (kept for traceability
but not counted). One real behaviour produces one finding.

**MITRE honesty.** Every mapping carries a ``mapping_basis``:
``event_observed`` (it happened; no abuse implied), ``technique_possible``
(consistent with the technique), or ``technique_likely`` (multi-signal). A
normal logon is *not* evidence of T1078 Valid Accounts, and one mistyped
password is *not* T1110 Brute Force -- v1 claimed both, and that was wrong.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import List, Optional

from config import (
    ENUMERATION_STATUS,
    FAILURE_REASONS,
    KERBEROS_BENIGN_CODES,
    KERBEROS_ENUMERATION_CODES,
    KERBEROS_FAILURE_CODES,
    LEGACY_TICKET_ENCRYPTION,
    TICKET_ENCRYPTION,
    DetectionConfig,
)
from deobfuscate import deobfuscate
from guidance import get_guidance
from models import (
    BASIS_EVENT_OBSERVED,
    BASIS_TECHNIQUE_LIKELY,
    BASIS_TECHNIQUE_POSSIBLE,
    Detection,
    NormalizedEvent,
)
from parsers import clean_value, parse_task_content

# ---------------------------------------------------------------------------
# MITRE ATT&CK reference (indicative, not exhaustive)
# ---------------------------------------------------------------------------

# Only techniques that a rule can actually emit belong here. Unreachable entries
# advertise coverage the tool does not have -- T1558.004 (AS-REP roasting) and
# T1550.002 (pass-the-hash) were removed for exactly that reason: no rule in this
# project can produce the evidence those techniques require.
# tests/test_detections.py::test_every_mitre_entry_is_reachable enforces this.
MITRE = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion / Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence / Privilege Escalation"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Persistence / Execution"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "Persistence / Privilege Escalation"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1027.010": ("Obfuscated Files or Information: Command Obfuscation", "Defense Evasion"),
    "T1558.003": ("Steal or Forge Kerberos Tickets: Kerberoasting", "Credential Access"),
}

KERBEROS_FAILURE_ID = 4771
KERBEROS_TGT_ID = 4768
KERBEROS_SERVICE_TICKET_ID = 4769
LOCKOUT_ID = 4740
EXPLICIT_CREDS_ID = 4648

GROUP_ADD_EVENT_IDS = {4728, 4732, 4756}
SERVICE_INSTALL_EVENT_IDS = {7045, 4697}


# ---------------------------------------------------------------------------
# Construction helper
# ---------------------------------------------------------------------------

class _Unset:
    """Sentinel: distinguishes 'not supplied' (inherit from the event) from an
    explicit None (this finding genuinely has no single user/host/IP)."""


_UNSET = _Unset()


def _make_detection(
    detection_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    guidance_key: str,
    event: Optional[NormalizedEvent] = None,
    mitre_technique: str = "",
    mapping_basis: str = BASIS_EVENT_OBSERVED,
    evidence: str = "",
    severity_reason: str = "",
    confidence_reason: str = "",
    user=_UNSET,
    host=_UNSET,
    source_ip=_UNSET,
    timestamp=None,
    related_records: Optional[list] = None,
    event_count: int = 1,
    suppresses: Optional[list] = None,
    linkage: str = "",
) -> Detection:
    if mitre_technique:
        tname, tactic = MITRE.get(mitre_technique, ("", ""))
    else:
        tname, tactic = "", ""
    g = get_guidance(guidance_key)

    records = list(related_records) if related_records is not None else (
        [event.record_id] if event is not None and event.record_id is not None else []
    )

    return Detection(
        detection_id=detection_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        mitre_technique=mitre_technique,
        mitre_technique_name=tname,
        mitre_tactic=tactic,
        mapping_basis=mapping_basis,
        event_id=event.event_id if event else None,
        host=(event.host if event else None) if isinstance(host, _Unset) else host,
        user=(event.username if event else None) if isinstance(user, _Unset) else user,
        source_ip=(event.source_ip if event else None) if isinstance(source_ip, _Unset) else source_ip,
        timestamp=timestamp if timestamp is not None else (event.timestamp if event else None),
        evidence=evidence,
        severity_reason=severity_reason,
        confidence_reason=confidence_reason,
        recommended_first_step=g["recommended_first_step"],
        possible_causes=list(g["possible_causes"]),
        investigation_steps=list(g["investigation_steps"]),
        guidance_key=guidance_key,
        related_records=records,
        event_count=event_count,
        suppresses=list(suppresses) if suppresses else [],
        linkage=linkage,
    )


def _dated(events: List[NormalizedEvent]) -> List[NormalizedEvent]:
    """Events with usable timestamps, sorted. Correlations need time; undated
    events cannot participate (the caller warns when this drops everything)."""
    dated = [e for e in events if e.timestamp is not None]
    dated.sort(key=lambda e: e.timestamp or datetime.min)
    return dated


# ---------------------------------------------------------------------------
# Aggregate rules: logon activity (context, not alerts)
# ---------------------------------------------------------------------------

def _agg_logon_activity(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Collapse 4624/4625 into one context finding per (event, user, host, IP).

    v1 emitted one finding per logon: 11 failed logons became 11 findings, and a
    real 32k-event log produced 1,243. Logons are context for the timeline, not
    alerts. They stay at LOW severity and carry no MITRE technique -- a logon
    occurring is not evidence of technique abuse.
    """
    dets: List[Detection] = []
    groups: dict = {}

    for e in events:
        if e.event_id not in (4624, 4625):
            continue
        key = (e.event_id, e.username or "unknown", e.host or "unknown", e.source_ip or "n/a")
        groups.setdefault(key, []).append(e)

    for (eid, user, host, ip), evs in groups.items():
        failed = eid == 4625
        count = len(evs)
        times = [e.timestamp for e in evs if e.timestamp]
        first, last = (min(times), max(times)) if times else (None, None)
        span = ""
        if first and last and first != last:
            span = f" between {first.isoformat()} and {last.isoformat()}"

        noun = "failed logon" if failed else "successful logon"
        plural = "s" if count != 1 else ""
        reasons = sorted({FAILURE_REASONS.get(e.status, "") for e in evs if e.status} - {""})
        reason_txt = f" Reason(s): {', '.join(reasons)}." if reasons else ""
        lt = evs[0].logon_type
        type_txt = ""
        if lt:
            kind = ("interactive/console" if cfg.is_interactive_logon(lt)
                    else "remote" if cfg.is_remote_logon(lt) else f"type {lt}")
            type_txt = f" Logon type {lt} ({kind})."
        dets.append(
            _make_detection(
                "EVT-LOGON-FAIL" if failed else "EVT-LOGON-OK",
                f"{count} {noun}{plural}" + (f" for '{user}'" if user != "unknown" else ""),
                f"Logon activity recorded for context. {count} {noun}{plural} "
                f"for account '{user}' on host '{host}'"
                + (f" from {ip}" if ip != "n/a" else "") + ".",
                "low", "high", "failed_logon" if failed else "successful_logon",
                evs[0],
                mitre_technique="",                      # deliberately none
                mapping_basis=BASIS_EVENT_OBSERVED,
                evidence=f"{count} x {eid} for '{user}' on '{host}' from '{ip}'{span}."
                         f"{type_txt}{reason_txt}",
                severity_reason="Logon activity is context, not an alert on its own. "
                                "Volume-based rules escalate it where warranted.",
                confidence_reason=f"Event ID {eid} unambiguously records this outcome.",
                user=user if user != "unknown" else None,
                host=host if host != "unknown" else None,
                source_ip=ip if ip != "n/a" else None,
                timestamp=first,
                related_records=[e.record_id for e in evs],
                event_count=count,
            )
        )
    return dets


# ---------------------------------------------------------------------------
# Single-event rules
# ---------------------------------------------------------------------------

def _rule_account_created(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    if e.event_id != 4720:
        return None
    return _make_detection(
        "EVTX-4720", "New user account created",
        "A new local/domain user account was created.",
        "medium", "high", "account_created", e, "T1136", BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Account '{e.username or 'unknown'}' created on host '{e.host or 'n/a'}'.",
        severity_reason="Account creation is a common persistence step, but also routine IT work.",
        confidence_reason="Event ID 4720 clearly records account creation; intent needs context.",
    )


def _rule_account_enabled(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    if e.event_id != 4722:
        return None
    return _make_detection(
        "EVTX-4722", "User account enabled",
        "A previously disabled account was enabled.",
        "medium", "medium", "account_enabled", e, "T1098", BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Account '{e.username or 'unknown'}' enabled on host '{e.host or 'n/a'}'.",
        severity_reason="Re-enabling an account can revive a dormant backdoor.",
        confidence_reason="Event ID 4722 records enablement; legitimacy depends on context.",
    )


def _rule_group_add(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """4728/4732/4756: member added to a group.

    Real Windows events frequently write ``MemberName='-'`` and carry the identity
    in ``MemberSid``. ``'-'`` is truthy, so the old ``or`` chain kept the dash and
    the SID fallback never ran -- producing the useless evidence "Member '-' added"
    and breaking the create-then-elevate correlation. clean_value() fixes this.
    """
    if e.event_id not in GROUP_ADD_EVENT_IDS:
        return None

    group = clean_value(e.raw.get("TargetUserName")) or clean_value(e.raw.get("GroupName"))
    member_name = clean_value(e.raw.get("MemberName"))
    member_sid = clean_value(e.raw.get("MemberSid"))
    member = member_name or member_sid          # SID is a real identifier; '-' is not

    privileged = cfg.is_privileged_group(group)
    severity = "high" if privileged else "medium"

    ident = f"'{member}'" if member else "an unidentified member"
    return _make_detection(
        "EVTX-GRPADD",
        "Account added to privileged group" if privileged else "Account added to group",
        "A member was added to a security-enabled group."
        + (" The target group is privileged." if privileged else
           " The target group is not on the privileged list."),
        severity, "medium", "privileged_group_add", e, "T1098", BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Member {ident} added to group '{group or 'unknown'}' (event {e.event_id})."
                 + (f" Member SID: {member_sid}." if member_sid and member_name else ""),
        severity_reason=("Privileged group membership grants elevated rights and is a common "
                         "escalation step.") if privileged else
                        "Group is not on the privileged list, so impact is likely limited.",
        confidence_reason="The group add is unambiguous; whether it was authorized is not.",
        user=member,          # the MEMBER, never the group name
        host=e.host,
    )


def _rule_service_installed(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """7045/4697: new service installed.

    v1 rated every service install high; ordinary software installs services all
    the time. Now medium by default, escalating to high on a suspicious path.
    """
    if e.event_id not in SERVICE_INSTALL_EVENT_IDS:
        return None

    image = e.raw.get("ImagePath") or e.raw.get("ServiceFileName") or e.service_name or "n/a"
    if isinstance(image, list):
        image = image[0]
    suspicious = cfg.is_suspicious_path(image)
    severity = "high" if suspicious else "medium"

    return _make_detection(
        "EVTX-SVC", "New service installed",
        "A new Windows service was installed (runs privileged, persists across reboots)."
        + (" The service binary is in a suspicious location." if suspicious else ""),
        severity, "medium", "service_installed", e, "T1543.003", BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Service '{e.service_name or 'unknown'}' image '{image}'"
                 + (" [suspicious path]" if suspicious else "") + f" (event {e.event_id}).",
        severity_reason=("Service binary sits in a user-writable/temp location, which is "
                         "atypical for legitimate software.") if suspicious else
                        "Services are a durable persistence mechanism, but installs are also routine.",
        confidence_reason="The install is certain; maliciousness depends on the binary.",
    )


def _rule_scheduled_task(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """4698: scheduled task created -- judged on its ACTION, not its name.

    The task name is attacker-chosen and carries no signal ("SysUpdate" looks
    fine). What matters is inside the TaskContent XML: which binary runs, with
    what arguments, as whom, and whether it is hidden. Earlier versions reported
    only the name, which made this rule close to decorative on real logs.

    Severity is evidence-driven: a task launching an obfuscated PowerShell
    command from Temp as SYSTEM is not the same finding as a vendor updater.
    """
    if e.event_id != 4698:
        return None

    task = parse_task_content(e.raw.get("TaskContent") or e.raw.get("TaskXml"))
    name = clean_value(e.task_name) or clean_value(e.raw.get("TaskName")) or "unknown"

    reasons: list = []
    command = task.get("full_command", "")
    exe = task.get("command", "")

    if command:
        # Reuse the existing obfuscation-aware matcher: a task action is just a
        # command line, and it deserves the same scrutiny as a 4688.
        proc_reasons, deob = _match_process_full(command, cfg)
        reasons.extend(proc_reasons)
        if deob.decoded_payloads:
            decoded = deob.decoded_payloads[-1].strip().replace("\n", " ")
            command = f"{command}  DECODED: {decoded[:150]}"

    if exe and cfg.is_suspicious_path(exe):
        reasons.append(f"executable in a suspicious location ({exe})")
    if task.get("working_directory") and cfg.is_suspicious_path(task["working_directory"]):
        reasons.append("working directory in a suspicious location")
    if exe.startswith("\\\\"):
        reasons.append("executable runs from a remote UNC path")
    if task.get("hidden"):
        reasons.append("task is marked hidden")
    if (task.get("run_level") or "").lower() == "highestavailable":
        reasons.append("task runs with highest privileges")
    if (task.get("user_id") or "").upper() in ("S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM"):
        reasons.append("task runs as SYSTEM")

    # Severity: routine unless the action itself is suspicious.
    # STRONG signals point at the action itself and each justify high on its own.
    strong = any("suspicious location" in r or "remote UNC" in r or "obfuscation" in r
                 or "encoded command" in r or "base64" in r or "pattern '" in r
                 or "download" in r for r in reasons)
    # WEAK signals (hidden / highest privileges / SYSTEM) describe how the task is
    # configured. Each is entirely normal on its own -- most vendor maintenance
    # tasks run as SYSTEM, and updaters routinely request highest privileges -- so
    # escalation requires all three to coincide, and even then confidence is low.
    weak = sum(1 for r in reasons
               if "hidden" in r or "highest privileges" in r or "as SYSTEM" in r)
    if strong:
        severity, confidence = "high", "medium"
    elif weak >= 3:
        severity, confidence = "high", "low"
    else:
        severity, confidence = "medium", "medium"

    if task:
        detail = (f"Task '{name}' runs: {command or exe or 'unknown action'}"
                  + (f" (as {task['user_id']})" if task.get("user_id") else "")
                  + (f"; triggers: {', '.join(task['triggers'])}" if task.get("triggers") else ""))
        conf_reason = ("The task action was parsed from TaskContent, so this judgement is based on "
                       "what the task actually runs rather than its name.")
    else:
        detail = (f"Task '{name}' created on host '{e.host or 'n/a'}'. "
                  "TaskContent was absent or unparseable, so the action could not be inspected.")
        conf_reason = ("The task's action could NOT be inspected (no usable TaskContent in this "
                       "export), so this finding rests on task creation alone. Retrieve the task "
                       "definition from the host before concluding.")

    return _make_detection(
        "EVTX-4698", "Scheduled task created",
        "A scheduled task was created (a common persistence and execution mechanism)."
        + (" Its action looks suspicious." if strong else ""),
        severity, confidence, "scheduled_task", e, "T1053.005", BASIS_TECHNIQUE_POSSIBLE,
        evidence=detail + (f" Concerns: {'; '.join(reasons)}." if reasons else ""),
        severity_reason=("The task's action shows attacker-associated traits, which is materially "
                         "stronger evidence than task creation alone.") if strong else
                        ("Hidden, highest-privilege, and SYSTEM execution all coincide. Each is "
                         "individually routine, which is why confidence is low, but together they "
                         "are worth a look.") if weak >= 3 else
                        "Scheduled tasks are frequently abused but are also used for legitimate jobs.",
        confidence_reason=conf_reason,
    )


def _rule_log_cleared(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    if e.event_id != 1102:
        return None
    return _make_detection(
        "EVTX-1102", "Security log cleared",
        "The Windows Security event log was cleared, which can indicate evidence removal.",
        "high", "high", "log_cleared", e, "T1070.001", BASIS_TECHNIQUE_LIKELY,
        evidence=f"Security log cleared on host '{e.host or 'n/a'}' by '{e.username or 'unknown'}'.",
        severity_reason="Clearing the security log destroys evidence and is rarely routine.",
        confidence_reason="Event ID 1102 is a direct, unambiguous record of a log clear.",
    )


def _match_powershell(text: str, cfg: DetectionConfig) -> list:
    """Keywords found in ANY deobfuscated view of the text.

    Matching only the raw string is trivially evaded (``I`E`X``, ``'I'+'E'+'X'``,
    base64). We match against every layer the deobfuscator produces instead.
    """
    return _match_powershell_full(text, cfg)[0]


def _match_powershell_full(text: str, cfg: DetectionConfig):
    """Returns ``(matched_keywords, Deobfuscated)`` so callers can report how the
    match was found (raw vs. decoded) without deobfuscating twice."""
    if not text:
        return [], deobfuscate("")
    result = deobfuscate(text)
    haystack = " \n".join(result.layers).lower()
    matched = sorted({kw.strip() for kw in cfg.powershell_keywords if kw and kw in haystack})
    return matched, result


def _rule_suspicious_powershell(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    if e.event_id != 4104:
        return None
    text = e.command_line or e.raw.get("ScriptBlockText") or e.message or ""
    if isinstance(text, list):
        text = " ".join(str(t) for t in text)
    matched, deob = _match_powershell_full(str(text), cfg)
    if not matched:
        return None

    snippet = str(text).strip().replace("\n", " ")
    if len(snippet) > 180:
        snippet = snippet[:180] + "..."

    # If the match only became visible after decoding, SAY SO and show the
    # revealed command -- that is the most useful line in the whole report.
    hidden = matched and matched != _plain_keyword_hits(str(text), cfg)
    reveal = ""
    if deob.decoded_payloads:
        decoded = deob.decoded_payloads[-1].strip().replace("\n", " ")
        if len(decoded) > 180:
            decoded = decoded[:180] + "..."
        reveal = f" DECODED base64 ({len(deob.decoded_payloads)} layer(s)): {decoded}"
    elif hidden:
        reveal = " (keywords were obscured in the original and found after normalization)"

    obf = f" Obfuscation signals: {'; '.join(deob.signals)}." if deob.signals else ""

    # Severity follows the WEIGHT of evidence, not the mere presence of a keyword.
    # A single keyword such as 'invoke-webrequest' is routine administration on
    # its own; the same keyword recovered from a base64 blob is not.
    if deob.decoded_payloads and deob.signals:
        severity = "critical"
    elif deob.decoded_payloads or deob.signals or len(matched) >= 3:
        severity = "high"
    else:
        severity = "medium"

    return _make_detection(
        "EVTX-4104", "Suspicious PowerShell script block",
        "A PowerShell script block contained keywords commonly associated with malicious "
        "activity." + (" The command was obfuscated and had to be decoded." if deob.was_obfuscated else ""),
        severity, "medium" if not deob.decoded_payloads else "high",
        "suspicious_powershell", e, "T1059.001",
        BASIS_TECHNIQUE_LIKELY if deob.decoded_payloads else BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Matched: {', '.join(matched)}.{obf} Script: {snippet}{reveal}",
        severity_reason=("Encoded/obfuscated content that decodes to download-and-execute "
                         "keywords is a strong malicious indicator; legitimate scripts rarely "
                         "hide their own commands.") if deob.was_obfuscated else
                        (f"{len(matched)} independent suspicious keywords co-occur, which is "
                         "uncommon in routine administration.") if len(matched) >= 3 else
                        (f"Only {len(matched)} keyword matched and the command is not obfuscated; "
                         "this is frequently legitimate administration. Reported as context."),
        confidence_reason=("Keywords were recovered by decoding, which is far more reliable than "
                           "raw substring matching. Read the decoded command in full before "
                           "concluding.") if deob.decoded_payloads else
                          "Keyword matching can be evaded by novel obfuscation, and legitimate "
                          "admin scripts can match. Read the full block before concluding.",
        suppresses=["EVTX-OBFUS"],
    )


def _plain_keyword_hits(text: str, cfg: DetectionConfig) -> list:
    """Keywords visible WITHOUT any deobfuscation (used only to tell the analyst
    whether decoding was what revealed the match)."""
    low = (text or "").lower()
    return sorted({kw.strip() for kw in cfg.powershell_keywords if kw and kw in low})


def _match_process(cmd: str, cfg: DetectionConfig) -> list:
    return _match_process_full(cmd, cfg)[0]


def _match_process_full(cmd: str, cfg: DetectionConfig):
    """Reasons a command line looks suspicious, plus the deobfuscation result.

    Combination logic catches interleaved arguments
    (``powershell.exe -nop -w hidden -enc ...``), and every check runs against
    the DEOBFUSCATED views, so backticked/concatenated/base64 variants match too.
    """
    if not cmd:
        return [], deobfuscate("")
    result = deobfuscate(cmd)
    low = " \n".join(result.layers).lower()
    reasons: list = []

    if "powershell" in low:
        if " -enc" in low or "-encodedcommand" in low:
            reasons.append("powershell with encoded command")
        if "-w hidden" in low or "-windowstyle hidden" in low:
            reasons.append("powershell with hidden window")
        if "downloadstring" in low or "downloadfile" in low or "net.webclient" in low:
            reasons.append("powershell download cradle")

    if ("cmd" in low or "wscript" in low or "cscript" in low) and "powershell" in low:
        reasons.append("shell/script host launching powershell")

    for sub in cfg.lolbin_patterns:
        if sub in low:
            reasons.append("pattern '" + sub.strip() + "'")

    if "rundll32" in low and ("javascript:" in low or ".dll," in low or "url.dll" in low):
        reasons.append("suspicious rundll32 usage")

    if result.decoded_payloads:
        reasons.append(f"base64 payload decoded ({len(result.decoded_payloads)} layer(s))")
    if result.signals:
        reasons.append("obfuscation: " + "; ".join(result.signals[:2]))

    seen: set = set()
    unique_reasons = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            unique_reasons.append(r)
    return unique_reasons, result


def _rule_suspicious_process(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    if e.event_id != 4688:
        return None
    cmd = e.command_line or e.process_name or ""
    if isinstance(cmd, list):
        cmd = " ".join(str(c) for c in cmd)
    reasons, deob = _match_process_full(str(cmd), cfg)
    if not reasons:
        return None

    lolbin = any("certutil" in r or "mshta" in r or "regsvr32" in r or "bitsadmin" in r
                 for r in reasons)
    technique = "T1218" if lolbin else "T1059"

    snippet = str(cmd).strip()
    if len(snippet) > 180:
        snippet = snippet[:180] + "..."
    if deob.decoded_payloads:
        decoded = deob.decoded_payloads[-1].strip().replace("\n", " ")
        snippet += f"  DECODED: {decoded[:180]}"

    return _make_detection(
        "EVTX-4688", "Suspicious process creation",
        "A process was created with a command line pattern often abused by attackers.",
        "high", "medium", "suspicious_process", e, technique, BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Reasons: {'; '.join(reasons)}. Command: {snippet}",
        severity_reason="Encoded commands and abused system binaries commonly indicate execution attempts.",
        confidence_reason="These tools have legitimate uses; confirm the full command and parent process.",
        user=e.raw.get("SubjectUserName") or e.username,
        suppresses=["EVTX-OBFUS"],
    )


def _rule_obfuscated_command(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """Flag a command that is deliberately HIDING, even with no known keyword.

    This is the rule that survives the arms race. Keyword lists only match
    behaviour someone has already catalogued; an attacker with a novel payload
    defeats them by definition. But almost every attacker still has to *hide* the
    payload, and hiding leaves measurable traces: backtick-shattered tokens,
    long base64 blobs, character-code arithmetic, chained -replace calls.

    Legitimate administrative scripts overwhelmingly do not do these things, so
    "this command is trying not to be read" is actionable on its own -- and it
    degrades gracefully, flagging things we cannot decode instead of missing them
    silently.

    Fires only when the keyword rules did NOT already cover the event, so one
    behaviour still produces one finding.
    """
    if e.event_id not in (4104, 4688):
        return None

    text = e.command_line or e.raw.get("ScriptBlockText") or e.message or ""
    if isinstance(text, list):
        text = " ".join(str(t) for t in text)
    text = str(text)
    if not text.strip():
        return None

    deob = deobfuscate(text)
    signals = deob.signals
    if len(signals) < cfg.obfuscation_min_signals and not deob.decoded_payloads:
        return None

    # Suppressed later if a keyword rule already reported this same record.
    snippet = text.strip().replace("\n", " ")
    if len(snippet) > 180:
        snippet = snippet[:180] + "..."
    reveal = ""
    if deob.decoded_payloads:
        decoded = deob.decoded_payloads[-1].strip().replace("\n", " ")
        reveal = f" DECODED: {decoded[:180]}"

    severity = "high" if (deob.decoded_payloads or len(signals) >= 3) else "medium"
    return _make_detection(
        "EVTX-OBFUS", "Obfuscated command line",
        "A command was constructed to conceal its own contents. No known-bad keyword was "
        "required to reach this conclusion -- the concealment itself is the indicator.",
        severity, "medium", "obfuscated_command", e, "T1027.010", BASIS_TECHNIQUE_POSSIBLE,
        evidence=f"Signals: {'; '.join(signals) or 'encoded payload present'}. "
                 f"Command: {snippet}{reveal}",
        severity_reason="Deliberate concealment is rare in legitimate administration and is a "
                        "recognised precursor to execution. Severity rises when the payload "
                        "decodes or multiple independent techniques are combined.",
        confidence_reason="Some minifiers, installers, and management platforms legitimately "
                          "emit encoded commands. Decode and read the payload before acting; "
                          "allow-list the source if it is a known deployment tool.",
        user=e.raw.get("SubjectUserName") or e.username,
    )




# ---------------------------------------------------------------------------
# Kerberos and Windows authentication
#
# These events are extremely high-volume on a domain controller. The guiding
# principle is the same one used for 4624/4625: individual events are CONTEXT,
# and only volume, distribution, or correlation with other behaviour justifies
# an alert. A single Kerberos failure is a user mistyping a password.
# ---------------------------------------------------------------------------

def _kerberos_reason(event: NormalizedEvent) -> str:
    code = (event.status or "").lower()
    return KERBEROS_FAILURE_CODES.get(code, "")


def _agg_kerberos_failures(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Aggregate 4771 pre-authentication failures into per-account context.

    Mirrors the 4624/4625 aggregation: one low-severity row per account/source,
    never one finding per event. Carries NO MITRE technique -- a failed Kerberos
    pre-auth is an authentication outcome, not evidence of a technique.
    """
    dets: List[Detection] = []
    groups: dict = {}
    for e in events:
        if e.event_id != KERBEROS_FAILURE_ID:
            continue
        key = (e.username or "unknown", e.host or "unknown", e.source_ip or "n/a")
        groups.setdefault(key, []).append(e)

    for (user, host, ip), evs in groups.items():
        times = [x.timestamp for x in evs if x.timestamp]
        first = min(times) if times else None
        reasons = sorted({_kerberos_reason(x) for x in evs} - {""})
        codes = sorted({(x.status or "").lower() for x in evs} - {""})
        benign_only = bool(codes) and all(c in KERBEROS_BENIGN_CODES for c in codes)

        dets.append(
            _make_detection(
                "EVT-KRB-FAIL",
                f"{len(evs)} Kerberos pre-authentication failure(s) for '{user}'",
                "Kerberos pre-authentication failures recorded for context."
                + (" All failure codes indicate infrastructure problems (clock skew or "
                   "unsupported types) rather than credential guessing."
                   if benign_only else ""),
                "low", "high", "kerberos_failure", evs[0],
                mitre_technique="", mapping_basis=BASIS_EVENT_OBSERVED,
                evidence=f"{len(evs)} x 4771 for '{user}' on '{host}' from '{ip}'."
                         + (f" Reason(s): {', '.join(reasons)}." if reasons else ""),
                severity_reason="Kerberos failures are routine; volume-based rules escalate them "
                                "where warranted.",
                confidence_reason="Event 4771 unambiguously records a pre-authentication failure; "
                                  "the cause is given by the failure code.",
                user=user if user != "unknown" else None,
                host=host if host != "unknown" else None,
                source_ip=ip if ip != "n/a" else None,
                timestamp=first,
                related_records=[x.record_id for x in evs],
                event_count=len(evs),
            )
        )
    return dets


def _corr_kerberos_bruteforce(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Repeated 4771 failures from one source -- Kerberos-side password guessing.

    Separated from the 4625 rule because Kerberos failures are a distinct event
    stream with their own codes and thresholds. Clock-skew and unsupported-type
    failures are excluded: they are infrastructure faults, not guessing.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.kerberos_failure_window_minutes)
    failures = [
        e for e in _dated(events)
        if e.event_id == KERBEROS_FAILURE_ID
        and (e.status or "").lower() not in KERBEROS_BENIGN_CODES
    ]

    groups: dict = {}
    for e in failures:
        key = e.source_ip if cfg.is_routable_ip(e.source_ip) else (
            ("account:" + e.username) if e.username else None)
        if key:
            groups.setdefault(key, []).append(e)

    for key, evs in groups.items():
        by_account = key.startswith("account:")
        ip = None if by_account else key
        if cfg.is_allowlisted(source_ip=ip):
            continue

        best, lo, hi, left = 0, 0, 0, 0
        for right in range(len(evs)):
            while evs[right].timestamp - evs[left].timestamp > window:
                left += 1
            if right - left + 1 > best:
                best, lo, hi = right - left + 1, left, right
        if best < cfg.kerberos_failure_medium:
            continue

        cluster = evs[lo:hi + 1]
        accounts = sorted({x.username for x in cluster if x.username})
        if len(accounts) == 1 and cfg.is_allowlisted(user=accounts[0]):
            continue

        all_noise = bool(accounts) and all(cfg.is_noise_account(a) for a in accounts)
        enumeration = sum(1 for x in cluster
                          if (x.status or "").lower() in KERBEROS_ENUMERATION_CODES)
        mostly_enumeration = enumeration > len(cluster) / 2

        if ip is None or all_noise:
            severity, basis = "low", BASIS_EVENT_OBSERVED
            sev_reason = ("Downgraded to context: no routable source IP, or only machine/service "
                          "identities were targeted, which is routine churn.")
        else:
            severity = "high" if best >= cfg.kerberos_failure_high else "medium"
            basis = BASIS_TECHNIQUE_POSSIBLE
            sev_reason = (f"{best} Kerberos failures in {cfg.kerberos_failure_window_minutes} "
                          f"minutes meets the {severity} threshold "
                          f"({cfg.kerberos_failure_medium}/{cfg.kerberos_failure_high}).")

        reasons = sorted({_kerberos_reason(x) for x in cluster} - {""})
        enum_text = (f" {enumeration} failure(s) were 'client not found', which indicates account "
                     "ENUMERATION rather than password guessing.") if enumeration else ""

        dets.append(
            _make_detection(
                "CORR-KRB-BRUTE",
                "Possible Kerberos account enumeration" if mostly_enumeration
                else "Possible Kerberos password guessing",
                f"{best} Kerberos pre-authentication failures from the same "
                f"{'source IP' if ip else 'account'} within "
                f"{cfg.kerberos_failure_window_minutes} minutes.",
                severity, "medium", "kerberos_failure", cluster[0],
                "T1110", basis,
                evidence=f"{best} x 4771 from {'IP ' + ip if ip else 'account ' + (accounts[0] if accounts else '?')} "
                         f"between {cluster[0].iso_time} and {cluster[-1].iso_time}. "
                         f"Accounts: {', '.join(accounts[:5])}{'...' if len(accounts) > 5 else ''}."
                         + (f" Reason(s): {', '.join(reasons)}." if reasons else "") + enum_text,
                severity_reason=sev_reason,
                confidence_reason="Volume-based. A device with a stale saved password produces an "
                                  "identical pattern; confirm the source is not a known client "
                                  "before treating this as an attack.",
                user=accounts[0] if len(accounts) == 1 else None,
                host=cluster[0].host, source_ip=ip, timestamp=cluster[0].timestamp,
                related_records=[x.record_id for x in cluster],
                event_count=best,
                linkage="ip" if ip else "account",
            )
        )
    return dets


def _corr_kerberos_spray(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """One source failing Kerberos pre-auth against MANY DISTINCT accounts."""
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.kerberos_failure_window_minutes)
    failures = [
        e for e in _dated(events)
        if e.event_id == KERBEROS_FAILURE_ID
        and cfg.is_routable_ip(e.source_ip)
        and (e.status or "").lower() not in KERBEROS_BENIGN_CODES
    ]
    by_ip: dict = {}
    for e in failures:
        by_ip.setdefault(e.source_ip, []).append(e)

    for ip, evs in by_ip.items():
        if cfg.is_allowlisted(source_ip=ip):
            continue
        counts: Counter = Counter()
        left, best_n, best_lo, best_hi = 0, 0, 0, 0
        for right in range(len(evs)):
            u = evs[right].username
            if u and not cfg.is_noise_account(u):
                counts[u] += 1
            while evs[right].timestamp - evs[left].timestamp > window:
                lu = evs[left].username
                if lu and not cfg.is_noise_account(lu):
                    counts[lu] -= 1
                    if counts[lu] <= 0:
                        del counts[lu]
                left += 1
            if len(counts) > best_n:
                best_n, best_lo, best_hi = len(counts), left, right

        if best_n < cfg.kerberos_spray_distinct_accounts:
            continue
        cluster = evs[best_lo:best_hi + 1]
        accounts = sorted({x.username for x in cluster if x.username})
        enumeration = sum(1 for x in cluster
                          if (x.status or "").lower() in KERBEROS_ENUMERATION_CODES)

        dets.append(
            _make_detection(
                "CORR-KRB-SPRAY", "Possible Kerberos password spraying",
                f"A single source failed Kerberos pre-authentication against {best_n} distinct "
                f"accounts within {cfg.kerberos_failure_window_minutes} minutes.",
                "high", "medium", "kerberos_failure", cluster[0],
                "T1110.003", BASIS_TECHNIQUE_POSSIBLE,
                evidence=f"Source '{ip}' targeted {best_n} accounts "
                         f"({', '.join(accounts[:5])}{'...' if len(accounts) > 5 else ''}) between "
                         f"{cluster[0].iso_time} and {cluster[-1].iso_time}."
                         + (f" {enumeration} were 'client not found' (enumeration)."
                            if enumeration else ""),
                severity_reason="Few attempts spread across many accounts evades lockout policy and "
                                "is the characteristic shape of spraying.",
                confidence_reason="A misconfigured service, an auth proxy, or a shared NAT gateway "
                                  "can produce this pattern. Confirm the source is not a legitimate "
                                  "relay before acting.",
                user=None, host=cluster[0].host, source_ip=ip,
                timestamp=cluster[0].timestamp,
                related_records=[x.record_id for x in cluster],
                event_count=len(cluster),
                suppresses=["CORR-KRB-BRUTE"],
                linkage="ip",
            )
        )
    return dets


def _rule_account_lockout(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """4740: an account was locked out.

    A lockout is IMPORTANT CONTEXT, never proof of attack. The overwhelmingly
    common cause is a stale saved credential -- a phone, a mapped drive, or a
    scheduled task still presenting an old password.
    """
    if e.event_id != LOCKOUT_ID:
        return None
    account = clean_value(e.username) or "unknown"
    source = clean_value(e.workstation) or clean_value(e.source_ip) or "unrecorded"
    return _make_detection(
        "EVTX-4740", "Account locked out",
        "An account exceeded the failed-logon threshold and was locked out by policy.",
        "medium", "medium", "account_lockout", e, "", BASIS_EVENT_OBSERVED,
        evidence=f"Account '{account}' locked out on '{e.host or 'n/a'}'; "
                 f"caller/workstation: {source}.",
        severity_reason="A lockout confirms repeated failed authentication, but lockout policy "
                        "fires for stale saved passwords just as readily as for attacks.",
        confidence_reason="The lockout itself is certain. Whether it reflects an attack depends "
                          "entirely on the source and the preceding failures.",
        user=account, host=e.host,
    )


def _corr_lockout_after_failures(events: List[NormalizedEvent],
                                 cfg: DetectionConfig) -> List[Detection]:
    """A lockout preceded by repeated REMOTE failures from one routable source.

    This is the pairing that distinguishes an attack from a stale credential: the
    lockout is corroborated by failures that share the target account AND a
    routable source IP. Linkage is account + IP, never time alone.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.lockout_window_minutes)
    evs = _dated(events)
    lockouts = [e for e in evs if e.event_id == LOCKOUT_ID]
    failures = [e for e in evs if e.event_id in (4625, KERBEROS_FAILURE_ID)]

    for lock in lockouts:
        account = clean_value(lock.username)
        if not account or cfg.is_allowlisted(user=account):
            continue
        if cfg.is_noise_account(account):
            continue

        prior = [
            f for f in failures
            if clean_value(f.username) and clean_value(f.username).lower() == account.lower()
            and lock.timestamp - window <= f.timestamp <= lock.timestamp
        ]
        routable = [f for f in prior if cfg.is_routable_ip(f.source_ip)]
        if len(routable) < cfg.failed_then_success_min_failures:
            continue

        sources = sorted({f.source_ip for f in routable if f.source_ip})
        single_source = len(sources) == 1
        severity = "high" if single_source else "medium"

        dets.append(
            _make_detection(
                "CORR-LOCKOUT-BRUTE", "Account lockout following repeated remote failures",
                f"Account '{account}' was locked out after {len(routable)} failed remote "
                "authentication attempts from a routable source.",
                severity, "medium", "account_lockout", lock, "T1110", BASIS_TECHNIQUE_POSSIBLE,
                evidence=f"{len(routable)} failure(s) for '{account}' from "
                         f"{', '.join(sources[:3])}{'...' if len(sources) > 3 else ''} in the "
                         f"{cfg.lockout_window_minutes} minutes before the lockout at "
                         f"{lock.iso_time}.",
                severity_reason=("All failures came from a single routable source, which is the "
                                 "pattern of a targeted guessing attempt.") if single_source else
                                ("Failures came from multiple sources, which is also consistent "
                                 "with one user's devices holding a stale password."),
                confidence_reason="A phone, mapped drive, or scheduled task with an outdated "
                                  "password produces this exact sequence. Identify the source "
                                  "device before treating it as an attack.",
                user=account, host=lock.host,
                source_ip=sources[0] if single_source else None,
                related_records=[f.record_id for f in routable] + [lock.record_id],
                event_count=len(routable) + 1,
                suppresses=["EVTX-4740"],
                linkage="account+ip" if single_source else "account",
            )
        )
    return dets


def _corr_multi_account_lockout(events: List[NormalizedEvent],
                                cfg: DetectionConfig) -> List[Detection]:
    """Several DIFFERENT accounts locked out in one window -- spraying or a
    misconfigured service presenting one stale credential everywhere."""
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.lockout_window_minutes)
    lockouts = [e for e in _dated(events) if e.event_id == LOCKOUT_ID]
    if len(lockouts) < cfg.lockout_multi_account_threshold:
        return dets

    left, best = 0, (0, 0, 0)
    for right in range(len(lockouts)):
        while lockouts[right].timestamp - lockouts[left].timestamp > window:
            left += 1
        window_accounts = {name for name in
                           (clean_value(x.username) for x in lockouts[left:right + 1]) if name}
        if len(window_accounts) > best[0]:
            best = (len(window_accounts), left, right)

    count, lo, hi = best
    if count < cfg.lockout_multi_account_threshold:
        return dets

    cluster = lockouts[lo:hi + 1]
    accounts = sorted({name for name in (clean_value(x.username) for x in cluster) if name})
    dets.append(
        _make_detection(
            "CORR-LOCKOUT-MULTI", "Multiple accounts locked out in a short window",
            f"{count} different accounts were locked out within "
            f"{cfg.lockout_window_minutes} minutes.",
            "high", "medium", "account_lockout", cluster[0], "T1110.003",
            BASIS_TECHNIQUE_POSSIBLE,
            evidence=f"Accounts locked: {', '.join(accounts[:6])}"
                     f"{'...' if len(accounts) > 6 else ''} between {cluster[0].iso_time} "
                     f"and {cluster[-1].iso_time}.",
            severity_reason="Simultaneous lockouts across unrelated accounts rarely happen by "
                            "chance and are a common side effect of password spraying.",
            confidence_reason="A single misconfigured service or deployment script presenting one "
                              "stale credential against many accounts produces the same result. "
                              "Check whether the lockouts share a caller computer.",
            user=None, host=cluster[0].host,
            related_records=[x.record_id for x in cluster],
            event_count=len(cluster),
            suppresses=["EVTX-4740"],
            linkage="time+account-set",
        )
    )
    return dets


def _rule_explicit_credentials(e: NormalizedEvent, cfg: DetectionConfig) -> Optional[Detection]:
    """4648: a process authenticated using EXPLICIT credentials (RunAs).

    Reported as low-severity context by default. This event is generated
    constantly by legitimate administration, scheduled tasks, and management
    agents; alerting on it alone would bury an analyst.
    """
    if e.event_id != EXPLICIT_CREDS_ID:
        return None
    subject = clean_value(e.subject_user) or clean_value(e.raw.get("SubjectUserName"))
    target = clean_value(e.username) or clean_value(e.raw.get("TargetUserName"))
    server = clean_value(e.target_server)
    if subject and target and subject.lower() == target.lower():
        return None            # a process re-authenticating as itself is noise

    return _make_detection(
        "EVTX-4648", "Explicit credential use",
        "A process authenticated using credentials explicitly supplied to it "
        "(for example RunAs, a scheduled task, or a remote administration tool).",
        "low", "medium", "explicit_credentials", e, "", BASIS_EVENT_OBSERVED,
        evidence=f"'{subject or 'unknown'}' used the credentials of "
                 f"'{target or 'unknown'}'"
                 + (f" against '{server}'" if server else "")
                 + (f" via {e.process_name}" if e.process_name else "") + ".",
        severity_reason="Explicit credential use is routine administration on its own; it becomes "
                        "meaningful only alongside suspicious execution or persistence.",
        confidence_reason="The event reliably records the credential switch. Whether it is "
                          "legitimate depends on the process and the target account.",
        user=target, host=e.host,
    )


def _corr_explicit_creds_then_execution(events: List[NormalizedEvent],
                                        cfg: DetectionConfig) -> List[Detection]:
    """Explicit credentials followed by suspicious execution or persistence.

    Linked by ACCOUNT plus host, within the chain window -- not by time alone.
    This is the sequence behind "stolen credential used to run something", and it
    is materially stronger evidence than either event by itself.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.chain_window_minutes)
    evs = _dated(events)
    creds = [e for e in evs if e.event_id == EXPLICIT_CREDS_ID]
    if not creds:
        return dets

    followups = [e for e in evs if e.event_id in (4688, 7045, 4697, 4698)]
    for cred in creds:
        target = clean_value(cred.username)
        if not target or cfg.is_allowlisted(user=target):
            continue

        for follow in followups:
            if not (cred.timestamp <= follow.timestamp <= cred.timestamp + window):
                continue
            if cred.host and follow.host and cred.host != follow.host:
                continue

            # The follow-up must itself be suspicious; a benign process is not evidence.
            if follow.event_id == 4688:
                reasons, _ = _match_process_full(str(follow.command_line or ""), cfg)
                if not reasons:
                    continue
                what = "a suspicious process"
            elif follow.event_id in (7045, 4697):
                image = clean_value(follow.raw.get("ImagePath")) or ""
                if not cfg.is_suspicious_path(image):
                    continue
                what = "a service from a suspicious path"
            else:
                task = parse_task_content(follow.raw.get("TaskContent"))
                if not task.get("full_command"):
                    continue
                task_reasons, _ = _match_process_full(task["full_command"], cfg)
                if not task_reasons:
                    continue
                what = "a scheduled task with a suspicious action"

            dets.append(
                _make_detection(
                    "CORR-CREDS-EXEC", "Explicit credential use followed by suspicious execution",
                    f"Credentials for '{target}' were explicitly supplied, and {what} followed on "
                    f"the same host within {cfg.chain_window_minutes} minutes.",
                    "high", "medium", "explicit_credentials", follow, "T1078",
                    BASIS_TECHNIQUE_LIKELY,
                    evidence=f"4648 for '{target}' at {cred.iso_time}"
                             + (f" via {cred.process_name}" if cred.process_name else "")
                             + f"; then event {follow.event_id} at {follow.iso_time} ({what}).",
                    severity_reason="Supplying alternate credentials and immediately running "
                                    "something suspicious is a recognised lateral-movement and "
                                    "privilege-use pattern.",
                    confidence_reason="Administrators legitimately RunAs and then install software. "
                                      "Linked by account and host, not by time alone -- but confirm "
                                      "the operator before concluding.",
                    user=target, host=follow.host,
                    related_records=[cred.record_id, follow.record_id],
                    event_count=2,
                    suppresses=["EVTX-4648"],
                    linkage="account+host",
                )
            )
            break
    return dets


def _corr_kerberoasting(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """4769 burst: one account requesting service tickets for MANY DISTINCT SPNs.

    This is the observable shape of Kerberoasting ENUMERATION. It is deliberately
    conservative:
      * a single 4769 is normal and never reported,
      * legacy RC4 encryption alone is NEVER sufficient -- plenty of healthy
        estates still issue RC4 tickets,
      * the finding is capped at technique_possible, because the same burst is
        produced by legitimate service discovery and monitoring tools.
    Confirming Kerberoasting requires evidence this log does not contain (what the
    attacker did with the tickets offline).
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.kerberoast_window_minutes)
    tickets = [
        e for e in _dated(events)
        if e.event_id == KERBEROS_SERVICE_TICKET_ID and clean_value(e.service_target)
    ]
    by_account: dict = {}
    for e in tickets:
        user = clean_value(e.username)
        if not user or cfg.is_noise_account(user) or cfg.is_allowlisted(user=user):
            continue
        by_account.setdefault(user, []).append(e)

    for account, evs in by_account.items():
        counts: Counter = Counter()
        left, best_n, best_lo, best_hi = 0, 0, 0, 0
        for right in range(len(evs)):
            spn = clean_value(evs[right].service_target)
            if spn:
                counts[spn] += 1
            while evs[right].timestamp - evs[left].timestamp > window:
                lspn = clean_value(evs[left].service_target)
                if lspn:
                    counts[lspn] -= 1
                    if counts[lspn] <= 0:
                        del counts[lspn]
                left += 1
            if len(counts) > best_n:
                best_n, best_lo, best_hi = len(counts), left, right

        if best_n < cfg.kerberoast_distinct_spns:
            continue

        cluster = evs[best_lo:best_hi + 1]
        spns = sorted({spn for spn in (clean_value(x.service_target) for x in cluster) if spn})
        legacy = [x for x in cluster
                  if (x.ticket_encryption or "") in LEGACY_TICKET_ENCRYPTION]
        enc_note = ""
        if legacy:
            names = sorted({TICKET_ENCRYPTION.get(x.ticket_encryption or "", "unknown")
                            for x in legacy})
            enc_note = (f" {len(legacy)} ticket(s) used legacy encryption ({', '.join(names)}), "
                        "which is what roasting tools prefer -- but many estates still use it "
                        "legitimately.")

        dets.append(
            _make_detection(
                "CORR-KERBEROAST", "Service-ticket enumeration (possible Kerberoasting)",
                f"Account '{account}' requested service tickets for {best_n} distinct service "
                f"principals within {cfg.kerberoast_window_minutes} minutes.",
                "high" if legacy else "medium", "low", "kerberoasting", cluster[0],
                "T1558.003", BASIS_TECHNIQUE_POSSIBLE,
                evidence=f"{best_n} distinct SPNs requested by '{account}' between "
                         f"{cluster[0].iso_time} and {cluster[-1].iso_time}: "
                         f"{', '.join(spns[:5])}{'...' if len(spns) > 5 else ''}.{enc_note}",
                severity_reason=("A broad service-ticket sweep combined with legacy encryption "
                                 "matches the enumeration stage of Kerberoasting.") if legacy else
                                ("A broad service-ticket sweep is unusual for a single user "
                                 "account, though modern encryption makes offline cracking harder."),
                confidence_reason="Confidence is deliberately LOW. Service discovery tools, "
                                  "monitoring agents, backup software, and vulnerability scanners "
                                  "produce identical bursts. This log cannot show what was done "
                                  "with the tickets afterwards, which is what would confirm "
                                  "Kerberoasting. Treat as a lead, not a conclusion.",
                user=account, host=cluster[0].host, source_ip=cluster[0].source_ip,
                timestamp=cluster[0].timestamp,
                related_records=[x.record_id for x in cluster],
                event_count=len(cluster),
                linkage="account",
            )
        )
    return dets


SINGLE_EVENT_RULES = [
    _rule_account_created,
    _rule_account_enabled,
    _rule_group_add,
    _rule_service_installed,
    _rule_scheduled_task,
    _rule_log_cleared,
    _rule_suspicious_powershell,
    _rule_suspicious_process,
    _rule_obfuscated_command,
    _rule_account_lockout,
    _rule_explicit_credentials,
]


# ---------------------------------------------------------------------------
# Correlation rules
# ---------------------------------------------------------------------------

def _corr_brute_force(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Many 4625 failures from one source within a sliding window (O(n)).

    Emits ONE finding per source cluster (v1 double-fired, by IP and by account).

    Machine accounts (HOST$), built-in identities (SYSTEM, LOCAL SERVICE, ...) and
    placeholder source IPs ('-', '::1', '127.0.0.1') are DOWNGRADED to medium
    context rather than raising a high alert: Kerberos ticket churn and service
    restarts generate this pattern constantly on healthy hosts. They are
    downgraded, not discarded, so the evidence remains visible.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.brute_force_window_minutes)
    failures = [e for e in _dated(events) if e.event_id == 4625]

    groups: dict = {}
    for e in failures:
        key = e.source_ip if cfg.is_routable_ip(e.source_ip) else (
            ("account:" + e.username) if e.username else None
        )
        if key:
            groups.setdefault(key, []).append(e)

    for key, evs in groups.items():
        by_account = key.startswith("account:")
        ip = None if by_account else key
        if cfg.is_allowlisted(source_ip=ip):
            continue

        best, lo, hi = 0, 0, 0
        left = 0
        for right in range(len(evs)):
            while evs[right].timestamp - evs[left].timestamp > window:
                left += 1
            if right - left + 1 > best:
                best, lo, hi = right - left + 1, left, right

        if best < cfg.brute_force_medium:
            continue

        cluster = evs[lo:hi + 1]
        accounts = sorted({e.username for e in cluster if e.username})
        if len(accounts) == 1 and cfg.is_allowlisted(user=accounts[0]):
            continue

        # --- noise classification -------------------------------------------
        all_noise_accounts = bool(accounts) and all(cfg.is_noise_account(a) for a in accounts)
        no_routable_ip = ip is None
        noise_reason = ""
        if all_noise_accounts:
            noise_reason = ("all targeted accounts are machine/service identities, whose "
                            "authentication churn is routine")
        elif no_routable_ip:
            noise_reason = ("no routable source IP was recorded, so the origin cannot be "
                            "attributed to a remote attacker")

        if no_routable_ip:
            # Cannot attribute the origin at all -> pure context, not an alert.
            severity = "low"
            basis = BASIS_EVENT_OBSERVED
            sev_reason = (f"Downgraded to context: {noise_reason}. Set downgrade_machine_accounts / "
                          "noise_source_ips in config to change this.")
        elif noise_reason:
            # Real routable source, but only machine/service identities targeted.
            severity = "medium"
            basis = BASIS_EVENT_OBSERVED
            sev_reason = (f"Downgraded from high: {noise_reason}, though the source IP is routable. "
                          "Set downgrade_machine_accounts=false in config to treat as high.")
        else:
            severity = "high" if best >= cfg.brute_force_high else "medium"
            basis = BASIS_TECHNIQUE_POSSIBLE
            sev_reason = (f"{best} failures in {cfg.brute_force_window_minutes} minutes meets the "
                          f"{severity} threshold ({cfg.brute_force_medium}/{cfg.brute_force_high}).")

        enumeration = sum(1 for e in cluster if e.status in ENUMERATION_STATUS)
        enum_txt = (f" {enumeration} failure(s) were 'user name does not exist' "
                    "(possible account enumeration).") if enumeration else ""
        origin = f"source IP '{ip}'" if ip else f"account '{accounts[0] if accounts else 'unknown'}'"
        acct_txt = ", ".join(accounts[:5]) + ("..." if len(accounts) > 5 else "")

        dets.append(
            _make_detection(
                "CORR-BRUTE", "Possible brute-force / password guessing",
                f"{best} failed logons from the same {'source IP' if ip else 'account'} within "
                f"{cfg.brute_force_window_minutes} minutes."
                + (f" Downgraded: {noise_reason}." if noise_reason else ""),
                severity, "medium", "brute_force", cluster[0], "T1110", basis,
                evidence=f"{best} x 4625 from {origin} between {cluster[0].iso_time} and "
                         f"{cluster[-1].iso_time}. Accounts targeted: {acct_txt or 'unknown'}.{enum_txt}",
                severity_reason=sev_reason,
                confidence_reason="Volume-based. A misconfigured client with stale credentials "
                                  "produces an identical pattern; verify the source is not a "
                                  "known service.",
                user=accounts[0] if len(accounts) == 1 else None,
                host=cluster[0].host,
                source_ip=ip,
                timestamp=cluster[0].timestamp,
                related_records=[e.record_id for e in cluster],
                event_count=best,
                linkage="ip" if ip else "account",
            )
        )
    return dets


def _corr_password_spray(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """One source failing against MANY DISTINCT accounts.

    Uses an INCREMENTAL sliding window (Counter add/remove) -- O(n). The previous
    version re-sliced the list and rebuilt a set on every iteration, which was
    O(n^2) and took minutes on a busy domain controller.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.spray_window_minutes)
    failures = [
        e for e in _dated(events)
        if e.event_id == 4625 and cfg.is_routable_ip(e.source_ip)
    ]

    by_ip: dict = {}
    for e in failures:
        by_ip.setdefault(e.source_ip, []).append(e)

    for ip, evs in by_ip.items():
        if cfg.is_allowlisted(source_ip=ip):
            continue

        counts: Counter = Counter()
        left = 0
        best_n, best_lo, best_hi = 0, 0, 0
        for right in range(len(evs)):
            u = evs[right].username
            if u and not cfg.is_noise_account(u):
                counts[u] += 1
            while evs[right].timestamp - evs[left].timestamp > window:
                lu = evs[left].username
                if lu and not cfg.is_noise_account(lu):
                    counts[lu] -= 1
                    if counts[lu] <= 0:
                        del counts[lu]
                left += 1
            if len(counts) > best_n:
                best_n, best_lo, best_hi = len(counts), left, right

        if best_n < cfg.spray_distinct_accounts:
            continue

        cluster = evs[best_lo:best_hi + 1]
        accounts = sorted({e.username for e in cluster if e.username})
        enumeration = sum(1 for e in cluster if e.status in ENUMERATION_STATUS)
        enum_txt = (f" {enumeration} failure(s) were 'user name does not exist', "
                    "which suggests account enumeration.") if enumeration else ""

        dets.append(
            _make_detection(
                "CORR-SPRAY", "Possible password spraying",
                f"A single source failed to authenticate against {best_n} distinct accounts "
                f"within {cfg.spray_window_minutes} minutes.",
                "high", "medium", "brute_force", cluster[0], "T1110.003", BASIS_TECHNIQUE_POSSIBLE,
                evidence=f"Source '{ip}' targeted {best_n} accounts "
                         f"({', '.join(accounts[:5])}{'...' if len(accounts) > 5 else ''}) between "
                         f"{cluster[0].iso_time} and {cluster[-1].iso_time}.{enum_txt}",
                severity_reason="Few attempts spread across many accounts evades lockout policy and "
                                "strongly suggests spraying rather than user error.",
                confidence_reason="A misconfigured scanner, auth proxy, or a shared NAT/jump host can "
                                  "produce this pattern. Confirm the source is not a legitimate relay.",
                user=None,           # many accounts: naming one would mislead
                host=cluster[0].host,
                source_ip=ip,
                timestamp=cluster[0].timestamp,
                related_records=[e.record_id for e in cluster],
                event_count=len(cluster),
                suppresses=["CORR-BRUTE"],
                linkage="ip",
            )
        )
    return dets


def _corr_failed_then_success(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Repeated failures then a success for the same account -- REMOTE only.

    This rule was the tool's largest false-positive source. v2 required
    "same source IP OR same host", but on a single-host export the host test is
    trivially true, so a user mistyping their password at their own keyboard and
    then logging in was reported HIGH.

    A console typo (logon type 2/11) is not credential guessing. This rule now
    requires:
      * the failures to be REMOTE authentication (type 3/8/10 by default),
      * a routable source IP (not '-', '::1', '127.0.0.1'),
      * the SAME source IP for the failures and the success,
      * the success within a window of the LAST failure.
    Interactive sequences are left to the low-severity logon context finding.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.failed_then_success_window_minutes)
    evs = _dated(events)

    accounts: dict = {}
    for e in evs:
        if e.event_id in (4624, 4625) and e.username:
            rec = accounts.setdefault(e.username, {"fail": [], "success": []})
            rec["fail" if e.event_id == 4625 else "success"].append(e)

    for account, rec in accounts.items():
        fails, successes = rec["fail"], rec["success"]
        if len(fails) < cfg.failed_then_success_min_failures or not successes:
            continue
        if cfg.is_allowlisted(user=account):
            continue
        if cfg.is_noise_account(account):
            continue  # machine/service account churn -- see _agg_logon_activity

        # Only remote failures with a usable source IP can support this finding.
        remote_fails = [
            f for f in fails
            if cfg.is_remote_logon(f.logon_type) and cfg.is_routable_ip(f.source_ip)
        ]
        if len(remote_fails) < cfg.failed_then_success_min_failures:
            continue

        last_fail = remote_fails[-1]
        candidates = []
        for s in successes:
            if not (last_fail.timestamp <= s.timestamp <= last_fail.timestamp + window):
                continue
            if not cfg.is_remote_logon(s.logon_type):
                continue
            if cfg.failed_then_success_require_same_ip:
                # Host alone is NOT linkage: on a single-host export every event
                # shares the host, which is what made v2 fire on console typos.
                if not (cfg.is_routable_ip(s.source_ip) and s.source_ip == last_fail.source_ip):
                    continue
            candidates.append(s)
        if not candidates:
            continue

        success = candidates[0]
        window_fails = [f for f in remote_fails if f.timestamp <= success.timestamp]

        # Session linkage (LogonId) is stronger evidence than IP alone.
        linkage = "ip"
        if success.logon_id and any(f.logon_id == success.logon_id for f in window_fails):
            linkage = "session"

        reasons = sorted({FAILURE_REASONS.get(f.status, "") for f in window_fails if f.status} - {""})
        reason_txt = f" Failure reasons: {', '.join(reasons)}." if reasons else ""

        dets.append(
            _make_detection(
                "CORR-BRUTE-SUCCESS", "Remote failed logons followed by a successful logon",
                f"Account '{account}' had {len(window_fails)} failed REMOTE logons and then a "
                "successful remote logon from the same source IP -- possible successful "
                "credential guessing.",
                "high", "medium", "successful_brute_force",
                success, "T1078", BASIS_TECHNIQUE_LIKELY,
                evidence=f"{len(window_fails)} x 4625 (logon type {last_fail.logon_type}) then 4624 "
                         f"for '{account}' at {success.iso_time} from '{success.source_ip}' "
                         f"(within {cfg.failed_then_success_window_minutes} min of the last failure, "
                         f"same source IP).{reason_txt}",
                severity_reason="A successful REMOTE logon from the same IP shortly after repeated "
                                "remote failures is a classic successful-guessing pattern. Interactive "
                                "console typos are excluded and reported only as low-severity context.",
                confidence_reason="The account owner may have corrected a typo over VPN/RDP. "
                                  "Verify with the owner and check what the account did next.",
                user=account, host=success.host, source_ip=success.source_ip,
                related_records=[f.record_id for f in window_fails] + [success.record_id],
                event_count=len(window_fails) + 1,
                linkage=linkage,
            )
        )
    return dets


def _corr_logon_then_service(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """A successful logon shortly followed by a service install on the same host."""
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.chain_window_minutes)
    evs = _dated(events)
    logons = [e for e in evs if e.event_id == 4624]
    services = [e for e in evs if e.event_id in SERVICE_INSTALL_EVENT_IDS]

    for svc in services:
        prior = [
            lg for lg in logons
            if lg.timestamp <= svc.timestamp
            and (svc.timestamp - lg.timestamp) <= window
            and (not lg.host or not svc.host or lg.host == svc.host)
        ]
        if not prior:
            continue
        logon = prior[-1]
        if cfg.is_allowlisted(user=logon.username):
            continue

        dets.append(
            _make_detection(
                "CORR-LOGON-SVC", "Logon followed by service installation",
                "A successful logon was shortly followed by a new service installation on the same host.",
                "high", "medium", "service_installed", svc, "T1543.003", BASIS_TECHNIQUE_LIKELY,
                evidence=f"Logon by '{logon.username or 'unknown'}' at {logon.iso_time}; service "
                         f"'{svc.service_name or 'unknown'}' installed at {svc.iso_time} "
                         f"(within {cfg.chain_window_minutes} min).",
                severity_reason="A logon immediately establishing persistence is a common attack pattern.",
                confidence_reason="Admins also install services after logging in; confirm the binary.",
                user=logon.username, host=svc.host,
                related_records=[logon.record_id, svc.record_id],
                event_count=2,
                suppresses=["EVTX-SVC"],   # the parent already reports the install
            )
        )
    return dets


def _corr_account_then_privilege(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """A new account (4720) then THAT SAME account added to a group.

    Matches by SID first (``TargetSid`` on 4720 vs ``MemberSid`` on 4732) and falls
    back to the name. Real logs often lack MemberName, which is why the previous
    name-only match silently missed this chain on genuine Windows data.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.chain_window_minutes)
    evs = _dated(events)
    creations = [e for e in evs if e.event_id == 4720]
    group_adds = [e for e in evs if e.event_id in GROUP_ADD_EVENT_IDS]

    for create in creations:
        new_user = clean_value(create.username)
        new_sid = clean_value(create.raw.get("TargetSid")) or clean_value(create.target_sid)
        if not new_user and not new_sid:
            continue
        if cfg.is_allowlisted(user=new_user):
            continue

        for add in group_adds:
            if not (create.timestamp <= add.timestamp <= create.timestamp + window):
                continue

            member_name = clean_value(add.raw.get("MemberName"))
            member_sid = clean_value(add.raw.get("MemberSid"))
            group = clean_value(add.raw.get("TargetUserName"))

            # SID match is authoritative; name match is the fallback.
            if new_sid and member_sid:
                matched = new_sid == member_sid
                linkage = "sid"
            elif new_user and member_name:
                matched = new_user.lower() in member_name.lower()
                linkage = "account"
            else:
                matched = False
                linkage = ""
            if not matched:
                continue

            privileged = cfg.is_privileged_group(group)
            label = new_user or member_sid or "unknown"
            dets.append(
                _make_detection(
                    "CORR-NEWADMIN",
                    "New account added to a privileged group" if privileged
                    else "New account added to a group",
                    f"Account '{label}' was created and then added to "
                    f"{'a privileged group' if privileged else 'a group'} within "
                    f"{cfg.chain_window_minutes} minutes.",
                    "high" if privileged else "medium", "medium", "privileged_group_add",
                    add, "T1098", BASIS_TECHNIQUE_LIKELY,
                    evidence=f"Created '{label}' at {create.iso_time}; added to "
                             f"'{group or 'unknown'}' at {add.iso_time} (event {add.event_id}; "
                             f"matched by {linkage}).",
                    severity_reason="Create-then-elevate is a classic persistence + escalation chain."
                                    if privileged else "Group is not on the privileged list.",
                    confidence_reason="Legitimate onboarding looks identical; confirm against IT records.",
                    user=label, host=add.host,
                    related_records=[create.record_id, add.record_id],
                    event_count=2,
                    suppresses=["EVTX-GRPADD"],
                    linkage=linkage,
                )
            )
            break
    return dets


def _corr_powershell_then_clear(events: List[NormalizedEvent], cfg: DetectionConfig) -> List[Detection]:
    """Suspicious PowerShell followed by a log clear -- now time-bounded.

    v1 had no window: a script at 09:00 and a clear at 23:00 still correlated.
    """
    dets: List[Detection] = []
    window = timedelta(minutes=cfg.ps_clear_window_minutes)
    evs = _dated(events)
    susp_ps = [
        e for e in evs
        if e.event_id == 4104
        and _match_powershell(str(e.command_line or e.raw.get("ScriptBlockText") or e.message or ""), cfg)
    ]
    clears = [e for e in evs if e.event_id == 1102]

    for clear in clears:
        prior = [
            p for p in susp_ps
            if clear.timestamp - window <= p.timestamp <= clear.timestamp
            and (not p.host or not clear.host or p.host == clear.host)
        ]
        if not prior:
            continue
        ps = prior[-1]
        dets.append(
            _make_detection(
                "CORR-PS-CLEAR", "Suspicious PowerShell followed by log clearing",
                "Suspicious PowerShell activity was followed by the security log being cleared "
                "on the same host.",
                "critical", "medium", "log_cleared", clear, "T1070.001", BASIS_TECHNIQUE_LIKELY,
                evidence=f"Suspicious PowerShell at {ps.iso_time}; security log cleared at "
                         f"{clear.iso_time} (within {cfg.ps_clear_window_minutes} min, same host).",
                severity_reason="Execution followed by evidence destruction strongly suggests a "
                                "deliberate intrusion.",
                confidence_reason="Timing-based. Confirm both actions were performed by the same actor.",
                user=clear.username, host=clear.host,
                related_records=[ps.record_id, clear.record_id],
                event_count=2,
                suppresses=["EVTX-1102"],
            )
        )
    return dets


CORRELATION_RULES = [
    _corr_brute_force,
    _corr_kerberos_bruteforce,
    _corr_kerberos_spray,
    _corr_lockout_after_failures,
    _corr_multi_account_lockout,
    _corr_explicit_creds_then_execution,
    _corr_kerberoasting,
    _corr_password_spray,
    _corr_failed_then_success,
    _corr_logon_then_service,
    _corr_account_then_privilege,
    _corr_powershell_then_clear,
]


# ---------------------------------------------------------------------------
# Suppression (deduplication)
# ---------------------------------------------------------------------------

# Instrumentation for the complexity regression test. Counting the inner-loop
# comparisons makes the "is suppression still sub-quadratic?" assertion
# deterministic and machine-independent -- a wall-clock ratio was flaky in CI,
# which is worse than no test because it teaches people to ignore red builds.
_SUPPRESSION_COMPARISONS = 0


def suppression_comparison_count() -> int:
    """Inner-loop comparisons performed by the last _apply_suppression call."""
    return _SUPPRESSION_COMPARISONS


def _apply_suppression(candidates: List[Detection], parents: List[Detection]) -> None:
    """Mark findings already reported by a more specific parent finding.

    One real behaviour should be counted once:
      * a service install covered by CORR-LOGON-SVC needs no standalone EVTX-SVC;
      * a burst of failures against many accounts is *spraying*, so CORR-SPRAY
        subsumes the generic CORR-BRUTE for the same records.

    Suppressed findings are retained (for traceability), just not counted.

    Implementation note: children are indexed by ``(detection_id, record_id)``
    first. Comparing every parent against every child is O(n^2), which was fine
    while only correlations could suppress, but became a real bottleneck once
    single-event rules could suppress each other -- a 20,000-event log spent most
    of its time here. The index makes it proportional to the evidence actually
    referenced.
    """
    global _SUPPRESSION_COMPARISONS
    _SUPPRESSION_COMPARISONS = 0

    index: dict = {}
    for child in candidates:
        for record in child.related_records:
            index.setdefault((child.detection_id, record), []).append(child)

    for parent in parents:
        if not parent.suppresses:
            continue
        for suppressed_id in parent.suppresses:
            for record in parent.related_records:
                for child in index.get((suppressed_id, record), ()):
                    _SUPPRESSION_COMPARISONS += 1
                    if child is parent or child.suppressed_by:
                        continue
                    child.suppressed_by = parent.detection_id


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_detections(events: List[NormalizedEvent], cfg: Optional[DetectionConfig] = None):
    """Run all rules. Returns ``(active, suppressed)`` detections, time-sorted.

    ``active`` are the findings to act on. ``suppressed`` are retained purely for
    traceability -- they are real observations already reported by a correlation.
    """
    cfg = cfg or DetectionConfig()

    # Guarantee record ids even if the caller built events by hand.
    for i, e in enumerate(events):
        if e.record_id is None:
            e.record_id = i

    singles: List[Detection] = []
    for e in events:
        for rule in SINGLE_EVENT_RULES:
            det = rule(e, cfg)
            if det is not None:
                singles.append(det)

    context = _agg_logon_activity(events, cfg) + _agg_kerberos_failures(events, cfg)

    correlations: List[Detection] = []
    for rule in CORRELATION_RULES:
        correlations.extend(rule(events, cfg))

    # Suppression runs in both directions among findings:
    #   * correlations subsume single-event findings they already report,
    #   * a more specific correlation subsumes a generic one (spray > brute force),
    #   * a keyword rule subsumes the generic "this looks obfuscated" finding on
    #     the same record, so one command yields one finding.
    _apply_suppression(singles + correlations, correlations + singles)

    everything = correlations + singles + context
    active = [d for d in everything if not d.suppressed_by]
    suppressed = [d for d in everything if d.suppressed_by]

    def _time_key(d):
        return (d.timestamp is None, d.timestamp or datetime.min)

    active.sort(key=_time_key)
    suppressed.sort(key=_time_key)
    return active, suppressed
