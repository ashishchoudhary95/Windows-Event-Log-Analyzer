"""Parsers that convert exported Windows Event Log files into NormalizedEvent.

Supported inputs:
  * Windows exported Event Log XML -- including the *bare, concatenated*
    ``<Event>`` fragments that ``wevtutil`` emits (no root element), and the
    ``<Events>``-wrapped form that Event Viewer produces.
  * CSV (one event per row, flexible column names).
  * JSON fixtures (a list of event objects).
  * ``.evtx`` binary logs, if the optional ``python-evtx`` package is installed.

Two real-world lessons are baked in here, both found by testing against an
actual Windows Security log rather than handcrafted fixtures:

1. **Encoding.** PowerShell's ``>`` redirection writes **UTF-16LE with a BOM**.
   Reading that as UTF-8 yields interleaved NULs and a hard ``ParseError``.
   :func:`_read_text` sniffs BOMs (and BOM-less UTF-16) and decodes correctly.
   We never use ``errors="replace"`` -- silently mangling bytes hides real bugs.

2. **Timestamp precision.** Windows records 100-nanosecond precision, i.e.
   **seven** fractional digits (``2026-07-12T12:55:49.5031704Z``). Python's
   ``%f`` accepts at most six, and ``datetime.fromisoformat`` on Python <= 3.10
   accepts only three or six. Left unhandled, every real timestamp parsed as
   ``None``, which silently disabled every correlation rule.
   :func:`_clamp_fraction` truncates to microseconds first.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, List, Optional

from models import NormalizedEvent


class ParserError(Exception):
    """Unrecoverable parsing problem (bad path, bad encoding, unsupported type)."""


# ---------------------------------------------------------------------------
# Encoding-aware reading
# ---------------------------------------------------------------------------

def _read_text(path: Path) -> str:
    """Decode a log file, honouring BOMs and BOM-less UTF-16.

    PowerShell 5.1 (`wevtutil ... > file.xml`) emits UTF-16LE with a BOM, so a
    naive UTF-8 read produces NUL characters and "not well-formed (invalid
    token): line 1, column 11". We sniff instead of guessing, and we raise a
    clear error rather than silently substituting replacement characters.
    """
    raw = path.read_bytes()

    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")           # BOM tells Python the endianness
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig")

    # BOM-less UTF-16. Guessing LE first and accepting any non-error decode was
    # a silent-corruption bug: big-endian bytes decode "successfully" into
    # garbage CJK, producing ZERO events and a clean exit. Decide endianness
    # from NUL POSITION instead: ASCII in UTF-16LE is 'A\x00' (NUL at odd
    # offsets); in UTF-16BE it is '\x00A' (NUL at even offsets).
    head = raw[:1024]
    if head.count(0) > 8:
        even_nulls = sum(1 for i in range(0, len(head) - 1, 2) if head[i] == 0)
        odd_nulls = sum(1 for i in range(1, len(head), 2) if head[i] == 0)
        order = ["utf-16-be", "utf-16-le"] if even_nulls > odd_nulls else ["utf-16-le", "utf-16-be"]
        for enc in order:
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParserError(
            f"Could not decode '{path.name}' as UTF-8/UTF-16 ({exc}). "
            "Re-export as UTF-8, for example:\n"
            "  wevtutil qe Security /f:xml /c:200 | Out-File -Encoding utf8 security.xml"
        ) from exc


def file_sha256(path: Path) -> str:
    """Hash the input so a report can be tied to the exact file analyzed."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Field mappings: raw EventData key -> normalized attribute (first match wins)
# ---------------------------------------------------------------------------

_USERNAME_KEYS = ["TargetUserName", "SubjectUserName", "AccountName", "MemberName", "User", "Account"]
_IP_KEYS = ["IpAddress", "SourceAddress", "SourceNetworkAddress", "ClientAddress"]
_LOGON_TYPE_KEYS = ["LogonType"]
_PROCESS_KEYS = ["NewProcessName", "ProcessName", "Image", "Application"]
_COMMAND_KEYS = ["CommandLine", "ScriptBlockText", "ProcessCommandLine"]
_SERVICE_KEYS = ["ServiceName", "ServiceFileName", "ImagePath"]
_TASK_KEYS = ["TaskName"]
_STATUS_KEYS = ["SubStatus", "Status"]          # SubStatus is the specific reason
_LOGON_ID_KEYS = ["TargetLogonId", "LogonId", "SubjectLogonId"]
_TARGET_SID_KEYS = ["TargetSid", "TargetUserSid", "MemberSid"]
# Kerberos (4768/4769/4771) and explicit-credential (4648) fields.
_SERVICE_NAME_KEYS = ["ServiceName"]          # 4769: the SPN being requested
_TICKET_ENC_KEYS = ["TicketEncryptionType"]   # 0x17 = RC4 (legacy), 0x12 = AES256
_PREAUTH_KEYS = ["PreAuthType"]
_TARGET_SERVER_KEYS = ["TargetServerName", "TargetInfo"]
_WORKSTATION_KEYS = ["WorkstationName", "Workstation"]
_LOGON_GUID_KEYS = ["LogonGuid"]
_SUBJECT_USER_KEYS = ["SubjectUserName"]

# Values Windows uses to mean "not applicable".
_NULLISH = {None, "", "-", "N/A", "n/a", "NULL"}


def clean_value(value: Any) -> Optional[str]:
    """Normalize a raw Windows field value; return None when it means "absent".

    Windows writes ``-`` for many empty fields (MemberName, IpAddress, ...).
    ``-`` is TRUTHY in Python, so ``a.get("MemberName") or a.get("MemberSid")``
    silently kept the dash and never reached the SID fallback. Every rule must
    go through this helper.
    """
    if isinstance(value, list):
        value = next((v for v in value if v not in _NULLISH), None)
    if value is None:
        return None
    s = str(value).strip()
    return None if s in _NULLISH else s


def _pick(data: dict, keys: Iterable[str]) -> Optional[str]:
    """First non-empty value whose key matches (case-insensitive)."""
    lowered = {}
    for k, v in data.items():
        key = str(k).lower()
        if key not in lowered:          # keep the FIRST occurrence of a duplicate
            lowered[key] = v
    for key in keys:
        val = lowered.get(key.lower())
        if isinstance(val, list):
            val = next((x for x in val if x not in _NULLISH), None)
        if val not in _NULLISH:
            return str(val)
    return None


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

_FRACTION_RE = re.compile(r"\.(\d+)")

_TS_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
]


def _clamp_fraction(text: str) -> str:
    """Trim sub-microsecond precision.

    Windows writes 100-ns precision (7 digits). ``%f`` accepts at most 6, and
    Python <= 3.10's ``fromisoformat`` accepts only 3 or 6. Without this, real
    Windows timestamps silently become ``None``.
    """
    m = _FRACTION_RE.search(text)
    if m and len(m.group(1)) > 6:
        return text[: m.start(1) + 6] + text[m.end(1):]
    return text


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse a timestamp into a naive UTC datetime, or None if unparseable."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = _clamp_fraction(str(value).strip())
        iso_text = text.replace("Z", "+00:00")
        dt = None
        try:
            dt = datetime.fromisoformat(iso_text)
        except ValueError:
            for fmt in _TS_FORMATS:
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

def _normalize_record(event_id, timestamp, host, provider, channel, data, message="") -> NormalizedEvent:
    try:
        eid = int(str(event_id).strip()) if event_id not in (None, "") else None
    except (ValueError, TypeError):
        eid = None

    return NormalizedEvent(
        timestamp=parse_timestamp(timestamp),
        event_id=eid,
        host=str(host) if host not in _NULLISH else None,
        provider=str(provider) if provider not in _NULLISH else None,
        channel=str(channel) if channel not in _NULLISH else None,
        username=_pick(data, _USERNAME_KEYS),
        source_ip=_pick(data, _IP_KEYS),
        logon_type=_pick(data, _LOGON_TYPE_KEYS),
        process_name=_pick(data, _PROCESS_KEYS),
        command_line=_pick(data, _COMMAND_KEYS),
        service_name=_pick(data, _SERVICE_KEYS),
        task_name=_pick(data, _TASK_KEYS),
        status=(_pick(data, _STATUS_KEYS) or "").lower() or None,
        logon_id=_pick(data, _LOGON_ID_KEYS),
        target_sid=_pick(data, _TARGET_SID_KEYS),
        event_record_id=_pick(data, ["EventRecordID"]),
        service_target=_pick(data, _SERVICE_NAME_KEYS),
        ticket_encryption=(_pick(data, _TICKET_ENC_KEYS) or "").lower() or None,
        pre_auth_type=_pick(data, _PREAUTH_KEYS),
        target_server=_pick(data, _TARGET_SERVER_KEYS),
        workstation=_pick(data, _WORKSTATION_KEYS),
        logon_guid=_pick(data, _LOGON_GUID_KEYS),
        subject_user=_pick(data, _SUBJECT_USER_KEYS),
        raw_timestamp=str(timestamp) if timestamp not in (None, "") else "",
        message=message or "",
        raw=dict(data),
    )


def _assign_record_ids(events: List[NormalizedEvent]) -> List[NormalizedEvent]:
    for i, e in enumerate(events):
        e.record_id = i
    return events


def deduplicate(events: List[NormalizedEvent]) -> tuple:
    """Drop exact duplicate source records; return ``(unique, duplicates_dropped)``.

    Overlapping exports (a normal DFIR reality: two `wevtutil` runs, or a merged
    log) repeat the same record. Left alone, duplicates inflate counts and can
    push a benign account over the brute-force threshold.

    Dedup key: ``(host, channel, provider, EventRecordID)`` -- the stable Windows
    identity of a record. EventRecordID is only unique *per host*, so the host is
    part of the key. When EventRecordID is absent we fall back to a content
    fingerprint (timestamp + event id + user + ip + logon id) rather than merging
    blindly.
    """
    seen: set = set()
    unique: List[NormalizedEvent] = []
    duplicates = 0
    for e in events:
        if e.event_record_id:
            key = ("rec", e.host, e.channel, e.provider, e.event_record_id)
        else:
            key = ("fp", e.host, e.channel, e.event_id, e.iso_time,
                   e.username, e.source_ip, e.logon_id)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(e)
    return unique, duplicates


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def parse_json(path: Path, warnings: Optional[list] = None) -> List[NormalizedEvent]:
    """Parse a JSON fixture: a list of event objects, or {"events": [...]}."""
    warnings = warnings if warnings is not None else []
    try:
        raw = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise ParserError(f"Could not parse JSON ({path.name}): {exc}") from exc

    if isinstance(raw, dict) and "events" in raw:
        raw = raw["events"]
    if not isinstance(raw, list):
        raise ParserError("JSON input must be a list of events (or an object with an 'events' list).")

    structural = {"timestamp", "time", "timecreated", "event_id", "eventid", "computer",
                  "host", "provider", "source", "channel", "event_data", "eventdata", "message"}

    events: List[NormalizedEvent] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            warnings.append(f"JSON record #{i} is not an object; skipped.")
            continue
        data = item.get("event_data") or item.get("EventData") or {}
        if not isinstance(data, dict):
            data = {}
        for k, v in item.items():                 # allow flat records too
            if str(k).lower() not in structural and k not in data:
                data[k] = v
        events.append(
            _normalize_record(
                event_id=item.get("event_id") or item.get("EventID") or item.get("eventid"),
                timestamp=item.get("timestamp") or item.get("time") or item.get("TimeCreated"),
                host=item.get("computer") or item.get("host") or item.get("Computer"),
                provider=item.get("provider") or item.get("source") or item.get("Provider"),
                channel=item.get("channel") or item.get("Channel"),
                data=data,
                message=str(item.get("message") or item.get("Message") or ""),
            )
        )
    return _assign_record_ids(events)


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

_CSV_STRUCTURAL = {
    "timestamp": ["timestamp", "time", "timecreated", "date", "datetime"],
    "event_id": ["event_id", "eventid", "id"],
    "host": ["computer", "host", "hostname", "machine"],
    "provider": ["provider", "source", "sourcename"],
    "channel": ["channel", "logname", "log"],
    "message": ["message", "description", "details"],
}


def _csv_lookup(row: dict, names: list) -> Optional[str]:
    lowered = {str(k).lower().strip(): v for k, v in row.items() if k}
    for name in names:
        if name in lowered and lowered[name] not in (None, ""):
            return lowered[name]
    return None


def parse_csv(path: Path, warnings: Optional[list] = None) -> List[NormalizedEvent]:
    """Parse a CSV export. Structural columns are matched by name; all other
    columns are treated as EventData."""
    warnings = warnings if warnings is not None else []
    text = _read_text(path)
    events: List[NormalizedEvent] = []

    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None:
        return events
    structural_cols = {n for names in _CSV_STRUCTURAL.values() for n in names}

    for _i, row in enumerate(reader):
        if row is None or all((v or "").strip() == "" for v in row.values() if v is not None):
            continue
        data = {
            k: v for k, v in row.items()
            if k and str(k).lower().strip() not in structural_cols and v not in (None, "")
        }
        events.append(
            _normalize_record(
                event_id=_csv_lookup(row, _CSV_STRUCTURAL["event_id"]),
                timestamp=_csv_lookup(row, _CSV_STRUCTURAL["timestamp"]),
                host=_csv_lookup(row, _CSV_STRUCTURAL["host"]),
                provider=_csv_lookup(row, _CSV_STRUCTURAL["provider"]),
                channel=_csv_lookup(row, _CSV_STRUCTURAL["channel"]),
                data=data,
                message=_csv_lookup(row, _CSV_STRUCTURAL["message"]) or "",
            )
        )
    return _assign_record_ids(events)


# ---------------------------------------------------------------------------
# XML
# ---------------------------------------------------------------------------

def _strip_ns(tag: str) -> str:
    """'{uri}EventID' -> 'EventID'."""
    return tag.split("}", 1)[1] if "}" in tag else tag


def parse_xml(path: Path, warnings: Optional[list] = None) -> List[NormalizedEvent]:
    """Parse Windows exported Event Log XML.

    Handles both a proper document and the bare concatenated ``<Event>``
    fragments that ``wevtutil`` emits (which have no single root element).
    """
    warnings = warnings if warnings is not None else []
    text = _read_text(path).strip()
    if not text:
        return []

    # wevtutil emits fragments with no root; wrap them so ElementTree is happy.
    # Strip any XML declaration first, since it may not sit at position 0 once
    # we wrap, and a declaration is illegal mid-document.
    decl = re.match(r"^\s*<\?xml[^>]*\?>", text)
    if decl:
        text = text[decl.end():].lstrip()
    if not re.match(r"^\s*<Events\b", text):
        text = "<Events>" + text + "</Events>"

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParserError(
            f"Could not parse XML ({path.name}): {exc}. "
            "If this came from PowerShell redirection, re-export with "
            "'| Out-File -Encoding utf8'."
        ) from exc

    event_nodes = [el for el in root.iter() if _strip_ns(el.tag) == "Event"]
    if not event_nodes and _strip_ns(root.tag) == "Event":
        event_nodes = [root]

    # A file with substantial content but no <Event> elements is a decode or
    # format failure, NOT an empty log. Returning [] here would let the CLI
    # report "no suspicious findings" and exit 0 -- the exact silent-failure
    # class this tool exists to avoid.
    if not event_nodes and len(text) > 64:
        raise ParserError(
            f"'{path.name}' contains data but no <Event> elements were found. "
            "The file encoding was probably mis-detected, or this is not a Windows "
            "Event Log export. Re-export with:\n"
            "  wevtutil qe Security /f:xml /c:200 | Out-File -Encoding utf8 security.xml"
        )

    events: List[NormalizedEvent] = []
    for idx, node in enumerate(event_nodes):
        try:
            events.append(_parse_xml_event(node))
        except Exception as exc:  # one bad node must never abort the whole run
            warnings.append(f"Skipped malformed XML event #{idx}: {exc}")
    return _assign_record_ids(events)


def _parse_xml_event(node: ET.Element) -> NormalizedEvent:
    system: dict = {}
    data: dict = {}
    timestamp = None
    message = ""

    for child in node:
        name = _strip_ns(child.tag)

        if name == "System":
            for sub in child:
                sub_name = _strip_ns(sub.tag)
                if sub_name == "TimeCreated":
                    timestamp = sub.attrib.get("SystemTime")
                elif sub_name == "Provider":
                    system["Provider"] = sub.attrib.get("Name")
                elif sub_name == "EventID":
                    system["EventID"] = (sub.text or "").strip()
                elif sub_name in ("Computer", "Channel", "EventRecordID"):
                    system[sub_name] = (sub.text or "").strip()

        elif name in ("EventData", "UserData"):
            for sub in child.iter():
                sub_name = _strip_ns(sub.tag)
                if sub_name in ("EventData", "UserData"):
                    continue
                text_val = (sub.text or "").strip()
                if sub_name == "Data":
                    key = sub.attrib.get("Name")
                    if key:
                        # Real logs can repeat a Data name (e.g. PrivilegeList).
                        # Keep the first, collect the rest, never overwrite.
                        if key in data:
                            existing = data[key]
                            if not isinstance(existing, list):
                                data[key] = [existing]
                            data[key].append(text_val)
                        else:
                            data[key] = text_val
                    elif text_val:
                        data.setdefault("Data", []).append(text_val)
                elif text_val:
                    # UserData uses named child elements rather than <Data Name=...>
                    data.setdefault(sub_name, text_val)

        elif name == "RenderingInfo":
            for sub in child.iter():
                if _strip_ns(sub.tag) == "Message" and sub.text:
                    message = sub.text.strip()

    if system.get("EventRecordID"):
        data.setdefault("EventRecordID", system["EventRecordID"])

    return _normalize_record(
        event_id=system.get("EventID"),
        timestamp=timestamp,
        host=system.get("Computer"),
        provider=system.get("Provider"),
        channel=system.get("Channel"),
        data=data,
        message=message,
    )


# ---------------------------------------------------------------------------
# EVTX (optional dependency)
# ---------------------------------------------------------------------------

def parse_evtx(path: Path, warnings: Optional[list] = None) -> List[NormalizedEvent]:
    """Parse a binary .evtx file if python-evtx is installed."""
    warnings = warnings if warnings is not None else []
    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-not-found,import-untyped]
    except ImportError as exc:
        raise ParserError(
            "Reading .evtx requires the optional 'python-evtx' package. "
            "Install it with: pip install python-evtx  "
            "(or export the log to XML/CSV/JSON first)."
        ) from exc

    events: List[NormalizedEvent] = []
    with Evtx(str(path)) as log:
        for idx, record in enumerate(log.records()):
            try:
                node = ET.fromstring(record.xml())
                events.append(_parse_xml_event(node))
            except Exception as exc:
                warnings.append(f"Skipped unreadable EVTX record #{idx}: {exc}")
    return _assign_record_ids(events)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

_PARSERS = {
    ".json": parse_json,
    ".csv": parse_csv,
    ".xml": parse_xml,
    ".evtx": parse_evtx,
}


def parse_file(path, warnings: Optional[list] = None) -> List[NormalizedEvent]:
    """Parse a log file, choosing a parser from its extension."""
    warnings = warnings if warnings is not None else []
    p = Path(path)
    if not p.exists():
        raise ParserError(f"Input file not found: {p}")
    if p.is_dir():
        raise ParserError(f"Input path is a directory, expected a file: {p}")
    if p.stat().st_size == 0:
        warnings.append(f"Input file is empty: {p}")
        return []

    parser = _PARSERS.get(p.suffix.lower())
    if parser is None:
        raise ParserError(
            f"Unsupported file type '{p.suffix}'. Supported: .xml, .csv, .json, .evtx"
        )
    return parser(p, warnings)

# ---------------------------------------------------------------------------
# Scheduled-task content (Event 4698)
# ---------------------------------------------------------------------------

def parse_task_content(task_xml: Any) -> dict:
    """Extract the ACTION from a 4698 TaskContent blob.

    4698 records the task name, but the name is attacker-chosen and says
    nothing. The security-relevant part is the <Exec> action: what binary runs,
    with what arguments, as whom, and whether it is hidden. Reporting a task
    creation without inspecting the action is close to reporting nothing.

    Returns a dict of normalized fields; unparseable input yields an empty dict
    rather than raising, because one malformed task must not abort a whole run.
    """
    text = clean_value(task_xml)
    if not text or "<" not in text:
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}

    def first(tag_name: str) -> Optional[str]:
        for el in root.iter():
            if _strip_ns(el.tag) == tag_name:
                value = clean_value(el.text)
                if value:
                    return value
        return None

    def attr_or_text(tag_name: str) -> Optional[str]:
        for el in root.iter():
            if _strip_ns(el.tag) == tag_name:
                return clean_value(el.text) or clean_value(el.attrib.get("id"))
        return None

    info: dict = {
        "command": first("Command"),
        "arguments": first("Arguments"),
        "working_directory": first("WorkingDirectory"),
        "user_id": attr_or_text("UserId"),
        "run_level": first("RunLevel"),
        "hidden": (first("Hidden") or "").lower() == "true",
        "enabled": (first("Enabled") or "true").lower() != "false",
        "author": first("Author"),
        "description": first("Description"),
    }

    triggers = sorted({_strip_ns(el.tag) for el in root.iter()
                       if _strip_ns(el.tag).endswith("Trigger")})
    info["triggers"] = triggers

    # The full invocation, which detection rules scan for LOLBins/obfuscation.
    parts = [p for p in (info["command"], info["arguments"]) if p]
    info["full_command"] = " ".join(parts)
    return {k: v for k, v in info.items() if v not in (None, "", [], False) or k == "hidden"}
