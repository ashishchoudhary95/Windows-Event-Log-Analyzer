"""Parser tests, including the two real-world regressions found by testing
against an actual Windows Security export (encoding, and 100-ns timestamps)."""

from __future__ import annotations

from pathlib import Path

import pytest

import parsers
from parsers import ParserError, parse_file, parse_timestamp
from tests.conftest import wevtutil_bytes, win_event

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


# =========================================================================
# REGRESSION: real Windows encodings
# PowerShell's '>' writes UTF-16LE+BOM. v1 read as UTF-8 and died with
# "not well-formed (invalid token): line 1, column 11".
# =========================================================================

def test_parse_xml_utf16le_bom_wevtutil_fragments(tmp_path):
    """The exact shape that broke v1: UTF-16LE + BOM, bare <Event> fragments."""
    frags = [win_event(4625, "2026-03-04T22:10:00.5031704Z",
                       [("TargetUserName", "u1"), ("IpAddress", "203.0.113.5")]),
             win_event(1102, "2026-03-04T22:20:00.1234567Z",
                       [("SubjectUserName", "u1")])]
    p = tmp_path / "real.xml"
    p.write_bytes(wevtutil_bytes(frags, "utf-16"))     # BOM included
    assert p.read_bytes()[:2] == b"\xff\xfe"

    events = parse_file(p)
    assert len(events) == 2
    assert events[0].event_id == 4625
    assert events[0].username == "u1"
    assert events[0].timestamp is not None           # also guards the timestamp bug
    assert events[1].event_id == 1102


def test_parse_xml_utf8_bom(tmp_path):
    p = tmp_path / "b.xml"
    p.write_bytes(b"\xef\xbb\xbf" + win_event(4624, "2024-01-01T00:00:00Z",
                                              [("TargetUserName", "u")]).encode("utf-8"))
    events = parse_file(p)
    assert len(events) == 1 and events[0].event_id == 4624


def test_parse_xml_utf16_without_bom(tmp_path):
    p = tmp_path / "n.xml"
    p.write_bytes(win_event(4624, "2024-01-01T00:00:00Z",
                            [("TargetUserName", "u")]).encode("utf-16-le"))
    events = parse_file(p)
    assert len(events) == 1 and events[0].event_id == 4624


def test_parse_xml_plain_utf8_still_works(tmp_path):
    p = tmp_path / "p.xml"
    p.write_bytes(win_event(4624, "2024-01-01T00:00:00Z",
                            [("TargetUserName", "u")]).encode("utf-8"))
    assert len(parse_file(p)) == 1


def test_parse_xml_with_declaration_and_root(tmp_path):
    """Event Viewer's 'save as XML' form: declaration + <Events> root."""
    inner = win_event(4720, "2024-01-01T00:00:00Z", [("TargetUserName", "new")])
    p = tmp_path / "d.xml"
    p.write_text(f"<?xml version='1.0' encoding='utf-8'?><Events>{inner}</Events>", encoding="utf-8")
    events = parse_file(p)
    assert len(events) == 1 and events[0].event_id == 4720


def test_undecodable_file_raises_clear_error(tmp_path):
    p = tmp_path / "bin.xml"
    p.write_bytes(b"\x81\x82\x83\x84 not text at all \xff\xfd\x9c")
    with pytest.raises(ParserError) as exc:
        parse_file(p)
    assert "decode" in str(exc.value).lower()


# =========================================================================
# REGRESSION: Windows 100-nanosecond timestamps (7 fractional digits)
# v1 returned None, which silently disabled EVERY correlation rule.
# =========================================================================

def test_parse_timestamp_7_digit_fraction():
    dt = parse_timestamp("2026-07-12T12:55:49.5031704Z")
    assert dt is not None, "7-digit Windows fractions must parse (was None in v1)"
    assert dt.year == 2026 and dt.microsecond == 503170
    assert dt.tzinfo is None  # normalized to naive UTC


@pytest.mark.parametrize("value", [
    "2026-07-12T12:55:49.5031704Z",   # 7 digits (real Windows)
    "2026-07-12T12:55:49.123456Z",    # 6
    "2026-07-12T12:55:49.123Z",       # 3
    "2026-07-12T12:55:49Z",           # none
    "2026-07-12 12:55:49",
    "07/12/2026 12:55:49",
])
def test_parse_timestamp_accepts_real_formats(value):
    assert parse_timestamp(value) is not None


def test_real_shaped_xml_has_no_undated_events(tmp_path):
    """Every event in a realistic export must carry a usable timestamp."""
    frags = [win_event(4625, f"2026-03-04T22:10:{i:02d}.5031704Z",
                       [("TargetUserName", "u")]) for i in range(5)]
    p = tmp_path / "r.xml"
    p.write_bytes(wevtutil_bytes(frags))
    events = parse_file(p)
    assert events
    assert all(e.timestamp is not None for e in events), "undated events disable correlation"


def test_parse_timestamp_bad_values_return_none():
    assert parse_timestamp("not-a-date") is None
    assert parse_timestamp("") is None
    assert parse_timestamp(None) is None


# =========================================================================
# Real XML structure quirks
# =========================================================================

def test_duplicate_data_names_do_not_overwrite(tmp_path):
    """Real 4672 events repeat <Data Name='PrivilegeList'>."""
    frag = win_event(4672, "2024-01-01T00:00:00Z",
                     [("SubjectUserName", "SYSTEM"),
                      ("PrivilegeList", "SeDebugPrivilege"),
                      ("PrivilegeList", "SeBackupPrivilege")])
    p = tmp_path / "dup.xml"
    p.write_bytes(wevtutil_bytes([frag]))
    e = parse_file(p)[0]
    privs = e.raw["PrivilegeList"]
    assert isinstance(privs, list) and len(privs) == 2
    assert e.username == "SYSTEM"      # first occurrence still resolves


def test_event_missing_eventdata(tmp_path):
    frag = (f"<Event xmlns='{parsers._strip_ns('x') and ''}'><System>"
            "<EventID>4624</EventID><TimeCreated SystemTime='2024-01-01T00:00:00Z'/>"
            "<Computer>H</Computer></System></Event>")
    p = tmp_path / "nodata.xml"
    p.write_text(frag, encoding="utf-8")
    events = parse_file(p)
    assert len(events) == 1 and events[0].event_id == 4624 and events[0].username is None


def test_event_missing_system_node_is_skipped_gracefully(tmp_path):
    p = tmp_path / "nosys.xml"
    p.write_text("<Events><Event><EventData><Data Name='X'>1</Data></EventData></Event></Events>",
                 encoding="utf-8")
    events = parse_file(p)          # must not raise
    assert len(events) == 1 and events[0].event_id is None


def test_userdata_section_is_parsed(tmp_path):
    frag = ("<Events><Event><System><EventID>7045</EventID>"
            "<TimeCreated SystemTime='2024-01-01T00:00:00Z'/></System>"
            "<UserData><ServiceInstall><ServiceName>Svc</ServiceName>"
            "<ImagePath>C:\\Temp\\x.exe</ImagePath></ServiceInstall></UserData></Event></Events>")
    p = tmp_path / "ud.xml"
    p.write_text(frag, encoding="utf-8")
    e = parse_file(p)[0]
    assert e.service_name == "Svc"


def test_malformed_xml_raises_parser_error(tmp_path):
    p = tmp_path / "bad.xml"
    p.write_text("<Event><System><EventID>4624</EventID>", encoding="utf-8")
    with pytest.raises(ParserError):
        parse_file(p)


# =========================================================================
# JSON / CSV / bundled samples
# =========================================================================

def test_parse_json_sample():
    events = parse_file(SAMPLES / "suspicious_sample.json")
    assert len(events) == 19
    assert events[0].event_id == 4625 and events[0].username == "admin"
    assert all(e.record_id is not None for e in events)


def test_parse_csv_sample():
    events = parse_file(SAMPLES / "sample_events.csv")
    assert len(events) == 3
    svc = [e for e in events if e.event_id == 7045]
    assert svc and svc[0].service_name == "RemoteHelper"


def test_parse_xml_sample():
    events = parse_file(SAMPLES / "sample_security.xml")
    assert len(events) == 4 and any(e.event_id == 1102 for e in events)


def test_parse_bundled_wevtutil_utf16_fixture():
    """The committed realistic fixture must parse and be fully timestamped."""
    events = parse_file(SAMPLES / "wevtutil_security_utf16.xml")
    assert len(events) == 17
    assert all(e.timestamp is not None for e in events)
    # real-shaped extras the fixture must carry
    assert any(e.status for e in events), "SubStatus must be normalized"
    assert any(e.logon_id for e in events), "LogonId must be normalized"
    assert any(e.event_record_id for e in events), "EventRecordID must be captured"


def test_missing_file_raises():
    with pytest.raises(ParserError):
        parse_file(SAMPLES / "nope.json")


def test_directory_raises():
    with pytest.raises(ParserError):
        parse_file(SAMPLES)


def test_unsupported_extension_raises(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("hi", encoding="utf-8")
    with pytest.raises(ParserError):
        parse_file(p)


def test_empty_file_returns_no_events(tmp_path):
    p = tmp_path / "e.json"
    p.write_text("", encoding="utf-8")
    warnings: list = []
    assert parse_file(p, warnings) == []
    assert warnings


def test_malformed_json_raises(tmp_path):
    p = tmp_path / "b.json"
    p.write_text("{ nope", encoding="utf-8")
    with pytest.raises(ParserError):
        parse_file(p)


def test_json_skips_non_object_records(tmp_path):
    p = tmp_path / "m.json"
    p.write_text('[{"event_id":4624,"timestamp":"2024-01-01T00:00:00Z"},42,"junk"]', encoding="utf-8")
    warnings: list = []
    assert len(parse_file(p, warnings)) == 1
    assert len(warnings) == 2


def test_csv_blank_rows_skipped(tmp_path):
    p = tmp_path / "m.csv"
    p.write_text("timestamp,event_id\n,\n2024-01-01T00:00:00Z,4624\n", encoding="utf-8")
    assert len(parse_file(p)) == 1


def test_file_sha256_is_stable(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("[]", encoding="utf-8")
    assert parsers.file_sha256(p) == parsers.file_sha256(p)
    assert len(parsers.file_sha256(p)) == 64


def test_evtx_without_dependency_raises_clean_error(tmp_path):
    try:
        import Evtx.Evtx  # noqa: F401
        pytest.skip("python-evtx installed; missing-dependency path not exercised.")
    except ImportError:
        pass
    p = tmp_path / "l.evtx"
    p.write_bytes(b"\x00\x01")
    with pytest.raises(ParserError) as exc:
        parsers.parse_evtx(p)
    assert "python-evtx" in str(exc.value)



# =========================================================================
# D2 REGRESSION: encoding must never yield a silent, clean, empty result
# =========================================================================

def test_parse_xml_utf16be_with_bom(tmp_path):
    p = tmp_path / "be.xml"
    p.write_bytes(b"\xfe\xff" + win_event(
        4625, "2026-03-04T22:10:00.5031704Z", [("TargetUserName", "u")]).encode("utf-16-be"))
    events = parse_file(p)
    assert len(events) == 1 and events[0].event_id == 4625


def test_parse_xml_utf16be_without_bom(tmp_path):
    """v2 decoded this as UTF-16LE, got garbage, found no <Event> nodes, and
    returned [] -- a silent clean exit on an unreadable log."""
    p = tmp_path / "be_nobom.xml"
    p.write_bytes(win_event(4625, "2026-03-04T22:10:00.5031704Z",
                            [("TargetUserName", "u")]).encode("utf-16-be"))
    events = parse_file(p)
    assert len(events) == 1
    assert events[0].timestamp is not None


def test_parse_xml_utf16le_without_bom(tmp_path):
    p = tmp_path / "le_nobom.xml"
    p.write_bytes(win_event(4624, "2026-03-04T22:10:00.5031704Z",
                            [("TargetUserName", "u")]).encode("utf-16-le"))
    assert len(parse_file(p)) == 1


def test_nonempty_xml_with_zero_event_nodes_raises(tmp_path):
    """Content but no <Event> elements = decode/format failure, NOT an empty log."""
    p = tmp_path / "junk.xml"
    p.write_text("<Root>" + ("<Thing>data</Thing>" * 20) + "</Root>", encoding="utf-8")
    with pytest.raises(ParserError) as exc:
        parse_file(p)
    assert "no <Event> elements" in str(exc.value)


def test_truly_empty_file_is_still_ok(tmp_path):
    """An actually empty file remains a legitimate empty log (0 events, no raise)."""
    p = tmp_path / "empty.xml"
    p.write_text("", encoding="utf-8")
    assert parse_file(p, []) == []


# =========================================================================
# D10 REGRESSION: duplicate source records
# =========================================================================

def test_duplicate_event_record_ids_are_deduplicated():
    from models import NormalizedEvent
    from parsers import deduplicate
    evs = [NormalizedEvent(event_id=4625, host="H", channel="Security",
                           provider="P", event_record_id="42") for _ in range(5)]
    unique, dupes = deduplicate(evs)
    assert len(unique) == 1 and dupes == 4


def test_same_record_id_on_different_hosts_is_not_merged():
    """EventRecordID is only unique per host."""
    from models import NormalizedEvent
    from parsers import deduplicate
    evs = [NormalizedEvent(event_id=4625, host="H1", channel="Security",
                           provider="P", event_record_id="42"),
           NormalizedEvent(event_id=4625, host="H2", channel="Security",
                           provider="P", event_record_id="42")]
    unique, dupes = deduplicate(evs)
    assert len(unique) == 2 and dupes == 0


def test_similar_events_with_different_record_ids_stay_distinct():
    from models import NormalizedEvent
    from parsers import deduplicate
    evs = [NormalizedEvent(event_id=4625, host="H", channel="Security",
                           provider="P", event_record_id=str(i)) for i in range(3)]
    unique, dupes = deduplicate(evs)
    assert len(unique) == 3 and dupes == 0


def test_clean_value_normalizes_windows_placeholders():
    from parsers import clean_value
    assert clean_value("-") is None
    assert clean_value("") is None
    assert clean_value("  ") is None
    assert clean_value("N/A") is None
    assert clean_value(None) is None
    assert clean_value("jsmith") == "jsmith"
    assert clean_value(["-", "real"]) == "real"
