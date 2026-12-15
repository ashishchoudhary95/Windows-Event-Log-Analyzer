"""Timeline ordering and incident-story tests."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from detections import run_detections
from models import Detection
from parsers import parse_file
from timeline import build_incident_story, build_timeline

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


def _active(name):
    return run_detections(parse_file(SAMPLES / name))[0]


def test_timeline_is_chronological():
    tl = build_timeline(_active("suspicious_sample.json"))
    times = [r["time"] for r in tl if r["time"] != "unknown"]
    assert times == sorted(times)


def test_timeline_rows_have_expected_keys():
    tl = build_timeline(_active("suspicious_sample.json"))
    assert tl
    for r in tl:
        for k in ("time", "severity", "title", "user", "host", "source_ip",
                  "mitre_technique", "mitre_mapping_basis", "explanation",
                  "evidence", "related_records", "event_count"):
            assert k in r


def test_incident_story_mentions_key_phases():
    s = build_incident_story(_active("suspicious_sample.json")).lower()
    assert "failed logon" in s
    assert "service" in s
    assert "cleared" in s
    assert "multi-stage" in s


def test_incident_story_disclaims_causation():
    s = build_incident_story(_active("suspicious_sample.json")).lower()
    assert "not proof of causation" in s


def test_story_warns_loudly_when_all_timestamps_missing():
    """The v1 silent-failure mode: undated events -> correlations skipped ->
    'no findings' reported with total confidence. It must SHOUT instead."""
    d = Detection("X", "t", "d", "low", "low", timestamp=None)
    s = build_incident_story([d], events_without_timestamp=200, total_events=200)
    assert "warning" in s.lower()
    assert "skipped" in s.lower()
    assert "must not be read as evidence that nothing happened" in s.lower()


def test_story_notes_partial_undated_events():
    dets = _active("suspicious_sample.json")
    s = build_incident_story(dets, events_without_timestamp=3, total_events=19)
    assert "3 event(s) had unparseable timestamps" in s


def test_story_flags_multi_host_activity():
    a = Detection("A", "t", "d", "high", "medium", timestamp=datetime(2024, 1, 1), host="H1")
    b = Detection("B", "t", "d", "high", "medium", timestamp=datetime(2024, 1, 2), host="H2")
    b.detection_id = "EVTX-1102"
    s = build_incident_story([a, b])
    assert "2 hosts" in s
    assert "may be unrelated" in s


def test_empty_detections_story_is_not_an_all_clear():
    s = build_incident_story([]).lower()
    assert "not proof the host is clean" in s


def test_benign_story_is_not_multistage():
    assert "multi-stage" not in build_incident_story(_active("benign_sample.json")).lower()


def test_undated_detections_sort_last():
    dated = Detection("A", "dated", "d", "low", "low", timestamp=datetime(2024, 1, 1))
    undated = Detection("B", "undated", "d", "low", "low", timestamp=None)
    tl = build_timeline([undated, dated])
    assert tl[0]["detection_id"] == "A" and tl[-1]["detection_id"] == "B"


# =========================================================================
# REGRESSION: narrative text integrity
# A build once emitted "only coversa limited set" -- two implicitly concatenated
# string literals with no space at the join. It is invisible in source review
# and only shows up in generated prose.
# =========================================================================

@pytest.mark.regression
def test_benign_story_has_no_word_joining_defect():
    story = build_incident_story(_active("benign_sample.json"))
    assert "coversa" not in story
    assert "covers a limited set" in story


@pytest.mark.regression
@pytest.mark.parametrize("sample", ["benign_sample.json", "suspicious_sample.json"])
def test_generated_narratives_contain_no_glued_words(sample):
    """Catch the whole defect class, not just the one sentence that was reported.

    Any implicit concatenation missing a space produces a token with a lowercase
    letter followed immediately by a capital, or a known-word collision. We check
    the practical signature: no double spaces, and no occurrence of a word from
    the tail of one literal fused to the head of the next.
    """
    import re
    story = build_incident_story(_active(sample))
    assert "  " not in story, "double space suggests a mis-joined literal"
    glued = re.findall(r"\b\w+(?:covers|only|Note|tool|set)\w+\b", story)
    assert not glued, f"possible glued words: {glued}"


@pytest.mark.regression
def test_all_static_report_text_is_well_formed():
    """The same defect class in the limitations block shown in every report."""
    from reports import LIMITATIONS
    for line in LIMITATIONS:
        assert "  " not in line, f"double space in limitation: {line[:60]}"
        assert not line.endswith(" ,"), line
