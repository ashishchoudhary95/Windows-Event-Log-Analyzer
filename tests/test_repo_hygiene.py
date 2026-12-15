"""Repository-hygiene guards.

The single worst mistake this project can make is not a bug -- it is committing
a report generated from a real Windows log, which contains real usernames,
hostnames, SIDs and IPs. During testing, reports were written to ad-hoc folders
(``test_reports/``, ``final_test/``) that an earlier .gitignore did not cover.

These tests fail loudly if those protections are ever weakened.
"""

from __future__ import annotations

from pathlib import Path

import pytest

# Whole module is security-relevant (repository privacy): `pytest -m security`.
pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parent.parent
GITIGNORE = ROOT / ".gitignore"


def _lines() -> list:
    assert GITIGNORE.exists(), ".gitignore is missing -- real logs could be committed"
    return [ln.strip() for ln in GITIGNORE.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("pattern", [
    "**/report.json",     # report artefacts in ANY output folder
    "**/report.csv",
    "**/report.html",
    "reports_*/",
    "test_reports/",
    "final_test/",
    "real_*.xml",
    "*.evtx",
])
def test_gitignore_blocks_generated_and_real_log_artifacts(pattern):
    assert pattern in _lines(), (
        f"'{pattern}' missing from .gitignore -- reports derived from a REAL "
        "Windows log could be committed, leaking usernames/hostnames/SIDs."
    )


def test_gitignore_still_allows_the_committed_sample_report():
    lines = _lines()
    assert "!/reports/sample_report.html" in lines
    assert "!/reports/sample_report_redacted.html" in lines, \
        "the redacted portfolio demo must be publishable"


def test_redacted_demo_report_contains_no_identifying_values():
    """The committed demo is the one recruiters will open; it must be clean."""
    demo = ROOT / "reports" / "sample_report_redacted.html"
    if not demo.exists():
        return
    import re
    text = demo.read_text(encoding="utf-8")
    # Distinctive values: a plain substring check is safe.
    for value in ("WIN-HOST01", "203.0.113.66", "svc_backup"):
        assert value not in text, f"{value} leaked into the published demo report"
    # 'admin' needs word boundaries: it legitimately appears inside English words
    # such as "administration" and "Administrators" in the analyst guidance.
    assert not re.search(r"(?<![\w-])admin(?![\w-])", text), \
        "the username 'admin' leaked into the published demo report"


def test_gitignore_still_allows_sample_fixtures():
    lines = _lines()
    assert "!sample_logs/*.xml" in lines
    assert "!sample_logs/*.evtx" in lines


def test_no_real_log_artifacts_are_present_in_the_repo():
    """Nothing that looks like a real export should sit in the working tree."""
    offenders = []
    for pattern in ("real_*.xml", "security*.xml", "*.evtx"):
        for p in ROOT.glob(pattern):
            offenders.append(p.name)
    assert not offenders, f"Delete real-log artefacts before committing: {offenders}"
