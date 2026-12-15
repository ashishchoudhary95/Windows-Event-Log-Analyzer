"""Shared fixtures.

``win_event`` / ``wevtutil_bytes`` build XML in the *real* Windows shape --
namespaced, bare concatenated ``<Event>`` fragments with no root element, and
100-nanosecond (7-digit) timestamps -- so tests exercise what Windows actually
emits rather than a convenient handcrafted subset.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from models import NormalizedEvent

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
BASE = datetime(2024, 1, 1, 0, 0, 0)


def win_event(event_id, system_time, data, provider="Microsoft-Windows-Security-Auditing",
              channel="Security", computer="WIN-SRV42", record_id=1000) -> str:
    body = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data)
    return (
        f"<Event xmlns='{NS}'><System>"
        f"<Provider Name='{provider}' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/>"
        f"<EventID>{event_id}</EventID><Version>0</Version><Level>0</Level>"
        f"<TimeCreated SystemTime='{system_time}'/><EventRecordID>{record_id}</EventRecordID>"
        f"<Correlation ActivityID='{{ecc57873-03cc-0004}}'/>"
        f"<Execution ProcessID='1612' ThreadID='4696'/>"
        f"<Channel>{channel}</Channel><Computer>{computer}</Computer><Security/>"
        f"</System><EventData>{body}</EventData></Event>"
    )


def wevtutil_bytes(fragments, encoding="utf-16") -> bytes:
    """Concatenated fragments, NO root element, encoded like PowerShell's '>'."""
    return "".join(fragments).encode(encoding)


@pytest.fixture
def make_event():
    """NormalizedEvent factory at BASE + offset seconds.

    Defaults to REMOTE authentication (logon type 3) from a routable
    documentation IP, because that is the context in which authentication
    correlations are designed to fire. Benign tests override logon_type=2.
    """
    def _make(event_id, offset_seconds=0, **kw):
        raw = kw.pop("raw", {})
        return NormalizedEvent(
            timestamp=BASE + timedelta(seconds=offset_seconds),
            event_id=event_id,
            host=kw.pop("host", "HOST"),
            username=kw.pop("username", None),
            source_ip=kw.pop("source_ip", "203.0.113.10"),
            logon_type=kw.pop("logon_type", "3"),
            process_name=kw.pop("process_name", None),
            command_line=kw.pop("command_line", None),
            service_name=kw.pop("service_name", None),
            task_name=kw.pop("task_name", None),
            status=kw.pop("status", None),
            logon_id=kw.pop("logon_id", None),
            target_sid=kw.pop("target_sid", None),
            event_record_id=kw.pop("event_record_id", None),
            raw=raw,
            **kw,
        )
    return _make
