import pytest

from pyantiai import sysmon
from pyantiai.behavior import BehaviorEngine, replay_jsonl
from pyantiai.ioc import IocStore
from pyantiai.paths import DEFAULT_IOC_DIR, PROJECT_ROOT


@pytest.fixture
def engine():
    return BehaviorEngine(IocStore(DEFAULT_IOC_DIR))


def _lsass(pid, access=None):
    event = {"type": "process.access", "pid": pid, "image": "C:\\x\\tool.exe", "target_image": "C:\\Windows\\System32\\lsass.exe"}
    if access is not None:
        event["granted_access"] = access
    return event


def test_lsass_alert_needs_memory_read_access(engine):
    assert engine.ingest(_lsass(10, "0x1000")) == []  # query-only: Windows does it all the time
    assert engine.ingest(_lsass(11, "0x1010"))[0]["category"] == "lsass_access"
    assert engine.ingest(_lsass(12))[0]["category"] == "lsass_access"  # replay without the field


def test_windows_paths_are_understood_on_every_system():
    from pyantiai.behavior import basename

    assert basename(r"C:\Windows\System32\LSASS.EXE") == "lsass.exe"
    assert basename("/usr/bin/tool") == "tool"


def test_malformed_events_do_not_crash_the_engine(engine):
    assert engine.ingest({"type": "process.start", "pid": None, "ppid": "abc", "commandline": None}) == []
    assert engine.ingest({"type": "memory.api", "pid": "x"}) == []


def test_example_replay(engine):
    result = replay_jsonl(PROJECT_ROOT / "examples" / "events.jsonl", IocStore(DEFAULT_IOC_DIR))
    assert result["detection"]["score"] > 0


SYSMON_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>{eid}</EventID><EventRecordID>{rid}</EventRecordID><TimeCreated SystemTime="2026-12-01T10:00:00Z"/></System>
<EventData><Data Name="SourceProcessId">40</Data><Data Name="SourceImage">C:\\x\\tool.exe</Data>
<Data Name="TargetProcessId">700</Data><Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>
<Data Name="GrantedAccess">0x1010</Data></EventData></Event>"""


def test_sysmon_access_event_keeps_the_granted_rights():
    event = sysmon.convert_sysmon_event(SYSMON_XML.format(eid=10, rid=1))[0]
    assert event["type"] == "process.access" and event["granted_access"] == "0x1010"


def test_no_events_in_the_window_is_not_an_error(monkeypatch):
    commands = []

    class Done:
        returncode, stdout, stderr = 0, "", ""

    monkeypatch.setattr(sysmon.subprocess, "run", lambda command, **_kw: commands.append(command) or Done())
    assert sysmon.query_sysmon_xml(10) == []
    # Get-WinEvent throws when nothing matches; its message is localised, the error id is not
    assert "NoMatchingEventsFound" in commands[0][-1]


def test_follow_mode_survives_a_failed_query(tmp_path, monkeypatch):
    calls = []

    def query(_minutes):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("event log busy")
        if len(calls) == 2:
            return [SYSMON_XML.format(eid=10, rid=5), SYSMON_XML.format(eid=10, rid=5)]
        raise KeyboardInterrupt  # ends the test

    monkeypatch.setattr(sysmon.time, "sleep", lambda _s: None)
    received = []
    with pytest.raises(KeyboardInterrupt):
        sysmon.collect_sysmon(tmp_path / "out.jsonl", follow=True, interval=0, on_events=received.extend, query=query)
    assert len(calls) == 3
    assert len(received) == 1  # the duplicate record ID is written once
    assert len((tmp_path / "out.jsonl").read_text().splitlines()) == 1


def test_one_shot_mode_reports_a_failed_query(tmp_path):
    def query(_minutes):
        raise RuntimeError("Sysmon is not installed")

    with pytest.raises(RuntimeError):
        sysmon.collect_sysmon(tmp_path / "out.jsonl", query=query)
