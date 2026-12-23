import pytest

from agent import windows
from agent.winlog import parse_event, split_events


def make_xml(event_id, record=1, **data):
    items = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing'/>"
        f"<EventID>{event_id}</EventID>"
        "<TimeCreated SystemTime='2026-12-23T16:27:50.8094813Z'/>"
        f"<EventRecordID>{record}</EventRecordID>"
        "<Channel>Security</Channel><Computer>DESKTOP</Computer></System>"
        f"<EventData>{items}</EventData></Event>"
    )


LOGON = {"TargetUserName": "anna", "TargetDomainName": "DESKTOP", "LogonType": "3"}


@pytest.mark.parametrize(
    "event_id, data, event_type, user, ip",
    [
        (4624, {**LOGON, "IpAddress": "10.0.0.5"}, "auth_success", "anna", "10.0.0.5"),
        (4624, {**LOGON, "LogonType": "2", "IpAddress": "-"}, "auth_success", "anna", None),
        (4625, {**LOGON, "IpAddress": "10.0.0.5"}, "auth_failure", "anna", "10.0.0.5"),
        (4720, {"TargetUserName": "bob", "SubjectUserName": "anna"}, "user_created", "bob", None),
        (4732, {"MemberName": "-", "MemberSid": "S-1-5-21-1-1005", "TargetUserName": "Users"},
         "group_member_added", "S-1-5-21-1-1005", None),
    ],
)
def test_parse_event(event_id, data, event_type, user, ip):
    event = parse_event(make_xml(event_id, **data))
    assert event["event_type"] == event_type
    assert event["username"] == user
    assert event["src_ip"] == ip
    assert event["host"] == "DESKTOP"


@pytest.mark.parametrize(
    "xml",
    [
        make_xml(4624, **{**LOGON, "LogonType": "5"}),
        make_xml(4624, TargetUserName="DWM-1", TargetDomainName="Window Manager", LogonType="2"),
        make_xml(4634, **LOGON),
        "<Event xmlns='x'>broken</Event",
    ],
)
def test_other_events_are_skipped(xml):
    assert parse_event(xml) is None

def test_tags_in_username():
    xml = make_xml(4625, TargetUserName="&lt;/Event&gt;admin", LogonType="3")
    [found] = split_events(xml)
    assert parse_event(found)["username"] == "</Event>admin"


def test_server_accepts_windows_event(client, app, agent_key):
    event = parse_event(make_xml(4625, **LOGON, IpAddress="::ffff:10.0.0.5"))
    resp = client.post(
        "/api/ingest", json={"events": [event]}, headers={"X-API-Key": agent_key}
    )
    assert resp.status_code == 200
    saved = app.state.db.recent_events()[0]
    assert saved["ts"] == "2026-12-23T16:27:50.809481+00:00"
    assert saved["src_ip"] == "10.0.0.5"


def test_read_new_moves_past_skipped_events(monkeypatch):
    found = [make_xml(4625, 7, **LOGON), make_xml(4624, 8, **{**LOGON, "LogonType": "5"})]
    monkeypatch.setattr(windows, "wevtutil", lambda *args: found)
    events, state = windows.read_new("Security", {"record": 5})
    assert len(events) == 1
    assert state == {"record": 8}


@pytest.mark.parametrize("newest, expected", [(3, 0), (50, 50)])
def test_cleared_log(monkeypatch, newest, expected):
    def fake(*args):
        return [make_xml(4634, newest)] if "/rd:true" in args else []

    monkeypatch.setattr(windows, "wevtutil", fake)
    assert windows.read_new("Security", {"record": 50}) == ([], {"record": expected})