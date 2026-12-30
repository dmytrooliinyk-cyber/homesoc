import pytest
from fastapi.testclient import TestClient

from server.models import EventIn

HTMX = {"HX-Request": "true"}


@pytest.fixture
def web(app, monkeypatch):
    monkeypatch.setenv("HOMESOC_PASSWORD", "test-password")
    client = TestClient(app)
    client.auth = ("admin", "test-password")
    return client


@pytest.fixture
def alert(app):
    return make_alert(app)


def make_alert(app, ip="203.0.113.7", user="<script>alert(1)</script>"):
    event = EventIn(
        uid=ip,
        ts="2026-12-21T10:00:00Z",
        host="ubuntu",
        username=user,
        src_ip=ip,
        event_type="auth_success",
        raw="Accepted password for " + user,
    )
    app.state.db.insert_events("test-agent", [event])
    app.state.detector.last_id = 0
    app.state.detector.run()
    return app.state.detector.recent_alerts()[0]["id"]


@pytest.mark.parametrize("path", ["/", "/search", "/blocks", "/alerts/1"])
def test_pages_need_login(client, web, alert, path):
    assert client.get(path).status_code == 401
    assert web.get(path).status_code == 200


@pytest.mark.parametrize("path", ["/", "/search", "/alerts/1"])
def test_html_from_logs_is_escaped(web, alert, path):
    page = web.get(path).text
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)" in page


def test_case_is_saved(web, alert):
    form = {"status": "false positive", "comment": "it was me"}
    page = web.post(f"/alerts/{alert}", data=form, headers=HTMX).text
    assert "it was me" in page
    assert "<option selected>false positive" in page

    assert "Login from a public IP" not in web.get("/").text
    assert "Login from a public IP" in web.get("/?show=all").text


def test_wrong_status_and_wrong_alert(web, alert):
    assert web.post("/alerts/1", data={"status": "hacked"}, headers=HTMX).status_code == 422
    assert web.post("/alerts/99", data={"status": "new"}, headers=HTMX).status_code == 404


@pytest.mark.parametrize("path", ["/alerts/1", "/alerts/1/block", "/blocks/1/remove"])
def test_other_site_cannot_press_buttons(web, alert, path):
    assert web.post(path, data={"status": "closed"}).status_code == 403


def test_search_page(web, alert):
    assert "Found: 1" in web.get("/search?user=&ip=203.0.113.7").text
    assert "Found: 0" in web.get("/search?ip=203.0.113.8").text
    assert "ip: value is not" in web.get("/search?ip=abc").text


def test_block_and_unblock(web, app, alert, agent_key):
    agent = {"X-API-Key": agent_key}
    assert "Sent to the agent" in web.post(f"/alerts/{alert}/block", headers=HTMX).text
    assert web.get("/api/blocks", headers=agent).json() == {"ips": ["203.0.113.7"]}
    assert "waiting for agent" in web.get("/blocks").text

    web.post("/api/blocks", json={"ips": ["203.0.113.7"]}, headers=agent)
    assert "<td>blocked</td>" in web.get("/blocks").text

    page = web.post("/blocks/1/remove", headers=HTMX).text
    assert "removing" in page
    assert web.get("/api/blocks", headers=agent).json() == {"ips": []}
    web.post("/api/blocks", json={"ips": []}, headers=agent)
    assert app.state.blocks.all() == []


def test_agent_sees_only_its_own_blocks(web, app, alert):
    other = app.state.agents.add("other")
    web.post(f"/alerts/{alert}/block", headers=HTMX)
    assert web.get("/api/blocks", headers={"X-API-Key": other}).json() == {"ips": []}
    assert web.get("/api/blocks").status_code == 401


def test_whitelisted_ip_is_not_blocked(web, app):
    alert = make_alert(app, ip="127.0.0.1", user="root")
    assert "whitelist.txt" in web.post(f"/alerts/{alert}/block", headers=HTMX).text
    assert app.state.blocks.all() == []