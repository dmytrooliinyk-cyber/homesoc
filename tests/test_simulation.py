from pathlib import Path

import pytest

from agent.parsers import parse_line
from server.models import EventIn

# real auth.log after lab/simulate.py, only the names are changed
LOG = Path(__file__).parent.parent / "samples" / "simulation.log"


def alerts(app, text=""):
    events = []
    for line in LOG.read_text().splitlines():
        if text in line:
            events += parse_line(line)
    app.state.db.insert_events("wsl", [EventIn(**e) for e in events])
    app.state.detector.run()
    return [a["title"] for a in app.state.detector.recent_alerts()]


@pytest.mark.parametrize(
    "text, title",
    [
        ("127.0.0.66", "Brute force"),
        ("127.0.0.67", "User enumeration"),
        ("127.0.0.68", "Brute force with successful login"),
        ("sudo", "Password hashes opened with sudo"),
    ],
)
def test_each_attack_gives_its_own_alert(app, text, title):
    assert alerts(app, text) == [title]


def test_all_attacks_together(app):
    assert sorted(alerts(app)) == [
        "Brute force",
        "Brute force with successful login",
        "Password hashes opened with sudo",
        "User enumeration",
    ]