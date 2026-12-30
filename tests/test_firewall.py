from ipaddress import ip_address

import pytest

from agent import firewall
from server.blocks import is_whitelisted


@pytest.fixture
def server(client, monkeypatch):
    def request(url, key, body=None):
        headers = {"X-API-Key": key}
        if body is None:
            return client.get(url, headers=headers).json()
        return client.post(url, json=body, headers=headers).json()

    monkeypatch.setattr(firewall, "request", request)


def test_sync(server, app, agent_key):
    calls = []
    app.state.blocks.add("test-agent", "203.0.113.7")

    current = firewall.sync("", agent_key, None, calls.append, "10.0.0.1")
    current = firewall.sync("", agent_key, current, calls.append, "10.0.0.1")
    assert calls == [[ip_address("203.0.113.7")]]
    assert app.state.blocks.all()[0]["applied"] == 1

    app.state.blocks.remove(1)
    firewall.sync("", agent_key, current, calls.append, "10.0.0.1")
    assert calls[-1] == []
    assert app.state.blocks.all() == []

def test_agent_never_blocks_the_server(server, app, agent_key):
    calls = []
    app.state.blocks.add("test-agent", "10.0.0.1")
    firewall.sync("", agent_key, None, calls.append, "10.0.0.1")
    assert calls == [[]]
    assert app.state.blocks.all()[0]["applied"] == 0


def test_nft_script():
    script = firewall.nft_script([ip_address("203.0.113.7"), ip_address("2001:db8::1")])
    assert "ip saddr 203.0.113.7 drop" in script
    assert "ip6 saddr 2001:db8::1 drop" in script
    assert "drop" not in firewall.nft_script([])


def test_whitelist_file(tmp_path):
    path = tmp_path / "whitelist.txt"
    path.write_text("# home\n192.168.1.0/24  # router\n\n::1\n")
    assert is_whitelisted("192.168.1.1", path)
    assert is_whitelisted("::1", path)
    assert not is_whitelisted("203.0.113.7", path)