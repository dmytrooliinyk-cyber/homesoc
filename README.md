# HomeSOC

I'm a second year CS student in Łódź and I want to work in a SOC. In my
[wireshark-skills-testing](https://github.com/dmytrooliinyk-cyber/wireshark-skills-testing)
repo I analyse PCAP files and write Suricata rules. Here I want to see the other
side: how logs get into a SIEM and turn into alerts.

Work in progress. Two agents collect logs: one reads auth.log in WSL (sshd and
sudo), the other reads the Windows Security log (logons, new users, group
changes). The server checks the agent's API key and saves events to SQLite, where
I can search them. Next is detection with Sigma rules.

## Run

You need Python 3.12. Commands are for PowerShell.

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    python -m server.cli add-agent wsl-ubuntu
    $env:HOMESOC_PASSWORD = "your-password"
    uvicorn server.main:create_app --factory

`add-agent` prints the API key once, so save it. The agent sends it in the
`X-API-Key` header to `POST /api/ingest`.

API docs are at http://127.0.0.1:8000/docs when the server is running.

## Agents

Each agent needs its own key in `HOMESOC_KEY`. By default the server only listens
on localhost, so for WSL start it with `--host` and the IP of the WSL adapter.

    python3 -m agent.linux --url http://SERVER_IP:8000
    python -m agent.windows --url http://SERVER_IP:8000

The Windows agent has to run as administrator, otherwise it can't open the
Security log.

## Search

Open this in a browser and log in as `admin` with the password from
`HOMESOC_PASSWORD`:

    http://127.0.0.1:8000/api/events?user=root&event_type=auth_failure

Filters are `since`, `until`, `host`, `user`, `ip` and `event_type`. Time needs a
timezone, for example `2026-12-21T10:00:00Z`. Use `limit` and `offset` to get
the next page.

## Tests

    pytest