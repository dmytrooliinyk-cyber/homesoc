# HomeSOC

[![CI](https://github.com/dmytrooliinyk-cyber/homesoc/actions/workflows/ci.yml/badge.svg)](https://github.com/dmytrooliinyk-cyber/homesoc/actions/workflows/ci.yml)

I'm a second year CS student in Łódź and I want to work in a SOC. In my
[wireshark-skills-testing](https://github.com/dmytrooliinyk-cyber/wireshark-skills-testing)
repo I analyse PCAP files and write Suricata rules. Here I wanted to see the other
side, so I built a small SIEM: it collects logins from Linux and Windows, finds
attacks and can block the attacker's IP.

![Alert, comment and block](docs/demo.gif)

## How it works

```mermaid
flowchart LR
    A[Linux agent<br>auth.log] --> S[Server<br>FastAPI]
    B[Windows agent<br>Security log] --> S
    F[Uploaded file] --> S
    S --> D[(SQLite)]
    D --> R[Sigma rules and<br>brute force check<br>every 30 s]
    R --> U[Dashboard]
    U -->|block IP| W[Firewall agent<br>nftables or netsh]
```

## Try it

With Docker, in PowerShell:

    "HOMESOC_PASSWORD=your-password" | Out-File .env -Encoding ascii
    docker compose up --build

Open http://127.0.0.1:8000, the login is `admin`. Then go to Upload and choose
`samples/simulation.log`. You should get four alerts.

Without Docker you need Python 3.12:

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    $env:HOMESOC_PASSWORD = "your-password"
    uvicorn server.main:create_app --factory

There is no HTTPS, so don't open it to the internet.

## Agents

Each agent needs its own key. The command prints it once:

    python -m server.cli add-agent wsl-ubuntu
    docker compose exec server python -m server.cli add-agent wsl-ubuntu

The first one is without Docker, the second one with it. Put the key in
`HOMESOC_KEY` and start the agent:

    python3 -m agent.linux --url http://SERVER_IP:8000
    python -m agent.windows --url http://SERVER_IP:8000

The Windows agent has to run as administrator, otherwise it can't open the
Security log. The server listens only on localhost by default. For WSL use the IP
of the WSL adapter: `--host` for uvicorn or `HOMESOC_BIND` in `.env` for Docker.

## Detection

![Alerts](docs/alerts.png)

Single events are checked with Sigma rules from `rules/`: new Windows user, user
added to Administrators, root login, login from a public IP, reading /etc/shadow
with sudo. pySigma turns them into SQLite queries when the server starts. They use
my own field names, so rules from the SigmaHQ repo won't work here without changes.

Brute force and user enumeration are in `server/attacks.py`. Logins from one IP to
one agent are one attack until there is a 10 minute pause. 10 failed logins is
brute force, 5 different usernames is enumeration. If a login works after that,
the same alert becomes critical.

## Check a log file

Upload in the dashboard takes Linux auth.log or a Windows Security log saved from
Event Viewer (.evtx or .xml). Old auth.log files have no year and no timezone. I
take the last possible year and read the time as UTC. If you upload the same file
twice, events are not duplicated.

## Blocking

The log agents don't need to change the firewall, so blocking is a separate
program. It asks the server for blocked IPs every 5 seconds. Use the same key as
the log agent on that machine and run it as root or administrator.

    sudo --preserve-env=HOMESOC_KEY python3 -m agent.firewall --url http://SERVER_IP:8000

On Linux it uses its own nftables table, on Windows one rule called HomeSOC, so
other firewall rules are not touched. Addresses in `whitelist.txt` can't be
blocked. Add your router and your PC there.

## Attack simulation

`lab/simulate.py` attacks the SSH server on the same machine, it can't be pointed
at another host. It needs sshd with password login and `sshpass`. It creates a
temporary user and deletes it at the end.

    sudo python3 lab/simulate.py

| Attack | Alert |
| --- | --- |
| 10 wrong passwords | Brute force |
| 6 different usernames | User enumeration |
| 10 wrong passwords, then the right one | Brute force with successful login |
| sudo cat /etc/shadow | Password hashes opened with sudo |

The log of an earlier run, with a few more passwords, is in
`samples/simulation.log`. The tests check that each attack in it gives its own alert.

## What it can't do

Somebody who tries one password every 11 minutes won't be found. One attack from
many IPs looks like many small ones. Everything is in one SQLite file, which is
fine for a few computers at home but not for a company. I haven't tested blocking
on Windows on a real attack yet.

## Tests

    ruff check .
    pytest

GitHub Actions runs them on every push, checks the Sigma rules and builds the
Docker image.