# HomeSOC

I'm a second year CS student in Łódź and I want to work in a SOC. In my
[wireshark-skills-testing](https://github.com/dmytrooliinyk-cyber/wireshark-skills-testing)
repo I analyse PCAP files and write Suricata rules. Here I want to see the other
side: how logs get into a SIEM and turn into alerts.

Work in progress. One agent reads auth.log in WSL (sshd and sudo), another reads
the Windows Security log. The server saves events to SQLite, checks them every 30
seconds and shows alerts on a small dashboard. From an alert I can block the IP
on the machine that was attacked. Next I want to simulate attacks and test that
each one is found.

## Run

You need Python 3.12. Commands are for PowerShell.

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    python -m server.cli add-agent wsl-ubuntu
    $env:HOMESOC_PASSWORD = "your-password"
    uvicorn server.main:create_app --factory

`add-agent` prints the API key once, so save it.

The dashboard is at http://127.0.0.1:8000, login is `admin` and the password from
`HOMESOC_PASSWORD`. There is no HTTPS, so don't open it to the internet.

## Agents

Each agent needs its own key in `HOMESOC_KEY`. By default the server only listens
on localhost, so for WSL start it with `--host` and the IP of the WSL adapter.

    python3 -m agent.linux --url http://SERVER_IP:8000
    python -m agent.windows --url http://SERVER_IP:8000

The Windows agent has to run as administrator, otherwise it can't open the
Security log.

## Detection

Single events are checked with Sigma rules from `rules/`: new Windows user, user
added to Administrators, root login, login from a public IP, reading /etc/shadow
with sudo. pySigma turns them into SQLite queries when the server starts. They use
my own field names, so rules from the SigmaHQ repo won't work here without changes.

Brute force and user enumeration are in `server/attacks.py`. Logins from one IP to
one agent are one attack until there is a 10 minute pause. 10 failed logins is
brute force, 5 different usernames is enumeration. If a login works after that,
the same alert becomes critical. Somebody who tries one password every 11 minutes
won't be found.
## Check a log file

If you don't want to install an agent, open Upload in the dashboard and choose a
file: Linux auth.log or a Windows Security log saved from Event Viewer (.evtx or
.xml). There is an example in `samples/auth.log`, it gives two alerts.

Old auth.log files have no year and no timezone. I take the last possible year and
read the time as UTC. If you upload the same file twice, events are not duplicated.

## Blocking

The log agents don't need to change the firewall, so blocking is a separate
program. It asks the server for blocked IPs every 5 seconds. Use the same key as
the log agent on that machine and run it as root or administrator.

    sudo --preserve-env=HOMESOC_KEY python3 -m agent.firewall --url http://SERVER_IP:8000

On Linux it uses its own nftables table, on Windows one rule called HomeSOC, so
other firewall rules are not touched. Addresses in `whitelist.txt` can't be
blocked. Add your router and your PC there.

## Tests

    pytest