import hashlib
import re

LINE = re.compile(r"(?P<ts>\d{4}-\S+) (?P<host>\S+) (?P<prog>[\w-]+)(?:\[\d+\])?: +(?P<msg>.*)")
REPEATED = re.compile(r"message repeated (\d+) times: \[ (.*)\]")

SSH_FAILED = re.compile(
    r"Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2"
)
SSH_ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?")

SUDO_FAILED = re.compile(
    r"(?P<user>\S+) : "
    r"(?:\d+ incorrect password attempts?|user NOT in sudoers|command not allowed) ; .*"
)
SUDO_COMMAND = re.compile(r"(?P<user>\S+) : (?:TTY|PWD)=.* ; COMMAND=.*")


def parse_sshd(msg):
    m = SSH_FAILED.fullmatch(msg)
    if m:
        return {"event_type": "auth_failure", "username": m["user"], "src_ip": m["ip"]}
    m = SSH_ACCEPTED.fullmatch(msg)
    if m:
        return {"event_type": "auth_success", "username": m["user"], "src_ip": m["ip"]}
    return None

def parse_sudo(msg):
    m = SUDO_FAILED.fullmatch(msg)
    if m:
        return {"event_type": "auth_failure", "username": m["user"]}
    m = SUDO_COMMAND.fullmatch(msg)
    if m:
        return {"event_type": "sudo", "username": m["user"]}
    return None


PARSERS = {"sshd": parse_sshd, "sshd-session": parse_sshd, "sudo": parse_sudo}

def parse_line(line):
    line = line.strip()
    m = LINE.fullmatch(line)
    if not m or m["prog"] not in PARSERS:
        return []

    msg = m["msg"]
    count = 1
    repeated = REPEATED.fullmatch(msg)
    if repeated:
        count = min(int(repeated[1]), 1000)
        msg = repeated[2]

    fields = PARSERS[m["prog"]](msg)
    if fields is None:
        return []
    fields["username"] = fields["username"][:256] or None

    events = []
    for i in range(count):
        uid = hashlib.sha256(f"{i} {line}".encode()).hexdigest()
        events.append({"uid": uid, "ts": m["ts"], "host": m["host"], "raw": line[:8192], **fields})
    return events