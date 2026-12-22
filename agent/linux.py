import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from agent.parsers import parse_line

BATCH = 500


def load_state(path):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return {"inode": None, "offset": 0}

def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def pick_file(log, state):
    old = Path(str(log) + ".1")
    if old.exists():
        info = old.stat()
        if info.st_ino == state["inode"] and info.st_size > state["offset"]:
            return old
    return log

def read_new(log, state):
    with open(pick_file(log, state), "rb") as f:
        info = os.fstat(f.fileno())
        offset = state["offset"]
        if info.st_ino != state["inode"] or info.st_size < offset:
            offset = 0
        f.seek(offset)

        events = []
        for line in f:
            if not line.endswith(b"\n"):
                break
            offset += len(line)
            events += parse_line(line.decode("utf-8", errors="replace"))
            if len(events) >= BATCH:
                break
    return events, {"inode": info.st_ino, "offset": offset}


def post(url, key, events):
    req = urllib.request.Request(
        url + "/api/ingest",
        data=json.dumps({"events": events}).encode(),
        headers={"X-API-Key": key, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)["accepted"]

def send(url, key, events):
    accepted = 0
    for i in range(0, len(events), BATCH):
        chunk = events[i : i + BATCH]
        try:
            accepted += post(url, key, chunk)
        except urllib.error.HTTPError as e:
            if e.code != 422:
                raise
            if len(chunk) == 1:
                print("server rejected:", chunk[0]["raw"])
                continue
            for event in chunk:
                accepted += send(url, key, [event])
    return accepted


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--log", default="/var/log/auth.log")
    parser.add_argument("--state", type=Path, default=Path.home() / ".homesoc" / "state.json")
    args = parser.parse_args()

    key = os.environ.get("HOMESOC_KEY")
    if not key:
        raise SystemExit("set HOMESOC_KEY first")

    state = load_state(args.state)
    print("reading", args.log)
    while True:
        try:
            events, new_state = read_new(args.log, state)
            if events:
                print("sent", len(events), "new", send(args.url, key, events))
            if new_state != state:
                state = new_state
                save_state(args.state, state)
            if not events:
                time.sleep(1)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise SystemExit("server says the key is wrong") from None
            print("server error", e.code)
            time.sleep(5)
        except OSError as e:
            print("will retry:", e)
            time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")