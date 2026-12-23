import argparse
import subprocess
from pathlib import Path

from agent.common import BATCH, run
from agent.winlog import EVENT_TYPES, parse_event, record_id, split_events

START = {"record": 0}
ACCESS_DENIED = 5


def wevtutil(*args):
    result = subprocess.run(["wevtutil", "qe", *args, "/f:xml", "/uni:true"], capture_output=True)
    if result.returncode == ACCESS_DENIED:
        raise SystemExit("no access to the log, run as administrator")
    if result.returncode != 0:
        raise OSError(f"wevtutil failed with code {result.returncode}")
    return split_events(result.stdout.decode("utf-16", errors="replace"))


def read_new(log, state):
    last = state["record"]
    ids = " or ".join(f"EventID={i}" for i in EVENT_TYPES)
    found = wevtutil(log, f"/q:*[System[({ids}) and EventRecordID>{last}]]", f"/c:{BATCH}")

    if not found:
        newest = wevtutil(log, "/c:1", "/rd:true")
        if newest and record_id(newest[0]) < last:
            print("log was cleared, reading from the start")
            return [], START
        return [], state

    events = []
    for xml in found:
        event = parse_event(xml)
        if event:
            events.append(event)
    return events, {"record": record_id(found[-1])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--log", default="Security")
    parser.add_argument("--state", type=Path, default=Path.home() / ".homesoc" / "windows.json")
    args = parser.parse_args()

    print("reading", args.log)
    run(args.url, args.state, START, lambda state: read_new(args.log, state), pause=2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")