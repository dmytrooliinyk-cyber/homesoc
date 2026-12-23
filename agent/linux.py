import argparse
import os
from pathlib import Path

from agent.common import BATCH, run
from agent.parsers import parse_line

START = {"inode": None, "offset": 0}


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--log", default="/var/log/auth.log")
    parser.add_argument("--state", type=Path, default=Path.home() / ".homesoc" / "state.json")
    args = parser.parse_args()

    print("reading", args.log)
    run(args.url, args.state, START, lambda state: read_new(args.log, state))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")