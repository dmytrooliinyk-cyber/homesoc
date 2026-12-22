import argparse
import sqlite3
import sys

from server.agents import AgentStore
from server.db import DEFAULT_DB_PATH, Database


def main() -> int:
    parser = argparse.ArgumentParser(prog="homesoc")
    parser.add_argument("command", choices=["add-agent", "revoke-agent"])
    parser.add_argument("name")
    args = parser.parse_args()

    db = Database(DEFAULT_DB_PATH)
    db.init()
    store = AgentStore(db)
    store.init()

    if args.command == "add-agent":
        try:
            key = store.add(args.name)
        except sqlite3.IntegrityError:
            print(f"agent '{args.name}' already exists", file=sys.stderr)
            return 1
        print("Save this key now, it will not be shown again:", file=sys.stderr)
        print(key)
        return 0

    if not store.revoke(args.name):
        print(f"agent '{args.name}' not found", file=sys.stderr)
        return 1
    print(f"agent '{args.name}' revoked", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
