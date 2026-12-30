import json
import os
import time
import urllib.error
import urllib.request

BATCH = 500


def load_state(path, start):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return start

def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def request(url, key, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"X-API-Key": key, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def post(url, key, events):
    return request(url + "/api/ingest", key, {"events": events})["accepted"]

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


def run(url, state_path, start, read, pause=1):
    key = os.environ.get("HOMESOC_KEY")
    if not key:
        raise SystemExit("set HOMESOC_KEY first")

    state = load_state(state_path, start)
    while True:
        try:
            events, new_state = read(state)
            if events:
                print("sent", len(events), "new", send(url, key, events))
            if new_state == state:
                time.sleep(pause)
            else:
                state = new_state
                save_state(state_path, state)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise SystemExit("server says the key is wrong") from None
            print("server error", e.code)
            time.sleep(5)
        except OSError as e:
            print("will retry:", e)
            time.sleep(5)