import io
import re
from datetime import UTC, datetime, timedelta

from evtx import PyEvtxParser
from pydantic import ValidationError

from agent.parsers import parse_line
from agent.winlog import parse_event, split_events
from server.models import EventIn

OLD_TIME = re.compile(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?= )")


def add_year(line, now):
    m = OLD_TIME.match(line)
    if not m:
        return line
    for year in (now.year, now.year - 1):
        try:
            ts = datetime.strptime(f"{year} {m[0]}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            continue
        if ts <= now + timedelta(days=1):
            return ts.isoformat() + line[m.end() :]
    return line


def decode(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def read_windows(text):
    events = []
    for xml in split_events(text):
        try:
            event = parse_event(xml)
        except (AttributeError, TypeError, ValueError):
            continue
        if event:
            events.append(event)
    return events


def read_linux(text):
    now = datetime.now(UTC)
    events = []
    for line in text.splitlines():
        events += parse_line(add_year(line, now))
    return events


def read_file(data):
    if data.startswith(b"ElfFile"):
        try:
            text = "\n".join(r["data"] for r in PyEvtxParser(io.BytesIO(data)).records())
        except (OSError, RuntimeError):
            raise ValueError("this .evtx file is broken") from None
        found = read_windows(text)
    else:
        text = decode(data)
        found = read_windows(text) if "<Event " in text else read_linux(text)

    events = []
    for event in found:
        try:
            events.append(EventIn.model_validate(event))
        except ValidationError:
            continue
    return events