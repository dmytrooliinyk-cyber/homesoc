import hashlib
import re
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
RECORD = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")

EVENT_TYPES = {
    4624: "auth_success",
    4625: "auth_failure",
    4720: "user_created",
    4732: "group_member_added",
}
SYSTEM_LOGONS = {"0", "5"}
SYSTEM_DOMAINS = {"Window Manager", "Font Driver Host"}


def split_events(text):
    return re.findall(r"<Event .*?</Event>", text, re.DOTALL)

def record_id(xml):
    return int(RECORD.search(xml)[1])


def parse_event(xml):
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        print("bad event xml:", e)
        return None

    system = root.find(NS + "System")
    event_id = int(system.findtext(NS + "EventID"))
    if event_id not in EVENT_TYPES:
        return None

    data = {}
    for item in root.iter(NS + "Data"):
        if item.text and item.text != "-":
            data[item.get("Name")] = item.text

    if event_id == 4624:
        if data.get("LogonType") in SYSTEM_LOGONS or data.get("TargetDomainName") in SYSTEM_DOMAINS:
            return None

    if event_id == 4732:
        user = data.get("MemberName") or data.get("MemberSid")
    else:
        user = data.get("TargetUserName")

    return {
        "uid": hashlib.sha256(xml.encode()).hexdigest(),
        "ts": system.find(NS + "TimeCreated").get("SystemTime"),
        "host": system.findtext(NS + "Computer"),
        "username": user[:256] if user else None,
        "src_ip": data.get("IpAddress"),
        "event_type": EVENT_TYPES[event_id],
        "raw": xml[:8192],
    }