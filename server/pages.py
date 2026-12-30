from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from server.login import check_login, only_htmx
from server.models import EventSearch, EventType
from server.upload import read_file

MAX_FILE = 30 * 1024 * 1024
STATUSES = ["new", "investigating", "closed", "false positive"]
Status = Literal["new", "investigating", "closed", "false positive"]

templates = Jinja2Templates(Path(__file__).parent / "templates")
templates.env.filters["time"] = lambda ts: ts[:19].replace("T", " ")

router = APIRouter(dependencies=[Depends(check_login)], include_in_schema=False)


def find_alert(request, alert_id):
    alert = request.app.state.detector.get_alert(alert_id)
    if alert is None:
        raise HTTPException(404, "no such alert")
    return alert


def alert_page(request, alert_id, message=""):
    alert = find_alert(request, alert_id)
    data = {
        "alert": alert,
        "events": request.app.state.detector.alert_events(alert),
        "statuses": STATUSES,
        "message": message,
        "from_file": alert["agent"].startswith("file:"),
    }
    return templates.TemplateResponse(request, "alert.html", data)


@router.get("/")
def alerts(request: Request, show: str = "open"):
    found = request.app.state.detector.recent_alerts(only_open=show != "all")
    return templates.TemplateResponse(request, "alerts.html", {"alerts": found, "show": show})


@router.get("/alerts/{alert_id}")
def alert(request: Request, alert_id: int):
    return alert_page(request, alert_id)


@router.post("/alerts/{alert_id}", dependencies=[Depends(only_htmx)])
def save_case(
    request: Request,
    alert_id: int,
    status: Annotated[Status, Form()],
    comment: Annotated[str, Form(max_length=5000)] = "",
):
    find_alert(request, alert_id)
    request.app.state.detector.save_case(alert_id, status, comment)
    return alert_page(request, alert_id, "Saved")


@router.post("/alerts/{alert_id}/block", dependencies=[Depends(only_htmx)])
def block(request: Request, alert_id: int):
    alert = find_alert(request, alert_id)
    if not alert["src_ip"]:
        raise HTTPException(400, "this alert has no IP")
    if alert["agent"].startswith("file:"):
        raise HTTPException(400, "this alert is from a file, there is no agent to block it")
    if request.app.state.blocks.add(alert["agent"], alert["src_ip"]):
        return alert_page(request, alert_id, "Sent to the agent, see Blocked IPs")
    return alert_page(request, alert_id, "This IP is in whitelist.txt")


@router.get("/search")
def search(request: Request):
    params = {k: v.strip() for k, v in request.query_params.items() if v.strip()}
    data = {"form": params, "types": list(EventType), "events": [], "total": 0, "error": ""}
    try:
        query = EventSearch.model_validate(params)
    except ValidationError as e:
        bad = e.errors()[0]
        data["error"] = f"{bad['loc'][0]}: {bad['msg']}"
    else:
        data["total"], data["events"] = request.app.state.db.search_events(query)
        data["next"] = query.offset + query.limit
    return templates.TemplateResponse(request, "search.html", data)


def upload_page(request, message="", alerts=None):
    data = {"message": message, "alerts": alerts}
    return templates.TemplateResponse(request, "upload.html", data)


@router.get("/upload")
def upload_form(request: Request):
    return upload_page(request)


@router.post("/upload", dependencies=[Depends(only_htmx)])
def upload(request: Request, file: Annotated[UploadFile, File()]):
    data = file.file.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        return upload_page(request, "The file is bigger than 30 MB")
    try:
        events = read_file(data)
    except ValueError as e:
        return upload_page(request, str(e))
    if not events:
        return upload_page(request, "No logins, sudo or user changes in this file")

    state = request.app.state
    source = "file:" + file.filename[:100]
    new = state.db.insert_events(source, events)
    state.detector.run()
    message = f"{file.filename}: {len(events)} events, {new} new"
    return upload_page(request, message, state.detector.alerts_from(source))


@router.get("/blocks")
def blocks(request: Request):
    data = {"blocks": request.app.state.blocks.all()}
    return templates.TemplateResponse(request, "blocks.html", data)


@router.post("/blocks/{block_id}/remove", dependencies=[Depends(only_htmx)])
def unblock(request: Request, block_id: int):
    request.app.state.blocks.remove(block_id)
    return blocks(request)