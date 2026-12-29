import asyncio
import logging
import os
import secrets
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, ConfigDict, Field

from server.agents import AgentStore
from server.db import DEFAULT_DB_PATH, Database
from server.detect import Detector
from server.models import EventIn, EventSearch

CHECK_EVERY = 30

log = logging.getLogger("uvicorn.error")
basic = HTTPBasic()


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EventIn] = Field(min_length=1, max_length=500)


def check_login(login: Annotated[HTTPBasicCredentials, Depends(basic)]):
    password = os.getenv("HOMESOC_PASSWORD")
    if not password:
        raise HTTPException(503, "HOMESOC_PASSWORD is not set")

    given = f"{login.username}:{login.password}".encode()
    if not secrets.compare_digest(given, f"admin:{password}".encode()):
        raise HTTPException(401, "wrong login", headers={"WWW-Authenticate": "Basic"})

async def watch(detector):
    while True:
        try:
            found = await asyncio.to_thread(detector.run)
            if found:
                log.info("new alerts: %s", found)
        except Exception:
            log.exception("detection failed")
        await asyncio.sleep(CHECK_EVERY)


def create_app(db_path=DEFAULT_DB_PATH):
    db = Database(db_path)
    db.init()
    agents = AgentStore(db)
    agents.init()
    detector = Detector(db)
    detector.init()
    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(watch(detector))
        yield
        task.cancel()

    app = FastAPI(title="HomeSOC", lifespan=lifespan)
    app.state.db = db
    app.state.agents = agents
    app.state.detector = detector
    @app.exception_handler(RequestValidationError)
    def bad_data(request, exc):
        errors = [{"where": ascii(e["loc"]), "msg": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    def current_agent(x_api_key: Annotated[str | None, Header()] = None):
        name = None
        if x_api_key:
            name = agents.name_for_key(x_api_key)
        if name is None:
            raise HTTPException(401, "invalid or missing API key")
        return name
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/ingest")
    def ingest(body: IngestRequest, agent: Annotated[str, Depends(current_agent)]):
        count = db.insert_events(agent, body.events)
        return {"accepted": count}
    @app.get("/api/events", dependencies=[Depends(check_login)])
    def events(search: Annotated[EventSearch, Query()]):
        total, found = db.search_events(search)
        return {"total": total, "events": found}

    @app.get("/api/alerts", dependencies=[Depends(check_login)])
    def alerts(limit: Annotated[int, Query(ge=1, le=500)] = 100):
        return {"alerts": detector.recent_alerts(limit)}
    return app