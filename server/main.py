from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from server.agents import AgentStore
from server.db import DEFAULT_DB_PATH, Database
from server.models import EventIn


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EventIn] = Field(min_length=1, max_length=500)


def create_app(db_path=DEFAULT_DB_PATH):
    db = Database(db_path)
    db.init()
    agents = AgentStore(db)
    agents.init()

    app = FastAPI(title="HomeSOC")
    app.state.db = db
    app.state.agents = agents
    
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

    return app