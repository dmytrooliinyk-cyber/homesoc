import os
import secrets
from typing import Annotated

from fastapi import Depends, Header, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic()


def check_login(login: Annotated[HTTPBasicCredentials, Depends(basic)]):
    password = os.getenv("HOMESOC_PASSWORD")
    if not password:
        raise HTTPException(503, "HOMESOC_PASSWORD is not set")

    given = f"{login.username}:{login.password}".encode()
    if not secrets.compare_digest(given, f"admin:{password}".encode()):
        raise HTTPException(401, "wrong login", headers={"WWW-Authenticate": "Basic"})


# other sites can't send this header, so they can't press buttons for me (CSRF)
def only_htmx(hx_request: Annotated[str | None, Header()] = None):
    if hx_request != "true":
        raise HTTPException(403, "request must come from the dashboard")