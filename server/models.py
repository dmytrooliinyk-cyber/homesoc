from datetime import UTC
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress


class EventType(StrEnum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    SUDO = "sudo"
    USER_CREATED = "user_created"
    GROUP_MEMBER_ADDED = "group_member_added"
    OTHER = "other"


def to_utc(value):
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("timestamp out of range") from None

def unwrap_ipv4(value):
    if value.version == 6 and value.ipv4_mapped:
        return value.ipv4_mapped
    return value


UtcTime = Annotated[AwareDatetime, AfterValidator(to_utc)]
Address = Annotated[IPvAnyAddress, AfterValidator(unwrap_ipv4)]


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid: str = Field(min_length=1, max_length=64)
    ts: UtcTime
    host: str = Field(min_length=1, max_length=255)
    username: str | None = Field(default=None, max_length=256)
    src_ip: Address | None = None
    event_type: EventType
    raw: str = Field(min_length=1, max_length=8192)


class EventSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since: UtcTime | None = None
    until: UtcTime | None = None
    host: str | None = None
    user: str | None = None
    ip: Address | None = None
    event_type: EventType | None = None

    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0, le=1_000_000)