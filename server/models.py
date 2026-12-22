from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress


class EventType(StrEnum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    SUDO = "sudo"
    USER_CREATED = "user_created"
    GROUP_MEMBER_ADDED = "group_member_added"
    OTHER = "other"


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ts: AwareDatetime
    host: str = Field(min_length=1, max_length=255)
    username: str | None = Field(default=None, max_length=256)
    src_ip: IPvAnyAddress | None = None
    event_type: EventType
    raw: str = Field(min_length=1, max_length=8192)
