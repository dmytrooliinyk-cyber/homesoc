from datetime import UTC
from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


class EventType(StrEnum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    SUDO = "sudo"
    USER_CREATED = "user_created"
    GROUP_MEMBER_ADDED = "group_member_added"
    OTHER = "other"

class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid: str = Field(min_length=1, max_length=64)
    ts: AwareDatetime
    host: str = Field(min_length=1, max_length=255)
    username: str | None = Field(default=None, max_length=256)
    src_ip: IPvAnyAddress | None = None
    event_type: EventType
    raw: str = Field(min_length=1, max_length=8192)

    @field_validator("ts")
    @classmethod
    def ts_to_utc(cls, value):
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("timestamp out of range") from None

    @field_validator("src_ip")
    @classmethod
    def unwrap_ipv4(cls, value):
        if value and value.version == 6 and value.ipv4_mapped:
            return value.ipv4_mapped
        return value