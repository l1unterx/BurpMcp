from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

Direction = Literal["request", "response"]
Part = Literal[
    "request_headers", "request_body", "response_headers", "response_body", "full"
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Budget(Strict):
    max_output_bytes: int = Field(default=16384, ge=1024, le=1048576)


class StatusArgs(Strict):
    pass


class HeaderFilter(Strict):
    direction: Literal["request", "response", "either"] = "either"
    name: str = Field(min_length=1, max_length=256)
    value_contains: str | None = Field(default=None, max_length=4096)


class BodyFilter(Strict):
    direction: Literal["request", "response", "either"] = "either"
    text: str = Field(min_length=1, max_length=4096)


class ListArgs(Budget):
    limit: int = Field(default=50, ge=1, le=200)
    cursor: str | None = Field(default=None, max_length=256)
    sort: Literal["oldest_first", "newest_first"] = "oldest_first"
    since: str | None = None
    until: str | None = None
    host: str | list[str] | None = None
    method: str | list[str] | None = None
    path_contains: str | None = None
    path_exact: str | None = None
    source: str | list[str] | None = None
    status_code: int | list[int] | None = None
    mime_type: str | list[str] | None = None
    header_contains: HeaderFilter | None = None
    body_contains: BodyFilter | None = None
    scope_only: bool = True
    view: Literal["minimal", "security", "full_metadata"] = "minimal"

    @model_validator(mode="after")
    def valid(self):
        if self.cursor and self.model_fields_set - {
            "cursor",
            "limit",
            "max_output_bytes",
        }:
            raise ValueError("Cursor cannot be combined with filters")
        for key in ("host", "method", "status_code", "mime_type", "source"):
            val = getattr(self, key)
            if isinstance(val, list) and (not val or len(val) > 100):
                raise ValueError("Invalid filter list")
        return self


class GetArgs(Budget):
    request_id: str = Field(min_length=1, max_length=128)
    parts: list[Part] = Field(min_length=1, max_length=4)
    mode: Literal["readable", "raw"] = "readable"
    headers: list[str] | None = Field(default=None, min_length=1, max_length=100)
    revision: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def valid(self):
        if len(set(self.parts)) != len(self.parts) or (
            "full" in self.parts and self.parts != ["full"]
        ):
            raise ValueError("Conflicting parts")
        if self.mode == "raw" and (
            self.parts != ["full"] or self.headers is not None or self.offset
        ):
            raise ValueError("Invalid raw selection")
        if self.headers is not None and (
            "full" in self.parts or not any(p.endswith("_headers") for p in self.parts)
        ):
            raise ValueError("Headers require a header selection")
        if self.offset and (
            self.revision is None
            or self.parts not in (["request_body"], ["response_body"])
        ):
            raise ValueError("Offset needs one body and revision")
        return self


class RangeArgs(Budget):
    request_id: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)
    direction: Direction
    offset: int = Field(ge=0)
    length: int = Field(gt=0, le=2147483647)


class ExtractArgs(Budget):
    request_id: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)
    direction: Direction = "response"
    selector: Literal["search", "json", "json_index"]
    query: str | None = Field(default=None, min_length=1, max_length=1024)
    pointer: str = Field(default="", max_length=4096)
    occurrence: int | None = Field(default=None, ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=200)
    context: int = Field(default=80, ge=0, le=1000)
    max_output_bytes: int = Field(default=4096, ge=1024, le=1048576)

    @model_validator(mode="after")
    def valid(self):
        if self.selector == "search":
            if self.query is None or self.pointer or self.occurrence is not None:
                raise ValueError("Search needs a query and no JSON selection")
        elif self.query is not None:
            raise ValueError("Query is only for search")
        if self.selector != "json" and self.occurrence is not None:
            raise ValueError("Occurrence is only for JSON values")
        if self.selector == "json_index" and self.pointer:
            raise ValueError("Index covers the entire JSON document")
        return self


class EvidenceRef(Strict):
    request_id: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)


class CompareArgs(Budget):
    a: EvidenceRef
    b: EvidenceRef
    direction: Direction = "response"
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=200)
    max_output_bytes: int = Field(default=4096, ge=1024, le=1048576)
