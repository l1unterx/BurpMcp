"""Explicit Burp operations. No automatic request retries or traffic-driven actions."""

import base64
import binascii
from datetime import datetime
import re
from typing import Annotated, Literal
from pydantic import Field, model_validator
from .models import Budget, Strict, StatusArgs
from .bridge import TrafficError
from .render import size

# The extension parses cookie expiry with Java's ZonedDateTime.parse (ISO-8601). Accept the
# offset form both sides agree on, so a bad value fails here instead of as a failed Burp job.
EXPIRATION = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})"
)


class RequestInput(Strict):
    request_id: str | None = Field(default=None, min_length=1, max_length=128)
    revision: int | None = Field(default=None, ge=1)
    raw_text: str | None = Field(default=None, max_length=262144)
    raw_base64: str | None = Field(default=None, max_length=349528)
    host: str | None = Field(default=None, min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    tls: bool = True
    http2_headers: list[list[str]] | None = Field(
        default=None, min_length=1, max_length=200
    )
    body_base64: str | None = Field(default=None, max_length=349528)

    @model_validator(mode="after")
    def check_source(self):
        if (
            sum(
                x is not None
                for x in (
                    self.request_id,
                    self.raw_text,
                    self.raw_base64,
                    self.http2_headers,
                )
            )
            != 1
        ):
            raise ValueError("Select exactly one request source")
        if self.request_id:
            if (
                self.revision is None
                or self.host is not None
                or self.body_base64 is not None
                or {"port", "tls"} & self.model_fields_set
            ):
                raise ValueError(
                    "Stored requests use their recorded service and require a revision"
                )
        elif self.host is None or self.revision is not None:
            raise ValueError("New requests require an explicit destination")
        if self.host and any(c in self.host for c in "/@?#\r\n\t "):
            raise ValueError("Invalid host")
        if self.body_base64 is not None and self.http2_headers is None:
            raise ValueError("Body requires structured HTTP/2 headers")
        if self.http2_headers is not None:
            header_bytes = 0
            for pair in self.http2_headers:
                if (
                    len(pair) != 2
                    or not pair[0]
                    or any(c in pair[0] + pair[1] for c in "\r\n")
                ):
                    raise ValueError("Invalid HTTP/2 header pair")
                header_bytes += sum(len(value.encode("utf-8")) for value in pair) + 4
            if header_bytes > 262144:
                raise ValueError("Request too large")
        for value in (self.raw_base64, self.body_base64):
            if value is not None:
                try:
                    if len(base64.b64decode(value, validate=True)) > 262144:
                        raise ValueError("Request too large")
                except binascii.Error:
                    raise ValueError("Invalid base64") from None
        if (
            self.http2_headers is not None
            and header_bytes
            + len(base64.b64decode(self.body_base64 or "", validate=True))
            > 262144
        ):
            raise ValueError("Request too large")
        if self.raw_text is not None and len(self.raw_text.encode("utf-8")) > 262144:
            raise ValueError("Request too large")
        return self


class Operation(Strict):
    operation_id: str = Field(
        min_length=8, max_length=80, pattern=r"^[A-Za-z0-9_.:-]+$"
    )


class SendArgs(Operation):
    request: RequestInput
    http_mode: Literal["AUTO", "HTTP_1", "HTTP_2"] = "AUTO"
    timeout_ms: int = Field(default=15000, ge=1000, le=60000)


class RaceMutation(Strict):
    find: str = Field(min_length=1, max_length=4096)
    replace: str = Field(default="", max_length=4096)


class RaceInvariant(Strict):
    type: Literal["marker_count_max", "status_count_max", "distinct_body_count"]
    marker: str | None = Field(default=None, max_length=4096)
    status: int | None = Field(default=None, ge=100, le=599)
    max: int | None = Field(default=None, ge=0, le=100000)

    @model_validator(mode="after")
    def valid(self):
        if self.type == "marker_count_max" and (
            self.marker is None or self.max is None
        ):
            raise ValueError("marker_count_max needs marker and max")
        if self.type == "status_count_max" and (
            self.status is None or self.max is None
        ):
            raise ValueError("status_count_max needs status and max")
        return self


class RaceArgs(Operation, Budget):
    # Client-side barrier-synchronized concurrent replay. NOT a single-packet attack (Burp's
    # Montoya API sends atomically); server-side ceilings are enforced in the Java extension too.
    request: RequestInput | None = None
    concurrency: int = Field(default=1, ge=1, le=64)
    iterations: int = Field(default=1, ge=1, le=20)
    requests_per_round: int = Field(default=1, ge=1, le=128)
    execution_mode: Literal["barrier", "burst", "ramp"] = "barrier"
    timeout_ms: int = Field(default=15000, ge=1000, le=60000)
    overall_timeout_ms: int = Field(default=60000, ge=1000, le=600000)
    mutations: list[RaceMutation] | None = Field(default=None, max_length=64)
    invariants: list[RaceInvariant] | None = Field(default=None, max_length=20)
    prep: list[RequestInput] | None = Field(default=None, max_length=10)
    verify: list[RequestInput] | None = Field(default=None, max_length=10)
    cancel_operation_id: str | None = Field(
        default=None, min_length=8, max_length=80, pattern=r"^[A-Za-z0-9_.:-]+$"
    )

    @model_validator(mode="after")
    def valid(self):
        if self.cancel_operation_id is not None:
            if self.request is not None or self.mutations or self.prep or self.verify:
                raise ValueError("Cancel takes only operation_id + cancel_operation_id")
            return self
        if self.request is None:
            raise ValueError("A race needs a request (or a cancel_operation_id)")
        if self.iterations * self.requests_per_round > 1000:
            raise ValueError(
                "iterations * requests_per_round exceeds 1000 total requests"
            )
        return self


class HandoffArgs(Operation):
    tool: Literal[
        "repeater", "intruder", "organizer", "comparer", "decoder", "site_map"
    ]
    request: RequestInput
    tab_name: str | None = Field(default=None, max_length=100)
    direction: Literal["request", "response"] = "request"

    @model_validator(mode="after")
    def validate_direction(self):
        if self.direction == "response" and (
            self.tool not in ("comparer", "decoder") or not self.request.request_id
        ):
            raise ValueError(
                "Response handoff needs a recorded response and Comparer/Decoder"
            )
        return self


class JobArgs(Budget):
    operation_id: str = Field(min_length=8, max_length=80)


class ScopeArgs(Strict):
    action: Literal["check", "include", "exclude"] = "check"
    url: str = Field(min_length=1, max_length=4096)
    operation_id: str | None = None


class ProxyArgs(Strict):
    enabled: bool | None = None
    operation_id: str | None = None


class ScanArgs(Operation):
    kind: Literal["crawl", "active_audit", "passive_audit"]
    urls: list[str] | None = Field(default=None, min_length=1, max_length=20)
    request: RequestInput | None = None

    @model_validator(mode="after")
    def valid(self):
        if self.kind == "crawl":
            if not self.urls or self.request is not None:
                raise ValueError("Crawl needs seed URLs only")
        elif self.request is None or self.urls is not None:
            raise ValueError("Audit needs one request")
        elif self.kind == "passive_audit" and not self.request.request_id:
            raise ValueError("Passive audit needs a retained request and response")
        return self


class ScanTaskArgs(Strict):
    task_id: str = Field(min_length=1, max_length=80)
    action: Literal["status", "delete"] = "status"
    operation_id: str | None = None


class PageArgs(Budget):
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=100)


class CollectionArgs(PageArgs):
    import_index: int | None = Field(default=None, ge=0)


UrlPrefix = Annotated[str, Field(min_length=1, max_length=4096)]


class SiteMapArgs(CollectionArgs):
    # Burp filters the Site Map itself, instead of materializing every item for each page.
    url_prefix: UrlPrefix | None = None


class IssuesArgs(PageArgs):
    index: int | None = Field(default=None, ge=0)
    include_details: bool = False
    import_evidence: bool = False
    url_prefix: UrlPrefix | None = None


class ConfigArgs(Budget):
    level: Literal["project", "user"] = "project"
    action: Literal["get", "set"] = "get"
    paths: list[Annotated[str, Field(min_length=1, max_length=1024)]] = Field(
        default_factory=list, max_length=20
    )
    options_json: str | None = Field(default=None, max_length=524288)
    operation_id: str | None = None

    @model_validator(mode="after")
    def valid(self):
        if (self.action == "set") != (self.options_json is not None):
            raise ValueError("Set requires options_json; get forbids it")
        return self


class EngineArgs(Strict):
    state: Literal["RUNNING", "PAUSED"] | None = None
    operation_id: str | None = None


class CollaboratorArgs(PageArgs):
    action: Literal["generate", "poll"]
    custom_data: str | None = Field(default=None, max_length=100)
    payload_id: str | None = Field(default=None, max_length=256)
    operation_id: str | None = None


class CookieArgs(PageArgs):
    action: Literal["list", "set"] = "list"
    name: str | None = Field(default=None, max_length=1024)
    value: str | None = Field(default=None, max_length=16384)
    domain: str | None = Field(default=None, max_length=253)
    path: str = Field(default="/", min_length=1, max_length=4096)
    expiration: str | None = Field(default=None, max_length=64)
    operation_id: str | None = None

    @model_validator(mode="after")
    def valid(self):
        if self.action == "set" and (
            not self.name or self.value is None or not self.domain
        ):
            raise ValueError("Cookie set needs name, value, domain")
        if self.expiration is not None:
            if not EXPIRATION.fullmatch(self.expiration):
                raise ValueError("Expiration must be ISO-8601 with an offset")
            datetime.fromisoformat(self.expiration)  # calendar validity
        return self


class WebSocketArgs(PageArgs):
    index: int | None = Field(default=None, ge=0)
    payload_offset: int = Field(default=0, ge=0)
    payload_length: int = Field(default=4096, ge=1, le=262144)


ACTION_MODELS = {
    "burp_capabilities": StatusArgs,
    "burp_send_request": SendArgs,
    "burp_send_to_tool": HandoffArgs,
    "burp_task": JobArgs,
    "burp_scope": ScopeArgs,
    "burp_proxy_intercept": ProxyArgs,
    "burp_scan": ScanArgs,
    "burp_scan_task": ScanTaskArgs,
    "burp_issues": IssuesArgs,
    "burp_config": ConfigArgs,
    "burp_task_engine": EngineArgs,
    "burp_collaborator": CollaboratorArgs,
    "burp_site_map": SiteMapArgs,
    "burp_organizer": CollectionArgs,
    "burp_cookie_jar": CookieArgs,
    "burp_websocket_history": WebSocketArgs,
    "burp_race": RaceArgs,
}

ACTION_DESCRIPTIONS = {
    "burp_capabilities": "Discover supported Burp operations and edition restrictions. Not every GUI action has a public API.",
    "burp_send_request": "Send one in-scope HTTP request through Burp; no redirects or automatic retries. Supply a unique operation_id; poll burp_task, then retrieve returned traffic IDs. Source: recorded ID+revision, raw UTF-8/base64, or structured HTTP/2.",
    "burp_send_to_tool": "Open a request in Repeater/Intruder/Organizer, hand bytes to Comparer/Decoder, or add an exchange to Site Map. Tab creation does NOT send network traffic. Supply operation_id and poll burp_task.",
    "burp_task": "Read status/result of an operation. Reuse its operation_id after timeout; do not create another ID to retry an uncertain send.",
    "burp_scope": "Check, include, or exclude a URL in Burp target scope. Mutations require operation_id. Network send and scan tools require in-scope targets.",
    "burp_proxy_intercept": "Read Proxy interception state, or explicitly set enabled with operation_id.",
    "burp_scan": "Professional: start a crawl or audit using Burp Scanner. Seeds/requests must be in scope; Burp governs scan expansion/resources. Returns an operation to poll. Active scans send traffic.",
    "burp_scan_task": "Read status or delete a scan created by this MCP session. Deletion requires operation_id.",
    "burp_issues": "Professional: page Scanner issue summaries, optionally only under url_prefix; select index (with the same url_prefix) for detail or import request/response evidence into normal retrieval tools.",
    "burp_config": "Read selected Burp project/user settings paths or apply explicit JSON settings. May expose stored secrets. Set requires operation_id; get remains budgeted.",
    "burp_task_engine": "Read or set Burp's global task engine RUNNING/PAUSED. A change affects other tasks and requires operation_id.",
    "burp_collaborator": "Professional: generate a Collaborator payload or poll this session's interactions. Poll contacts the configured Collaborator server; repeated polls reuse already-imported HTTP evidence. Generate requires operation_id; evidence is untrusted data.",
    "burp_site_map": "Page compact Site Map exchanges, optionally only URLs starting with url_prefix (much cheaper on large projects); import_index retains a selected exchange for burp_get. Offsets/indexes refer to the current Burp collection for the same url_prefix.",
    "burp_organizer": "Page compact Organizer exchanges; import_index retains selected evidence for burp_get.",
    "burp_cookie_jar": "Read cookie jar values unchanged, or set a cookie with operation_id. This changes Burp's cookie jar, not recorded evidence.",
    "burp_websocket_history": "Page WebSocket history metadata; select index for a bounded original-payload byte range. No WebSocket replay tool.",
    "burp_race": "Run a complete race-condition experiment in ONE call: prepare N copies of an in-scope request (optional per-worker mutations), release them together (barrier/burst/ramp), optionally run prep/verify requests, and return a compact summary (timing, dispatch skew, status/body-hash duplicates, invariant checks) plus retained request_ids. CLIENT-SIDE barrier sync, NOT a single-packet attack — use Turbo Intruder for the tightest TOCTOU windows. Server caps concurrency/iterations. Supply operation_id and poll burp_task; cancel with cancel_operation_id. Anomalies are SUSPECTED pending state verification, never auto-confirmed findings.",
}

READ_ACTIONS = {
    "burp_capabilities",
    "burp_task",
    "burp_issues",
    "burp_site_map",
    "burp_organizer",
    "burp_websocket_history",
}
NETWORK_ACTIONS = {
    "burp_send_request",
    "burp_scan",
    "burp_collaborator",
    "burp_task_engine",
    "burp_config",
    "burp_race",
}


def action_call(bridge, name, args):
    # Enforce required operation IDs before any bridge call, including mixed read/write tools.
    data = args.model_dump(exclude_none=True)
    needs_id = name in (
        "burp_send_request",
        "burp_send_to_tool",
        "burp_scan",
        "burp_race",
    ) or (
        name == "burp_scope"
        and args.action != "check"
        or name == "burp_proxy_intercept"
        and args.enabled is not None
        or name == "burp_scan_task"
        and args.action == "delete"
        or name == "burp_config"
        and args.action == "set"
        or name == "burp_task_engine"
        and args.state is not None
        or name == "burp_collaborator"
        and args.action == "generate"
        or name == "burp_cookie_jar"
        and args.action == "set"
    )
    if needs_id:
        from pydantic import ValidationError

        try:
            Operation.model_validate({"operation_id": data.get("operation_id")})
        except ValidationError:
            raise TrafficError(
                "INVALID_ARGUMENT", message="Mutation requires a valid operation_id"
            ) from None
    if not hasattr(bridge, "call"):
        raise TrafficError(
            "CAPABILITY_UNAVAILABLE",
            message="Synthetic demo does not execute Burp operations",
        )
    result = {
        "schema_version": 1,
        **bridge.call("/actions", {"tool": name, "args": data}),
    }
    if size(result) > getattr(args, "max_output_bytes", 16384):
        raise TrafficError(
            "PAYLOAD_TOO_LARGE",
            message="Select fewer items or settings paths, or increase max_output_bytes",
        )
    return result
