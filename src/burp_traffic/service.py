import base64
from collections import OrderedDict
from datetime import datetime, timezone
import re
import secrets
import time
from .bridge import TrafficError
from .actions import ACTION_MODELS, action_call
from .models import CompareArgs, ExtractArgs, GetArgs, ListArgs, RangeArgs, StatusArgs
from .evidence import compare, extract
from .render import (
    digest,
    header_values,
    media,
    raw_args,
    readable,
    size,
    summary_headers,
)

MODELS = {
    "burp_status": StatusArgs,
    "burp_list": ListArgs,
    "burp_get": GetArgs,
    "burp_get_raw_range": RangeArgs,
    "burp_extract": ExtractArgs,
    "burp_compare": CompareArgs,
}
MODELS.update(ACTION_MODELS)


def timestamp(value):
    """Parse ISO 8601 without losing sub-microsecond ordering."""
    if value is None:
        return None
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
        value,
    )
    if not match:
        raise TrafficError("INVALID_TIME_RANGE")
    try:
        seconds = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        delta = seconds - epoch
        return (delta.days * 86400 + delta.seconds) * 1000000000 + int(
            (match[2] or "").ljust(9, "0")
        )
    except ValueError:
        raise TrafficError("INVALID_TIME_RANGE") from None


def record_time(r):
    """A stored record's time; an unparseable value is unknown, never fatal to a whole list."""
    try:
        return timestamp(r.get("timestamp"))
    except TrafficError:
        return None


def choices(value):
    return value if isinstance(value, list) else [value]


class Service:
    def __init__(self, bridge):
        self.bridge = bridge
        self.snapshots = OrderedDict()

    def call(self, name, arguments):
        from pydantic import ValidationError

        try:
            if name not in MODELS:
                raise TrafficError("INVALID_ARGUMENT")
            args = MODELS[name].model_validate(arguments)
            result = (
                action_call(self.bridge, name, args)
                if name in ACTION_MODELS
                else getattr(self, name)(args)
            )
            return result
        except ValidationError:
            # Never echo Pydantic input values: they can contain captured secrets.
            return {
                "schema_version": 1,
                "error": {
                    "code": "INVALID_ARGUMENT",
                    "message": "Arguments do not match the tool schema or selection rules",
                },
            }
        except TrafficError as e:
            return {"schema_version": 1, "error": {"code": e.code, **e.details}}

    def burp_status(self, args):
        return {"schema_version": 1, **self.bridge.status()}

    def burp_extract(self, args):
        return extract(self.bridge, args)

    def burp_compare(self, args):
        return compare(self.bridge, args)

    def summary(self, r, view, ref):
        out = {
            "id": r["id"],
            "revision": r["revision"],
            "service": ref,
            "method": r.get("method"),
            "path": r.get("path"),
            "timestamp": r.get("timestamp"),
            "status": r.get("status"),
            "request_size": r["request"].get("length"),
            "response_size": r["response"].get("length"),
        }
        unavailable = {
            d: r[d].get("reason", r[d].get("state", "unknown"))
            for d in ("request", "response")
            if r[d].get("state") != "available"
        }
        if unavailable:
            out["unavailable"] = unavailable
        if view != "minimal":
            out["headers"] = {d: summary_headers(r[d]) for d in ("request", "response")}
        if view == "full_metadata":
            out["metadata"] = {
                k: v
                for k, v in r.items()
                if k
                not in (
                    "request",
                    "response",
                    "service",
                    "path",
                    "method",
                    "id",
                    "revision",
                    "timestamp",
                    "status",
                )
            }
            out["availability"] = {
                d: r[d].get("state") for d in ("request", "response")
            }
        return out

    def filter_records(self, a):
        since, until = timestamp(a.since), timestamp(a.until)
        if since is not None and until is not None and since >= until:
            raise TrafficError("INVALID_TIME_RANGE")
        rows = self.bridge.records()
        coverage = dict(getattr(self.bridge, "last_coverage", {}) or {})
        coverage.update(
            basis="retained evidence snapshot; not all Burp project traffic",
            metadata_only=True,
            whole_project_complete=False,
        )
        counts = {
            "captured": len(rows),
            "pre_scope": 0,
            "scope_excluded": 0,
            "unknown_scope": 0,
            "unknown_timestamp_excluded": 0,
            "evaluated": 0,
            "skipped": 0,
            "matched_unavailable_request": 0,
            "matched_unavailable_response": 0,
        }
        matches, start = [], time.monotonic()
        for r in rows:
            if time.monotonic() - start > 30:
                raise TrafficError(
                    "QUERY_LIMIT", recovery="Narrow the time range, host, or path"
                )
            key = record_time(r)
            if (since is not None or until is not None) and key is None:
                counts["unknown_timestamp_excluded"] += 1
                continue
            if since is not None and key < since or until is not None and key >= until:
                continue
            svc = r.get("service") or {}
            if a.source is not None and r.get("source", "proxy") not in choices(
                a.source
            ):
                continue
            if a.host is not None and (svc.get("host") or "").lower() not in [
                x.lower() for x in choices(a.host)
            ]:
                continue
            if a.method is not None and r.get("method") not in choices(a.method):
                continue
            if a.status_code is not None and r.get("status") not in choices(
                a.status_code
            ):
                continue
            if a.path_contains is not None and a.path_contains not in (
                r.get("path") or ""
            ):
                continue
            if (
                a.path_exact is not None
                and (r.get("path") or "").split("?", 1)[0] != a.path_exact
            ):
                continue
            if a.mime_type is not None and media(r["response"]) not in [
                x.lower().split(";", 1)[0] for x in choices(a.mime_type)
            ]:
                continue
            counts["pre_scope"] += 1
            if a.scope_only and r.get("in_scope") is not True:
                counts[
                    "unknown_scope" if r.get("in_scope") is None else "scope_excluded"
                ] += 1
                continue
            if a.header_contains:
                f = a.header_contains
                dirs = (
                    ["request", "response"]
                    if f.direction == "either"
                    else [f.direction]
                )
                if not any(
                    f.value_contains is None or f.value_contains in v
                    for d in dirs
                    for v in header_values(r[d], f.name)
                ):
                    continue
            if a.body_contains:
                f = a.body_contains
                dirs = (
                    ["request", "response"]
                    if f.direction == "either"
                    else [f.direction]
                )
                bodies = [readable(self.bridge, r, d) for d in dirs]
                found = any(
                    b["state"] == "text" and f.text in b["text"] for b in bodies
                )
                if not found and any(b["state"] != "text" for b in bodies):
                    counts["skipped"] += 1
                else:
                    counts["evaluated"] += 1
                if not found:
                    continue
            matches.append((key, r))
            for direction in ("request", "response"):
                if r[direction].get("state") != "available":
                    counts["matched_unavailable_" + direction] += 1
        # Keys were parsed once above; unknown times sort last, then stable source/ID order.
        matches.sort(
            key=lambda item: (
                item[0] is None,
                -(item[0] or 0) if a.sort == "newest_first" else (item[0] or 0),
                item[1].get("source_id", 0),
                item[1]["id"],
            )
        )
        counts["matched"] = len(matches)
        return [r for _, r in matches], counts, coverage

    def burp_list(self, a):
        now = time.monotonic()
        for key in list(self.snapshots):
            if self.snapshots[key]["expires"] < now:
                del self.snapshots[key]
        if a.cursor:
            try:
                token, position = a.cursor.split(":")
                position = int(position)
                snap = self.snapshots[token]
                if position < 0 or position > len(snap["rows"]):
                    raise ValueError()
            except (KeyError, ValueError):
                raise TrafficError("CURSOR_EXPIRED") from None
        else:
            rows, counts, coverage = self.filter_records(a)
            # Bounded metadata snapshots; whole result remains below this limit.
            weight = size(rows)
            if weight > 32 * 1024 * 1024:
                raise TrafficError("QUERY_TOO_LARGE")
            while self.snapshots and (
                len(self.snapshots) >= 8
                or sum(s["weight"] for s in self.snapshots.values()) + weight
                > 32 * 1024 * 1024
            ):
                self.snapshots.popitem(last=False)
            token, position = secrets.token_hex(16), 0
            snap = {
                "rows": rows,
                "counts": counts,
                "view": a.view,
                "expires": now + 120,
                "weight": weight,
                "coverage": coverage,
            }
            self.snapshots[token] = snap
        out = {
            "schema_version": 1,
            "snapshot": token,
            "items": [],
            "services": {},
            "counts": snap["counts"],
            "search_complete": snap["counts"]["skipped"] == 0,
            "next_cursor": None,
            "coverage": snap["coverage"],
            "page_start": position,
            "page_end": position,
        }
        rows = snap["rows"]
        i = position
        while i < len(rows) and len(out["items"]) < a.limit:
            r = rows[i]
            try:
                self.bridge.record(r["id"], r["revision"])
            except TrafficError as e:
                if e.code in (
                    "REVISION_UNAVAILABLE",
                    "RECORD_EVICTED",
                    "REQUEST_NOT_FOUND",
                ):
                    raise TrafficError("CURSOR_EXPIRED") from None
                raise
            service = r["service"]
            ref = next(
                (k for k, v in out["services"].items() if v == service),
                str(len(out["services"])),
            )
            new_service = ref not in out["services"]
            out["services"][ref] = service
            item = self.summary(r, snap["view"], ref)
            out["items"].append(item)
            out["page_end"] = i + 1
            out["next_cursor"] = token + ":" + str(i + 1) if i + 1 < len(rows) else None
            if size(out) > a.max_output_bytes and "headers" in item:
                del item["headers"]
                item["omitted"] = ["headers"]
            if size(out) > a.max_output_bytes:
                out["items"].pop()
                if new_service:
                    del out["services"][ref]
                if not out["items"]:
                    raise TrafficError(
                        "OUTPUT_BUDGET_TOO_SMALL",
                        recovery="Increase budget or use minimal view",
                        request_id=r["id"],
                    )
                break
            i += 1
        out["next_cursor"] = token + ":" + str(i) if i < len(rows) else None
        out["page_end"] = i
        if not rows:
            c = snap["counts"]
            out["empty_reason"] = (
                "no_traffic"
                if not c["captured"]
                else "scope_exclusion"
                if c["pre_scope"]
                and c["pre_scope"] == c["scope_excluded"] + c["unknown_scope"]
                else "no_filter_matches"
            )
            if out["empty_reason"] == "scope_exclusion":
                out["recovery"] = "Set scope_only=false to inspect excluded records"
        if size(out) > a.max_output_bytes:
            raise TrafficError("OUTPUT_BUDGET_TOO_SMALL")
        return out

    def evidence_envelope(self, r, a):
        return {
            "schema_version": 1,
            "id": r["id"],
            "revision": r["revision"],
            "capture_stage": r["capture_stage"],
            "timestamp": r.get("timestamp"),
            "service": r["service"],
            "mode": a.mode,
            "derived": a.mode == "readable",
            "projection": a.parts != ["full"],
            "selected_parts": a.parts,
            "messages": {},
        }

    def oversized(self, r, budget, parts):
        calls = [
            {
                "request_id": r["id"],
                "revision": r["revision"],
                "parts": [part],
                "mode": "readable",
            }
            for part in parts
        ]
        raise TrafficError(
            "PAYLOAD_TOO_LARGE",
            budget=budget,
            source_lengths={d: r[d].get("length") for d in ("request", "response")},
            # Only directions whose bytes are retained; a range call on the others would fail.
            raw_ranges={
                d: raw_args(r, d, max(1, (budget - 768) * 3 // 4))
                for d in ("request", "response")
                if r[d].get("state") == "available"
            },
            recovery=calls[0],
            single_part_calls=calls,
        )

    def burp_get(self, a):
        r = self.bridge.record(a.request_id, a.revision)
        parts = (
            ["request_headers", "request_body", "response_headers", "response_body"]
            if a.parts == ["full"]
            else a.parts
        )
        out = self.evidence_envelope(r, a)
        single_body = (
            a.mode == "readable" and len(parts) == 1 and parts[0].endswith("_body")
        )
        if a.mode == "raw":
            estimated = sum(
                ((r[d].get("length") or 0) + 2) // 3 * 4
                for d in ("request", "response")
            )
            if estimated > a.max_output_bytes:
                self.oversized(r, a.max_output_bytes, parts)
        for direction in ("request", "response"):
            selected = [p for p in parts if p.startswith(direction)]
            if not selected:
                continue
            m = r[direction]
            msg = {
                "state": m["state"],
                "length": m.get("length"),
                "sha256": m.get("sha256"),
                "fidelity": "exact_api_bytes"
                if m["state"] == "available"
                else "unavailable",
                "protocol": m.get("protocol"),
            }
            out["messages"][direction] = msg
            if direction == "request":
                msg.update(method=r.get("method"), target=r.get("path"))
            else:
                msg.update(status=r.get("status"))
            if a.mode == "raw":
                if m["state"] == "available":
                    data = self.bridge.read(r, direction, 0, m["length"])
                    if digest(data) != m["sha256"]:
                        raise TrafficError("EVIDENCE_MISMATCH")
                    msg["base64"] = base64.b64encode(data).decode("ascii")
                continue
            if direction + "_headers" in selected:
                hs = m.get("headers")
                msg["headers"] = (
                    None
                    if hs is None
                    else [
                        pair
                        for pair in hs
                        if a.headers is None
                        or pair[0].lower() in [h.lower() for h in a.headers]
                    ]
                )
                if a.headers:
                    present = {k.lower() for k, v in hs or []}
                    msg["missing_headers"] = [
                        h for h in a.headers if h.lower() not in present
                    ]
            if direction + "_body" in selected:
                body = readable(self.bridge, r, direction)
                msg["body"] = body
                if body["state"] != "text":
                    body.update(
                        start_offset=None,
                        end_offset=None,
                        next_offset=None,
                        complete_body=False,
                        truncated=None,
                    )
                else:
                    text = body.pop("text")
                    total = len(text)
                    if a.offset > total:
                        raise TrafficError("INVALID_ARGUMENT")
                    start = a.offset if single_body else 0

                    def set_slice(end):
                        body.update(
                            text=text[start:end],
                            start_offset=start,
                            end_offset=end,
                            truncated=end < total,
                            next_offset=end if end < total else None,
                            complete_body=start == 0 and end == total,
                        )

                    set_slice(total)
                    if single_body and size(out) > a.max_output_bytes:
                        lo, hi = start, total
                        while lo < hi:
                            mid = (lo + hi + 1) // 2
                            set_slice(mid)
                            if size(out) <= a.max_output_bytes:
                                lo = mid
                            else:
                                hi = mid - 1
                        set_slice(lo)
                        if size(out) > a.max_output_bytes or (
                            lo == start and start < total
                        ):
                            raise TrafficError("OUTPUT_BUDGET_TOO_SMALL")
        if size(out) > a.max_output_bytes:
            self.oversized(r, a.max_output_bytes, parts)
        return out

    def burp_get_raw_range(self, a):
        r = self.bridge.record(a.request_id, a.revision)
        m = r[a.direction]
        if m["state"] != "available":
            raise TrafficError("RAW_BYTES_UNAVAILABLE")
        total = m["length"]
        if a.offset > total:
            raise TrafficError("INVALID_ARGUMENT")
        end = min(total, a.offset + a.length)
        if (end - a.offset + 2) // 3 * 4 > a.max_output_bytes - 512:
            raise TrafficError(
                "PAYLOAD_TOO_LARGE",
                total_length=total,
                budget=a.max_output_bytes,
                retry={
                    **a.model_dump(),
                    "length": max(1, (a.max_output_bytes - 768) * 3 // 4),
                },
            )
        data = self.bridge.read(r, a.direction, a.offset, end - a.offset)
        out = {
            "schema_version": 1,
            "id": r["id"],
            "revision": r["revision"],
            "direction": a.direction,
            "start": a.offset,
            "end": end,
            "byte_count": len(data),
            "total_length": total,
            "sha256": m["sha256"],
            "chunk_sha256": digest(data),
            "base64": base64.b64encode(data).decode("ascii"),
            "complete": a.offset == 0 and end == total,
        }
        if size(out) > a.max_output_bytes:
            raise TrafficError("OUTPUT_BUDGET_TOO_SMALL")
        return out
