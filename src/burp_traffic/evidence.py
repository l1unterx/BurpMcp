"""Bounded projections of immutable evidence. No model calls or network actions."""

import json
import re
import time

from .bridge import TrafficError
from .render import readable, size


class JsonIndex:
    """Index source spans without converting numbers or dropping duplicate keys.

    The index is complete or fails explicitly. Every array element is visited.
    Limits bound work on untrusted input; the original body remains retrievable.
    """

    number = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
    whitespace = re.compile(r"[ \t\r\n]*")

    def __init__(self, text):
        self.text, self.nodes, self.counts = text, [], {}
        self.deadline, self.path_size = time.monotonic() + 2, 0
        try:
            end = self.value(self.skip(0), "", 0)
            if self.skip(end) != len(text):
                raise ValueError()
        except (ValueError, IndexError, RecursionError, UnicodeError):
            raise TrafficError(
                "JSON_UNAVAILABLE",
                recovery="Use readable body or raw ranges; JSON is invalid or unsupported",
            ) from None

    def skip(self, pos):
        return self.whitespace.match(self.text, pos).end()

    def string(self, pos):
        if self.text[pos] != '"':
            raise ValueError()
        return json.decoder.scanstring(self.text, pos + 1, True)

    def value(self, pos, pointer, depth):
        self.path_size += len(pointer)
        if (
            depth > 96
            or len(self.nodes) >= 50000
            or self.path_size > 4 * 1024 * 1024
            or time.monotonic() > self.deadline
        ):
            raise TrafficError(
                "JSON_INDEX_LIMIT", recovery="Use literal search or readable/raw ranges"
            )
        occurrence = self.counts.get(pointer, 0)
        self.counts[pointer] = occurrence + 1
        node = {"pointer": pointer, "occurrence": occurrence, "start": pos}
        self.nodes.append(node)
        ch = self.text[pos]
        if ch in "{[":
            node["type"] = "object" if ch == "{" else "array"
            close = "}" if ch == "{" else "]"
            pos, count = self.skip(pos + 1), 0
            if self.text[pos] != close:
                while True:
                    if ch == "{":
                        key, pos = self.string(pos)
                        # Unpaired surrogate keys cannot be represented safely in UTF-8 output.
                        key.encode("utf-8")
                        pos = self.skip(pos)
                        if self.text[pos] != ":":
                            raise ValueError()
                        pos = self.skip(pos + 1)
                        key = key.replace("~", "~0").replace("/", "~1")
                    else:
                        key = str(count)
                    pos = self.skip(self.value(pos, pointer + "/" + key, depth + 1))
                    count += 1
                    if self.text[pos] == close:
                        break
                    if self.text[pos] != ",":
                        raise ValueError()
                    pos = self.skip(pos + 1)
            pos += 1
            node["children"] = count
        elif ch == '"':
            _, pos = self.string(pos)
            node["type"] = "string"
        else:
            match = self.number.match(self.text, pos)
            if match:
                pos, node["type"] = match.end(), "number"
            else:
                for literal, kind in (
                    ("true", "boolean"),
                    ("false", "boolean"),
                    ("null", "null"),
                ):
                    if self.text.startswith(literal, pos):
                        pos, node["type"] = pos + len(literal), kind
                        break
                else:
                    raise ValueError()
        node["end"] = pos
        return pos


def page_rows(out, rows, offset, limit, budget):
    if offset > len(rows):
        raise TrafficError("INVALID_ARGUMENT")
    out.update(items=[], total_items=len(rows), next_offset=None, complete=False)
    pos = offset
    while pos < len(rows) and len(out["items"]) < limit:
        out["items"].append(rows[pos])
        out["next_offset"] = pos + 1 if pos + 1 < len(rows) else None
        if size(out) > budget:
            out["items"].pop()
            break
        pos += 1
    out.update(
        next_offset=pos if pos < len(rows) else None,
        complete=offset == 0 and pos == len(rows),
    )
    if size(out) > budget or (not out["items"] and pos < len(rows)):
        raise TrafficError(
            "OUTPUT_BUDGET_TOO_SMALL", recovery="Increase max_output_bytes"
        )
    return out


def text_page(out, text, offset, budget):
    if offset > len(text):
        raise TrafficError("INVALID_ARGUMENT")

    def put(end):
        out.update(
            text=text[offset:end],
            offset=offset,
            view_length=len(text),
            next_offset=end if end < len(text) else None,
            complete=offset == 0 and end == len(text),
        )

    lo, hi = offset, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        put(mid)
        if size(out) <= budget:
            lo = mid
        else:
            hi = mid - 1
    put(lo)
    if size(out) > budget or (lo == offset and lo < len(text)):
        raise TrafficError(
            "OUTPUT_BUDGET_TOO_SMALL", recovery="Increase max_output_bytes"
        )
    return out


def extract(bridge, args):
    r = bridge.record(args.request_id, args.revision)
    body = readable(bridge, r, args.direction)
    out = {
        "schema_version": 1,
        "id": r["id"],
        "revision": r["revision"],
        "direction": args.direction,
        "selector": args.selector,
        "projection": True,
        "offset_units": "Unicode code points in decoded body",
        "message_sha256": r[args.direction].get("sha256"),
        "decoded_sha256": body.get("decoded_sha256"),
    }
    if body["state"] != "text":
        out.update(body=body, complete=False, next_offset=None)
        if size(out) > args.max_output_bytes:
            raise TrafficError("OUTPUT_BUDGET_TOO_SMALL")
        return out
    text = body["text"]
    if args.selector == "search":
        if args.offset > len(text):
            raise TrafficError("INVALID_ARGUMENT")
        out.update(
            items=[],
            next_offset=None,
            searched_from=args.offset,
            body_length=len(text),
            complete=False,
        )
        pos = args.offset
        while len(out["items"]) < args.limit:
            found = text.find(args.query, pos)
            if found < 0:
                pos = len(text)
                break
            start = max(0, found - args.context)
            end = min(len(text), found + len(args.query) + args.context)
            out["items"].append(
                {
                    "match_offset": found,
                    "start": start,
                    "end": end,
                    "text": text[start:end],
                }
            )
            out["next_offset"] = found + 1
            if size(out) > args.max_output_bytes:
                out["items"].pop()
                break
            # Advance by one to preserve overlapping matches.
            pos = found + 1
        more = text.find(args.query, pos) >= 0
        out.update(
            next_offset=pos if more else None, complete=args.offset == 0 and not more
        )
        if size(out) > args.max_output_bytes or (more and not out["items"]):
            raise TrafficError(
                "OUTPUT_BUDGET_TOO_SMALL",
                recovery="Reduce context or increase max_output_bytes",
            )
        return out
    index = JsonIndex(text)
    out["duplicate_pointer_count"] = sum(n > 1 for n in index.counts.values())
    if args.selector == "json_index":
        out["offset_units"] = (
            "JSON index rows in source order; start/end are decoded-body code points"
        )
        out["values_omitted"] = True
        return page_rows(
            out, index.nodes, args.offset, args.limit, args.max_output_bytes
        )
    if (args.pointer and not args.pointer.startswith("/")) or re.search(
        r"~(?![01])", args.pointer
    ):
        raise TrafficError("INVALID_JSON_POINTER")
    matches = [n for n in index.nodes if n["pointer"] == args.pointer]
    if not matches:
        raise TrafficError("JSON_POINTER_NOT_FOUND")
    if len(matches) > 1 and args.occurrence is None:
        raise TrafficError(
            "AMBIGUOUS_JSON_POINTER",
            occurrences=len(matches),
            recovery="Specify occurrence in source order; duplicate keys are preserved",
        )
    occurrence = args.occurrence or 0
    if occurrence >= len(matches):
        raise TrafficError("JSON_POINTER_NOT_FOUND")
    node = matches[occurrence]
    out.update(
        pointer=args.pointer,
        occurrence=occurrence,
        occurrences=len(matches),
        source_start=node["start"],
        source_end=node["end"],
        offset_units="Unicode code points in selected original JSON lexeme",
    )
    return text_page(
        out, text[node["start"] : node["end"]], args.offset, args.max_output_bytes
    )


def compare(bridge, args):
    a = bridge.record(args.a.request_id, args.a.revision)
    b = bridge.record(args.b.request_id, args.b.revision)
    left, right = a[args.direction], b[args.direction]
    available = (
        left.get("state") == right.get("state") == "available"
        and left.get("sha256") is not None
        and right.get("sha256") is not None
    )
    headers_known = left.get("headers") is not None and right.get("headers") is not None
    changes = []
    if headers_known:
        names = sorted({k.lower() for m in (left, right) for k, _ in m["headers"]})
        for name in names:
            values = [
                [v for k, v in m["headers"] if k.lower() == name] for m in (left, right)
            ]
            if values[0] != values[1]:
                changes.append({"header": name, "a": values[0], "b": values[1]})
    bodies = [readable(bridge, r, args.direction) for r in (a, b)]
    decoded = all(body["state"] == "text" for body in bodies)
    out = {
        "schema_version": 1,
        "a": args.a.model_dump(),
        "b": args.b.model_dump(),
        "direction": args.direction,
        "projection": True,
        "status": [a.get("status"), b.get("status")],
        "raw_equal": left.get("sha256") == right.get("sha256") if available else None,
        "message_sha256": [left.get("sha256"), right.get("sha256")],
        "headers_available": headers_known,
        "header_sequence_equal": left["headers"] == right["headers"]
        if headers_known
        else None,
        "decoded_body_equal": bodies[0]["text"] == bodies[1]["text"]
        if decoded
        else None,
        "decoded_body_lengths": [body.get("total_codepoints") for body in bodies],
        "body_states": [
            {
                k: v
                for k, v in body.items()
                if k in ("state", "reason", "raw", "decoded_sha256")
            }
            for body in bodies
        ],
        "body_values_omitted": True,
        "offset_units": "changed header rows",
    }
    return page_rows(out, changes, args.offset, args.limit, args.max_output_bytes)
