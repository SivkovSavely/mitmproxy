"""Lossless compression benchmark splits. All offsets are half-open byte ranges."""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass

from mitmproxy.io import tnetstring


@dataclass(frozen=True)
class Body:
    start: int
    end: int
    side: str
    kind: str
    session: bytes | None


def _item(raw, pos, limit):
    colon = raw.index(b":", pos, min(limit, pos + 16))
    length = raw[pos:colon]
    if not length.isdigit():
        raise ValueError
    end = colon + 1 + int(length)
    if end >= limit:
        raise ValueError
    return colon + 1, end


def _fields(raw, start, end):
    fields = {}
    if raw[end : end + 1] == b"}":
        while start < end:
            a, b = _item(raw, start, end)
            c, d = _item(raw, b + 1, end)
            fields[raw[a:b]] = (c, d)
            start = d + 1
    return fields


def _headers(raw, fields):
    if b"headers" not in fields:
        return {}
    start, end = fields[b"headers"]
    # Decode just the small header list, never the body or nested flow state.
    payload = raw[start : end + 1]
    pairs = tnetstring.loads(str(end - start).encode() + b":" + payload)
    return {k.lower(): v for k, v in pairs}


_LLM_PATH = re.compile(
    rb"/(?:completions|responses|messages|embeddings|generateContent|streamGenerateContent)/?$|:(?:streamG|g)enerateContent$"
)
_LLM_KEY = re.compile(
    rb'"(?:messages|choices|output|candidates|tool_calls|usage|tools|system|instructions|input)"\s*:'
)


def inspect_flow(raw: bytes) -> list[Body]:
    """Walk only direct HTTP state fields, preserving wire order even for identical bodies."""
    try:
        root = _fields(raw, *_item(raw, 0, len(raw)))
        if b"type" in root and raw[slice(*root[b"type"])] != b"http":
            return []
        request = _fields(raw, *root.get(b"request", (0, 0)))
        headers = _headers(raw, request)
        session = headers.get(b"session-id") or headers.get(b"x-session-affinity")
        path = raw[slice(*request.get(b"path", (0, 0)))].partition(b"?")[0]
        llm = bool(_LLM_PATH.search(path))
        bodies = []
        for side, fields in [
            ("request", request),
            ("response", _fields(raw, *root.get(b"response", (0, 0)))),
        ]:
            start, end = fields.get(b"content", (0, 0))
            if start == end or raw[end : end + 1] != b",":
                continue
            if side == "response":
                headers = _headers(raw, fields)
            mime = headers.get(b"content-type", b"").lower().partition(b";")[0].strip()
            prefix = raw[start : min(end, start + 4096)].lstrip()
            if mime == b"text/event-stream" or prefix.startswith((b"data:", b"event:")):
                kind = "sse"
            elif mime.startswith(
                (b"image/", b"video/", b"audio/", b"font/")
            ) or mime in (
                b"text/css",
                b"application/javascript",
                b"text/javascript",
                b"application/octet-stream",
            ):
                kind = "asset"
            elif b"json" in mime or prefix.startswith((b"{", b"[")):
                llm = llm or bool(_LLM_KEY.search(raw, start, end))
                if path.rstrip(b"/").endswith(b"/embeddings"):
                    kind = "embedding-json"
                else:
                    kind = "llm-json" if llm else "json"
            else:
                kind = "other"
            bodies.append(Body(start, end, side, kind, session))
        return sorted(bodies, key=lambda body: body.start)
    except (ValueError, TypeError, IndexError, AttributeError, RecursionError):
        return []


def _category(key, value):
    if key == "instructions":
        return "system"
    if key in ("system", "tools"):
        return key
    if isinstance(value, dict):
        if value.get("role") in ("system", "developer"):
            return "system"
        content = value.get("content")
        if (
            value.get("role") in ("tool", "function")
            or value.get("type") in ("function_call_output", "tool_result")
            or (
                isinstance(content, list)
                and any(
                    isinstance(v, dict) and v.get("type") == "tool_result"
                    for v in content
                )
            )
        ):
            return "tool-result"
    return "message"


def _json_spans(data):
    # Validate before emitting anything. Latin-1 then gives one index per byte,
    # including for UTF-8 strings and duplicate keys. Only ASCII labels matter.
    if not isinstance(json.loads(data.decode()), dict):
        return
    text = data.decode("latin1")
    decode = json.JSONDecoder().raw_decode
    skip = re.compile(r"[ \t\r\n,:]*").match
    pos = skip(text, text.index("{") + 1).end()
    while text[pos] != "}":
        key, pos = decode(text, pos)
        pos = skip(text, pos).end()
        selected = key in ("messages", "input", "system", "instructions", "tools")
        if key == "input" and text[pos] == "[":
            # Responses items start with a string or object, unlike token arrays.
            selected = text[skip(text, pos + 1).end()] in ('"', "{")
        if selected and text[pos] == "[":
            pos = skip(text, pos + 1).end()
            while text[pos] != "]":
                value, end = decode(text, pos)
                yield pos, end, _category(key, value)
                pos = skip(text, end).end()
            pos += 1
        else:
            value, end = decode(text, pos)
            if selected:
                yield pos, end, _category(key, value)
            pos = end
        pos = skip(text, pos).end()


_DATA = re.compile(rb"(?:^|[\r\n])data: *([^\r\n]*)")
_TOKEN = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"|-?[0-9.eE+-]+|true|false|null')


def _sse_spans(data):
    for line in _DATA.finditer(data):
        payload = line[1]
        if not payload or payload == b"[DONE]":
            continue
        try:
            json.loads(payload)
        except (ValueError, RecursionError):
            yield *line.span(1), "sse-value"
            continue
        for token in _TOKEN.finditer(payload):
            if not payload.startswith(
                b":", re.compile(rb"\s*").match(payload, token.end()).end()
            ):
                yield (
                    line.start(1) + token.start(),
                    line.start(1) + token.end(),
                    "sse-value",
                )


def _split(data, kind, mode):
    if mode in ("json", "combined") and kind in ("json", "llm-json"):
        try:
            spans = list(_json_spans(data))
        except (ValueError, RecursionError):
            spans = []
        gap = "other"
    elif mode in ("sse", "combined") and kind == "sse":
        spans = _sse_spans(data)
        gap = "sse-structure"
    else:
        yield "body", data
        return
    pos = 0
    for start, end, category in spans:
        if pos < start:
            yield gap, data[pos:start]
        yield category, data[start:end]
        pos = end
    if pos < len(data):
        yield gap, data[pos:]


# Rolling base-2 polynomial hash modulo 2**k: shift in one parity bit
# per byte. Searching its k-bit suffix in C evaluates all windows at once.
_BITS = bytes(i.bit_count() & 1 for i in range(256))


def _cdc(data, target):
    width = target.bit_length() - 1
    pattern = bytes(int(bit) for bit in "1011000100110100"[:width])
    bits = data.translate(_BITS)
    start = 0
    while len(data) - start > target // 4:
        limit = min(start + 4 * target, len(data))
        hit = bits.find(pattern, start + target // 4 - width, limit)
        end = limit if hit < 0 else hit + width
        yield data[start:end]
        start = end
    if start < len(data):
        yield data[start:]


def parts(raw: bytes, bodies: list[Body], mode: str) -> Iterator[tuple[str, bytes]]:
    """Yield original slices. Metadata stays intact; CDC preserves each split's label."""
    targets = {f"cdc{k}": k * 1024 for k in (8, 16, 32, 64)}
    targets["combined"] = 32768
    if mode not in targets and mode not in ("body", "json", "sse"):
        raise ValueError(mode)
    target = targets.get(mode)
    pos = 0
    for body in bodies:
        if pos < body.start:
            yield "metadata", raw[pos : body.start]
        for category, data in _split(raw[body.start : body.end], body.kind, mode):
            if target and len(data) > target:
                for chunk in _cdc(data, target):
                    yield category, chunk
            elif data:
                yield category, data
        pos = body.end
    if pos < len(raw):
        yield "metadata", raw[pos:]
