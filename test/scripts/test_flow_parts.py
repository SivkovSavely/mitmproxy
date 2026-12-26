import random

import pytest

from mitmproxy.io import tnetstring
from scripts import flow_parts as fp


def split(raw, mode, kind=None):
    bodies = (
        fp.inspect_flow(raw)
        if not kind
        else [fp.Body(0, len(raw), "request", kind, None)]
    )
    result = list(fp.parts(raw, bodies, mode))
    assert all(fragment for _, fragment in result)
    assert b"".join(fragment for _, fragment in result) == raw
    return result


@pytest.mark.parametrize(
    "key", [b"messages", b"tools", b"system", b"input", b"instructions"]
)
def test_late_llm_key_on_unknown_path(key):
    data = b'{"padding":"' + b"x" * 4096 + b'","' + key + b'":[]}'
    raw = tnetstring.dumps(dict(request=dict(path=b"/unknown", content=data)))
    (body,) = fp.inspect_flow(raw)
    assert body.kind == "llm-json"


def test_embedding_documents_are_not_messages():
    raw = tnetstring.dumps(
        dict(
            request=dict(
                path=b"/v1/embeddings?x=1", content=b'{"input":["shared","a"]}'
            )
        )
    )
    assert fp.inspect_flow(raw)[0].kind == "embedding-json"
    assert "message" not in dict(split(raw, "combined"))


def test_offsets():
    value = b'{"model":"test","messages":[]}'
    raw = tnetstring.dumps(
        dict(
            type="http",
            request=dict(
                headers=[(b"X-Session-Affinity", b"b"), (b"Session-ID", b"a")],
                content=value,
            ),
            response=dict(content=value),
            extra=value,  # tnetstring prepends dict fields, so this is first.
        )
    )
    first = raw.index(value, raw.index(value) + 1)
    last = raw.rindex(value)
    assert fp.inspect_flow(raw) == [
        fp.Body(first, first + len(value), "response", "llm-json", b"a"),
        fp.Body(last, last + len(value), "request", "llm-json", b"a"),
    ]
    assert split(raw, "body") == [
        ("metadata", raw[:first]),
        ("body", value),
        ("metadata", raw[first + len(value) : last]),
        ("body", value),
        ("metadata", raw[last + len(value) :]),
    ]


@pytest.mark.parametrize(
    "path,mime,data,kind",
    [
        (b"/v1/responses?stream=false", b"application/json", b"{}", "llm-json"),
        (b"/", b"application/problem+json", b"[]", "json"),
        (b"/", b"image/png", b"\xff", "asset"),
        (b"/", b"text/plain", b"hello", "other"),
        (b"/", b"Text/Event-Stream; charset=utf-8", b"data:x", "sse"),
        (b"/", b"", b'{"choices":[]}', "llm-json"),
    ],
)
def test_response(path, mime, data, kind):
    raw = tnetstring.dumps(
        {
            b"request": dict(
                path=path, headers=[(b"x-session-affinity", b"id")], content=None
            ),
            "response": dict(headers=[(b"Content-Type", mime)], content=data),
        }
    )
    (body,) = fp.inspect_flow(raw)
    assert (body.kind, body.session, raw[body.start : body.end]) == (kind, b"id", data)


@pytest.mark.parametrize(
    "raw",
    [
        b"garbage",
        b"bad:}",
        b"9:bad}",
        tnetstring.dumps(None),
        tnetstring.dumps(dict(type="tcp", request=dict(content=b"x"))),
        tnetstring.dumps(dict(response=None)),
    ],
)
def test_unknown(raw):
    assert fp.inspect_flow(raw) == []
    assert split(raw, "combined") == [("metadata", raw)]


@pytest.mark.parametrize("mode", ["json", "combined"])
def test_json(mode):
    data = (
        b' {"extra":{"input":[1]},"instructions":"init","system":"\xc3\xa9", "tools":[{}, {"a":2}],'
        b'"messages":[{"role":"system"}, "a]\\"",{"role":"tool"}],'
        b'"input":[{"type":"function_call_output"},{"content":[{"type":"tool_result"}]}],"input":"hi"} '
    )
    assert [(k, v) for k, v in split(data, mode, "llm-json") if k != "other"] == [
        ("system", b'"init"'),
        ("system", b'"\xc3\xa9"'),
        ("tools", b"{}"),
        ("tools", b'{"a":2}'),
        ("system", b'{"role":"system"}'),
        ("message", b'"a]\\""'),
        ("tool-result", b'{"role":"tool"}'),
        ("tool-result", b'{"type":"function_call_output"}'),
        ("tool-result", b'{"content":[{"type":"tool_result"}]}'),
        ("message", b'"hi"'),
    ]


@pytest.mark.parametrize(
    "data",
    [b'{"messages":[1]}junk', b"\xff", b'{"input":[', b"[]", b"{}", b'{"input":[]}'],
)
def test_fallback(data):
    assert split(data, "json", "json") == [("other", data)]


@pytest.mark.parametrize("tokens", [b"[1, 2, -3.5]", b"[[1,2], [3,4]]"])
def test_embedding_input_is_not_split(tokens):
    data = b'{"input": ' + tokens + b"}"
    assert split(data, "json", "llm-json") == [("other", data)]


def test_sse_standalone_cr():
    data = b'event: delta\rdata: {"text":"hi"}\r\rdata: plain\rdata: [DONE]\r'
    assert [v for k, v in split(data, "sse", "sse") if k == "sse-value"] == [
        b'"hi"',
        b"plain",
    ]


@pytest.mark.parametrize("mode", ["sse", "combined"])
def test_sse(mode):
    data = b'event: delta\r\ndata: {"delta":{"text":"hi\\""},"index":1}\r\n\r\ndata: plain\n\ndata: [DONE]\n\n'
    assert split(data, mode, "sse") == [
        ("sse-structure", b'event: delta\r\ndata: {"delta":{"text":'),
        ("sse-value", b'"hi\\""'),
        ("sse-structure", b'},"index":'),
        ("sse-value", b"1"),
        ("sse-structure", b"}\r\n\r\ndata: "),
        ("sse-value", b"plain"),
        ("sse-structure", b"\n\ndata: [DONE]\n\n"),
    ]


@pytest.mark.parametrize("size", [8, 16, 32, 64])
def test_cdc(size):
    data = random.Random(42).randbytes(2**21)
    chunks = split(data, f"cdc{size}", "asset")
    assert size * 600 < len(data) / len(chunks) < size * 1600
    assert set(chunks) == set(chunks) & set(
        split(b"x" + data, f"cdc{size}", "asset")
    ) | {chunks[0]}


def test_combined_large():
    data = b'{"input":"' + b"x" * 300000 + b'"}'
    assert sum(k == "message" for k, _ in split(data, "combined", "json")) >= 3
    with pytest.raises(ValueError):
        split(data, "unknown", "json")
