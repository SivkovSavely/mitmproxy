import hashlib
import os
import sqlite3
import struct
from contextlib import closing

import pytest

from mitmproxy.io import sqlite_blocks as blocks
from mitmproxy.io import tnetstring


def test_roundtrip_rejects_trailing_data(monkeypatch):
    monkeypatch.setattr(blocks.zstd, "decompress", lambda *a, **kw: b"abc")
    with pytest.raises(ValueError, match="roundtrip"):
        list(blocks.pack([(1, b"a"), (2, b"b")], 32, ()))


def raw(host="a", headers=(), path=b"/", timestamp=0):
    return tnetstring.dumps(
        {
            "request": dict(
                host=host,
                headers=list(headers),
                path=path,
                scheme=b"https",
                port=443,
                timestamp_start=timestamp,
            )
        }
    )


@pytest.mark.parametrize("key", ["", "path", "header:", "header:a:b", "header:x y"])
def test_invalid_key(key):
    with pytest.raises(ValueError):
        blocks.validate_keys([key])


def test_deeply_nested_group():
    data = b"0:~"
    for _ in range(1500):
        data = str(len(data)).encode() + b":" + data + b"]"
    assert blocks._group(data, ("host",)) is None


def test_invalid_size():
    with pytest.raises(ValueError):
        list(blocks.pack([], 16, ()))


@pytest.mark.parametrize("level", [0, 20, True, 3.5])
def test_invalid_level(level):
    with pytest.raises(ValueError, match="level"):
        list(blocks.pack([], 32, level=level))


def test_offline_options():
    assert blocks.BLOCK_SIZES == (32, 64, 128, 256, 512, 1024)
    rows = [(i, raw(path=str(i).encode())) for i in range(100)]
    frames = [next(blocks.pack(rows, 1024, level=n))[0] for n in (1, 3, 19)]
    assert frames[1] == next(blocks.pack(rows, 1024))[0]
    assert frames[0] != frames[2]


@pytest.mark.skipif(
    not os.getenv("MITM_LARGE_BLOCK_TESTS"), reason="requires several GiB RAM"
)
@pytest.mark.parametrize("size", [256, 512, 1024])
def test_large_frame_rollover(size):
    data = b"x" * (16 * 1024**2)
    rows = list(enumerate([data] * (size // 16 + 1)))
    full, tail = blocks.pack(rows, size, ())
    assert full[1] == rows[:-1]
    assert (
        len(blocks.zstd.decompress(full[0], options=blocks.BLOCK_DECODE_OPTIONS))
        == size * 1024**2
    )
    assert tail == (None, rows[-1:])


def test_blob_fallback(monkeypatch):
    rows = [(i, raw()) for i in range(3)]
    monkeypatch.setattr(blocks, "_MAX_BLOB", 10, raising=False)
    assert list(blocks.pack(rows, 32)) == [(None, [row]) for row in rows]


@pytest.mark.parametrize("size", [32, 64, 128, 256, 512, 1024])
def test_default_groups_share_checked_frame(size):
    assert blocks.DEFAULT_KEYS == (
        "header:session-id",
        "header:x-session-affinity",
        "host",
    )
    session = (b"Session-ID", b"abc")
    affinity = (b"X-Session-Affinity", b"other")
    rows = list(
        enumerate(
            [
                raw(headers=[affinity, session]),
                raw(headers=[affinity]),
                raw(),
                raw("b", [session]),
                raw("c", [affinity]),
                raw("A"),
            ]
        )
    )
    ((frame, members),) = blocks.pack(iter(rows), size, blocks.DEFAULT_KEYS)
    assert members == [rows[i] for i in [0, 3, 1, 4, 2, 5]]
    assert frame[4] & 4
    assert blocks.zstd.decompress(frame) == b"".join(data for _, data in members)


@pytest.mark.parametrize(
    "key,other",
    [
        ("url", raw(path=b"/x")),
        ("date", raw(timestamp=86400)),
        ("header:X-Test", raw(headers=[(b"x-test", b"value")])),
    ],
)
def test_key(key, other):
    rows = list(enumerate([raw(), other, raw(timestamp=86399)]))
    ((_, members),) = blocks.pack(rows, 32, [key])
    assert members == [rows[1], rows[0], rows[2]]


def test_sequential_and_singleton():
    rows = [(i, tnetstring.dumps({})) for i in range(3)]
    assert list(blocks.pack([], 32, ())) == []
    assert list(blocks.pack(rows[:1], 32, blocks.DEFAULT_KEYS)) == [(None, rows[:1])]
    assert next(blocks.pack(rows, 32, blocks.DEFAULT_KEYS))[1] == rows


def test_malformed_flow_falls_back_to_ungrouped():
    malformed = b"not a tnetstring"
    valid = raw()
    ((_, members),) = blocks.pack([(1, malformed), (2, valid)], 32, ["host"])
    assert members == [(1, malformed), (2, valid)]


@pytest.mark.parametrize(
    "key,malformed",
    [
        ("header:x-test", raw(headers=[(b"x-test", [b"value"])])),
        ("url", raw(path=[b"/path"])),
    ],
)
def test_unhashable_group_falls_back_to_ungrouped(key, malformed):
    rows = [(1, malformed), (2, raw())]
    ((_, members),) = blocks.pack(rows, 32, [key])
    assert members == rows


def test_lru(monkeypatch):
    monkeypatch.setattr(blocks, "_BUFFER_BYTES", 4 * 1024**2)
    monkeypatch.setattr(blocks, "_MIB", 65536)
    rows = [(i, raw(host, path=b"/" * 800000)) for i, host in enumerate("abadcefg")]
    chunks = blocks.pack(iter(rows), 32, ["host"])
    assert next(chunks)[1] == [rows[1], rows[0]]
    assert sorted(row for _, members in chunks for row in members) == rows[2:]


def test_full_block_without_read_ahead(monkeypatch):
    data = tnetstring.dumps({"content": b"x" * 32744})
    monkeypatch.setattr(blocks, "_MIB", len(data))

    resumed = False

    def rows():
        yield from enumerate([data] * 32)
        assert resumed, "read past the full block"
        yield 32, data

    chunks = blocks.pack(rows(), 32, ())
    assert len(next(chunks)[1]) == 32
    resumed = True
    assert list(chunks) == [(None, [(32, data)])]


def test_block_limit():
    data = tnetstring.dumps({"content": b"x" * (11 * 1024**2)})
    rows = [(i, data) for i in range(3)]
    first, last = blocks.pack(rows, 32, ())
    assert first[1] == rows[:2]
    assert last == (None, rows[2:])


def test_roundtrip_failure(monkeypatch):
    monkeypatch.setattr(blocks.zstd, "decompress", lambda frame, **kw: b"wrong")
    with pytest.raises(ValueError, match="roundtrip"):
        next(blocks.pack([(1, raw()), (2, raw())], 32, ()))


def test_store_block():
    rows = [(9, raw()), (3, raw("other"))]
    frame, members = next(blocks.pack(rows, 32, ()))
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(
            "CREATE TABLE flow_payload_blocks(block_id INTEGER PRIMARY KEY AUTOINCREMENT, raw_length INTEGER NOT NULL, payload BLOB NOT NULL)"
        )
        db.execute("INSERT INTO flow_payload_blocks VALUES (41, 0, x'')")
        refs = blocks.store_block(db, frame, members)
        assert db.execute(
            "SELECT * FROM flow_payload_blocks WHERE block_id=42"
        ).fetchone() == (42, len(raw()) + len(raw("other")), frame)
        assert refs == {
            9: struct.pack(">QQ32s", 42, 0, hashlib.sha256(raw()).digest()),
            3: struct.pack(
                ">QQ32s", 42, len(raw()), hashlib.sha256(raw("other")).digest()
            ),
        }
        db.rollback()
        assert not db.execute("SELECT * FROM flow_payload_blocks").fetchall()
