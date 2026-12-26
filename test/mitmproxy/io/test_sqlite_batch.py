import sqlite3
from contextlib import closing

import pytest

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_batch
from mitmproxy.io import sqlite_fragments


@pytest.fixture
def databases():
    with (
        closing(sqlite3.connect(":memory:")) as src,
        closing(sqlite3.connect("")) as batch,
    ):
        for schema in (sqlite._SCHEMA, sqlite._BLOCKS, sqlite._CHUNKS):
            src.execute(schema)
        yield src, batch


def add(src, seq, length=1, version=1, payload=b"inline"):
    src.execute(
        "INSERT INTO flows (sequence,flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) "
        "VALUES (?,?,42,'http',?,'zstd',?,?)",
        (seq, str(seq), version, length, payload),
    )


class Progress(list):
    read = list.append


def test_capture(databases):
    src, batch = databases
    add(src, 7)
    add(src, 4, 1, 3, sqlite._BLOCK_REF.pack(9, 1, b"digest"))
    add(src, 0, 2, 2, b"")
    add(src, -2, 1, 3, sqlite._BLOCK_REF.pack(9, 0, b"digest"))
    add(src, -(2**63))
    src.executemany(
        "INSERT INTO flow_payload_chunks VALUES (?,?,1,?)",
        [(0, 1, b"b"), (0, 0, b"a")],
    )
    src.executemany(
        "INSERT INTO flow_payload_blocks VALUES (?,2,?)",
        [(9, b"frame"), (10, b"unused")],
    )
    statements = []
    src.set_trace_callback(statements.append)

    class CheckProgress(Progress):
        def read(self, sequence):
            super().read(sequence)
            assert list(
                batch.execute("SELECT sequence FROM flows ORDER BY sequence")
            ) == [(s,) for s in self]
            if sequence == -2:
                assert list(batch.execute("SELECT * FROM flow_payload_blocks")) == [
                    (9, 2, b"frame")
                ]
            if sequence == 0:
                assert list(
                    batch.execute("SELECT * FROM flow_payload_chunks ORDER BY ordinal")
                ) == [(0, 0, 1, b"a"), (0, 1, 1, b"b")]

    progress = CheckProgress()
    assert sqlite_batch.capture(src, batch, None, 4, 64, progress) == {
        -(2**63),
        -2,
        0,
        4,
    }
    assert progress == [-(2**63), -2, 0, 4]
    assert src.in_transaction
    assert (
        sum(
            "flow_payload_blocks" in s and "length(payload)" not in s
            for s in statements
        )
        == 1
    )
    assert list(batch.execute("SELECT * FROM flows ORDER BY sequence")) == list(
        src.execute("SELECT * FROM flows WHERE sequence<=4 ORDER BY sequence")
    )


def test_selected(databases, monkeypatch):
    src, batch = databases
    monkeypatch.setattr(sqlite_batch, "_MIB", 1)
    add(src, 2, 300)
    add(src, 3)
    add(src, 5)
    progress = Progress()
    assert sqlite_batch.capture_selected(src, batch, [1, 2, 4, 5], 32, progress) == {
        1,
        2,
        4,
    }
    assert progress == [1, 2, 4]
    assert list(batch.execute("SELECT sequence FROM flows")) == [(2,)]


def test_page(databases):
    src, batch = databases
    for seq in range(2050):
        add(src, seq)
    progress = Progress()
    assert sqlite_batch.capture(src, batch, 0, 2049, 64, progress) == set(
        range(1, 2049)
    )
    assert progress == list(range(1, 2049))
    with closing(sqlite3.connect("")) as empty:
        assert sqlite_batch.capture(src, empty, 2049, 2049, 64, progress) == set()
        assert not list(empty.execute("SELECT * FROM flows"))
        assert len(progress) == 2048


@pytest.mark.parametrize(
    "size,first,expected", [(64, 255, {1, 2}), (256, 511, {1, 2}), (64, 257, {1})]
)
def test_raw_limit(databases, size, first, expected):
    src, batch = databases
    add(src, 1, first * 1024**2)
    add(src, 2, 1024**2)
    add(src, 3)
    progress = Progress()
    assert sqlite_batch.capture(src, batch, None, 3, size, progress) == expected
    assert progress == sorted(expected)


def test_frame_limit(databases, monkeypatch):
    src, batch = databases
    monkeypatch.setattr(sqlite_batch, "_MIB", 1)
    for i, length in enumerate([200, 56, 1], 1):
        src.execute(
            "INSERT INTO flow_payload_blocks VALUES (?,10,?)", (i, bytes(length))
        )
    for seq, block in enumerate([1, 2, 1, 3], 1):
        add(src, seq, 1, 3, sqlite._BLOCK_REF.pack(block, seq, b"digest"))
    progress = Progress()
    assert sqlite_batch.capture(src, batch, None, 4, 64, progress) == {1, 2, 3}
    assert progress == [1, 2, 3]
    assert list(
        batch.execute("SELECT block_id FROM flow_payload_blocks ORDER BY block_id")
    ) == [(1,), (2,)]


@pytest.mark.parametrize(
    "payload",
    [
        b"bad",
        sqlite._BLOCK_REF.pack(1, 0, b"missing"),
        sqlite._BLOCK_REF.pack(0, 0, b"digest"),
        sqlite._BLOCK_REF.pack(2**63, 0, b"digest"),
    ],
)
def test_invalid_block(databases, payload):
    src, batch = databases
    add(src, 1, 1, 3, payload)
    progress = Progress()
    with pytest.raises(sqlite.StorageError):
        sqlite_batch.capture(src, batch, None, 1, 64, progress)
    assert not progress
    assert src.in_transaction


def recipe(*ids):
    spans = b"".join(sqlite_fragments._SPAN.pack(i, 0, 1) for i in ids)
    return sqlite_fragments._compress(bytes(32) + spans, 1)


def test_fragment_frame_limit(databases, monkeypatch):
    src, batch = databases
    monkeypatch.setattr(sqlite_batch, "_MIB", 1)
    src.execute(sqlite_fragments.SCHEMA)
    packs = [(1, 12, b"a" * 40, 7), (2, 13, b"b" * 15, 3)]
    src.executemany(
        "INSERT INTO flow_fragment_packs VALUES (?,?,?,?)",
        packs + [(3, 5, b"c", 1), (4, 6, b"d", 1)],
    )
    src.execute("INSERT INTO flow_payload_blocks VALUES (1,10,?)", (bytes(200),))
    add(src, 1, 1, 3, sqlite._BLOCK_REF.pack(1, 0, b"digest"))
    add(src, 2, 3, 4, recipe(1, 2, 1))
    add(src, 3, 1, 4, recipe(2))
    add(src, 4, 2, 4, recipe(3, 4))
    statements = []
    src.set_trace_callback(statements.append)
    progress = Progress()
    assert sqlite_batch.capture(src, batch, None, 4, 64, progress) == {1, 2, 3}
    assert progress == [1, 2, 3]
    assert list(batch.execute("SELECT * FROM flows ORDER BY sequence")) == list(
        src.execute("SELECT * FROM flows WHERE sequence<4 ORDER BY sequence")
    )
    assert (
        list(batch.execute("SELECT * FROM flow_fragment_packs ORDER BY pack_id"))
        == packs
    )
    assert (
        sum(
            "flow_fragment_packs" in s and "length(payload)" not in s
            for s in statements
        )
        == 2
    )
    assert src.in_transaction and batch.in_transaction


def test_selected_oversized_fragments(databases, monkeypatch):
    src, batch = databases
    monkeypatch.setattr(sqlite_batch, "_MIB", 1)
    src.execute(sqlite_fragments.SCHEMA)
    src.execute("INSERT INTO flow_fragment_packs VALUES (1,1000,?,1)", (bytes(300),))
    add(src, 2, 1, 4, recipe(1))
    progress = Progress()
    assert sqlite_batch.capture_selected(src, batch, [1, 2], 64, progress) == {1, 2}
    assert progress == [1, 2]
    assert list(batch.execute("SELECT * FROM flow_fragment_packs")) == [
        (1, 1000, bytes(300), 1)
    ]


@pytest.mark.parametrize("payload", [b"bad", recipe(0), recipe(1)])
def test_invalid_fragments(databases, payload):
    src, batch = databases
    src.execute(sqlite_fragments.SCHEMA)
    add(src, 1, 1, 4, payload)
    progress = Progress()
    with pytest.raises(sqlite.StorageError):
        sqlite_batch.capture(src, batch, None, 1, 64, progress)
    assert not progress
    assert src.in_transaction
