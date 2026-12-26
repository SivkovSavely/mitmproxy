import sqlite3
from contextlib import closing
from hashlib import sha256

import pytest

from mitmproxy.io.sqlite import zstd
from scripts import flow_packs


@pytest.fixture
def db(tmp_path):
    with closing(sqlite3.connect(tmp_path / "packs.db")) as connection:
        yield connection


def test_global_dedup_and_locality(db, tmp_path):
    writer = flow_packs.Writer(db, 4, 1)
    writer.add(8, iter([("sse", b"ab"), ("meta", b"x"), ("meta", b"ab")]))
    writer.add(2, [("sse", b"c"), ("sse", b"de"), ("meta", b"ab"), ("meta", b"\xff")])
    writer.add(0, [("empty", b"")])
    assert db.execute("SELECT count(*) FROM fragments").fetchone() == (5,)
    assert db.execute(
        "SELECT size FROM fragments WHERE digest=?", (sha256(b"ab").digest(),)
    ).fetchone() == (2,)
    writer.finish()
    assert db.in_transaction
    assert not db.execute(
        "SELECT name FROM sqlite_temp_master WHERE name='fragments'"
    ).fetchall()
    assert sorted(
        zstd.decompress(row[0]) for row in db.execute("SELECT data FROM packs")
    ) == [b"abc", b"de", b"x\xff"]
    db.commit()
    with closing(sqlite3.connect(tmp_path / "packs.db")) as reopened:
        reader = flow_packs.Reader(reopened, 0)
        for seq, expected in [(2, b"cdeab\xff"), (0, b""), (8, b"abxab")]:
            assert sha256(reader.read(seq)).digest() == sha256(expected).digest()
        with pytest.raises(KeyError):
            reader.read(9)


def test_compact_sse(db):
    writer = flow_packs.Writer(db, 4096, 3)
    writer.add(1, (("sse", bytes([i])) for i in range(256)))
    writer.add(2, [("sse", b"a"), ("sse", b"z")] * 1000)
    writer.finish()
    assert db.execute("SELECT sum(length(recipe)) FROM flows").fetchone()[0] < 128
    reader = flow_packs.Reader(db, 256)
    assert reader.read(1) == bytes(range(256))
    assert reader.read(2) == b"az" * 1000


def test_lru(db):
    writer = flow_packs.Writer(db, 2, 1)
    for i, data in enumerate([b"aa", b"bb", b"cc", b"large"]):
        writer.add(i, [("body", data)])
    writer.finish()
    reader = flow_packs.Reader(db, 4)
    for i in [0, 1, 0, 2, 3]:
        reader.read(i)
    assert list(reader._cache.values()) == [b"aa", b"cc"]


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM packs",
        "UPDATE packs SET size=1",
        "UPDATE packs SET size=3",
        "UPDATE packs SET data=x'0000000000'",
        "UPDATE packs SET data=substr(data,1,length(data)-1)",
        "UPDATE flows SET size=3",
        "UPDATE flows SET recipe=x'ff'",
    ],
)
def test_corrupt(db, sql):
    writer = flow_packs.Writer(db, 4, 1)
    writer.add(1, [("meta", b"xy")])
    writer.finish()
    db.execute(sql)
    with pytest.raises(ValueError):
        flow_packs.Reader(db, 0).read(1)


def test_partial_span(db):
    writer = flow_packs.Writer(db, 4, 1)
    writer.add(1, [("meta", b"xy")])
    writer.finish()
    db.execute("UPDATE flows SET recipe=?", (zstd.compress(b"x"),))
    with pytest.raises(ValueError, match="recipe length"):
        flow_packs.Reader(db, 0).read(1)


def test_invalid_range(db):
    writer = flow_packs.Writer(db, 4, 1)
    writer.add(1, [("meta", b"xy")])
    writer.finish()
    db.execute("UPDATE packs SET data=?, size=1", (zstd.compress(b"x"),))
    with pytest.raises(ValueError, match="range"):
        flow_packs.Reader(db, 0).read(1)


def test_index_length(db):
    writer = flow_packs.Writer(db, 4, 1)
    writer.add(1, [("meta", b"xy")])
    db.execute("UPDATE fragments SET size=1")
    with pytest.raises(ValueError, match="fragment"):
        writer.add(2, [("sse", b"xy")])


def test_limits(db):
    with pytest.raises(ValueError):
        flow_packs.Writer(db, 0, 1)
    with pytest.raises(ValueError):
        flow_packs.Reader(db, -1)
