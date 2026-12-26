import hashlib
import random
import sqlite3
import struct

import pytest

from mitmproxy.io import sqlite_fragments as f


@pytest.fixture
def db():
    db = sqlite3.connect(":memory:", isolation_level=None)
    try:
        f.validate(db)
        db.execute(f.SCHEMA)
        f.validate(db)
        db.execute("BEGIN")
        yield db
    finally:
        db.close()


def test_pack_counts(db):
    db.execute("CREATE TABLE flows(payload_version, payload)")
    w = f.Writer(db)
    for _ in range(2):
        db.execute("INSERT INTO flows VALUES(4,?)", (w.add([bytes(65536)]),))
    w.finish()
    f.verify_refs(db)
    db.execute("UPDATE flow_fragment_packs SET refs=1")
    with pytest.raises(ValueError, match="reference count"):
        f.verify_refs(db)
    db.execute("DELETE FROM flows")
    with pytest.raises(ValueError, match="reference count"):
        f.verify_refs(db)
    db.execute("INSERT INTO flows VALUES(4,?)", (w.add([b"abc"]),))
    w.finish()
    db.execute("DELETE FROM flow_fragment_packs")
    with pytest.raises(ValueError, match="Missing"):
        f.verify_refs(db)


def test_schema(db):
    db.execute("DROP TABLE flow_fragment_packs")
    db.execute("CREATE TABLE flow_fragment_packs (pack_id INTEGER)")
    with pytest.raises(ValueError):
        f.validate(db)


def test_boundaries(db):
    marker = bytes(map(int, "1011000100110"))
    first = bytes(2048 - len(marker)) + marker
    raw = first * 2 + bytes(32769)
    assert list(f._cdc(bytes([b]) for b in raw)) == [first, first, bytes(32768), b"\0"]
    w = f.Writer(db)
    a = w.add([raw])
    assert w.add([raw[:2046], b"", raw[2046:]]) == a
    w.finish()
    assert db.execute("SELECT raw_length,refs FROM flow_fragment_packs").fetchall() == [
        (34817, 2)
    ]
    assert b"".join(f.Reader(db).iter_raw(a, len(raw))) == raw
    db.execute("SAVEPOINT deletion")
    f.release(db, a)
    assert db.execute("SELECT refs FROM flow_fragment_packs").fetchone() == (1,)
    f.release(db, a)
    assert not db.execute("SELECT * FROM flow_fragment_packs").fetchall()
    with pytest.raises(ValueError):
        f.release(db, a)
    db.execute("ROLLBACK TO deletion")
    assert db.execute("SELECT refs FROM flow_fragment_packs").fetchone() == (2,)
    db.rollback()
    assert not db.execute("SELECT * FROM flow_fragment_packs").fetchall()


def test_multiple_packs(db, monkeypatch):
    raw = random.Random(42).randbytes(5 * 1024**2)
    w = f.Writer(db)
    recipe = w.add(raw[i : i + 4093] for i in range(0, len(raw), 4093))
    assert w.add([raw]) == recipe
    w.finish()
    rows = db.execute(
        "SELECT raw_length,payload,refs FROM flow_fragment_packs"
    ).fetchall()
    assert len(rows) == 2
    assert all(n <= 4194304 and data[4] & 4 and refs == 2 for n, data, refs in rows)
    assert f.zstd.decompress(recipe) == hashlib.sha256(raw).digest() + struct.pack(
        "<qIIqII", 1, 0, rows[0][0], 2, 0, rows[1][0]
    )
    monkeypatch.setattr(f, "_CACHE_SIZE", 1)
    chunks = list(f.Reader(db).iter_raw(recipe, len(raw), 12345))
    assert max(map(len, chunks)) == 12345
    assert b"".join(chunks) == raw


def test_region(db, monkeypatch):
    monkeypatch.setattr(f, "_REGION", 65536)
    w = f.Writer(db)
    recipe = w.add([bytes(131072)])
    w.finish()
    assert db.execute("SELECT sum(raw_length) FROM flow_fragment_packs").fetchone() == (
        65536,
    )
    assert b"".join(f.Reader(db).iter_raw(recipe, 131072)) == bytes(131072)


def test_empty(db):
    w = f.Writer(db)
    recipe = w.add([])
    w.finish()
    assert not list(f.Reader(db).iter_raw(recipe, 0))
    f.release(db, recipe)


def test_recipe_limit(db, monkeypatch):
    monkeypatch.setattr(f, "_MAX_RECIPE", 48)
    with pytest.raises(ValueError, match="too large"):
        f.Writer(db).add([bytes(65536)])


def test_corrupt(db):
    w = f.Writer(db)
    recipe = w.add([b"abc"])
    w.finish()
    for bad in (
        recipe[:-1],
        recipe + b"!",
        b"junk",
        f._compress(b"bad", 9),
        f._compress(bytes(48), 9),
        f._compress(bytes(32) + struct.pack("<qII", 1, 2, 3), 9),
    ):
        with pytest.raises(ValueError):
            list(f.Reader(db).iter_raw(bad, 3))
    for length, size in [(2, 1), (4, 1), (-1, 1), (3, 0)]:
        with pytest.raises(ValueError):
            list(f.Reader(db).iter_raw(recipe, length, size))
    damaged = bytearray(f._compress(b"abc", 9))
    damaged[-1] ^= 1
    for payload in (
        bytes(damaged),
        f._compress(b"ab", 9),
        f._compress(b"abd", 9),
        f._compress(b"abcd", 9),
        b"xxxxx",
    ):
        db.execute("UPDATE flow_fragment_packs SET payload=?", (payload,))
        with pytest.raises(ValueError):
            list(f.Reader(db).iter_raw(recipe, 3))
    db.execute("DELETE FROM flow_fragment_packs")
    with pytest.raises(ValueError):
        list(f.Reader(db).iter_raw(recipe, 3))
