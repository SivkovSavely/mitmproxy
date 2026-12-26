import random
import sqlite3
import time
from concurrent.futures import Future

import pytest

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_compactor as c

_RAW = random.Random(0).randbytes(512)


@pytest.fixture
def store(tmp_path):
    with sqlite.SQLiteFlowStore(tmp_path / "flows.db") as store:
        for i in range(5):
            store.db.execute(
                "INSERT INTO flows(flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES (?,?,'http',1,'zstd',?,?)",
                (
                    str(i),
                    time.time() if i == 4 else time.time() - 7200,
                    len(_RAW),
                    sqlite.zstd.compress(_RAW),
                ),
            )
        yield store


@pytest.fixture
def fragments(store):
    from mitmproxy.io import sqlite_fragments

    store.db.execute(sqlite_fragments.SCHEMA)
    return store


def test_fragment_shutdown_during_encoding(fragments, monkeypatch):
    from mitmproxy.io import sqlite_fragments

    worker = c.Compactor(fragments.path, (32, ()))
    add = sqlite_fragments.Writer.add

    def interrupt(writer, chunks):
        worker.close()
        return add(writer, chunks)

    monkeypatch.setattr(sqlite_fragments.Writer, "add", interrupt)
    assert not worker.compact()
    assert not fragments.db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()
    assert not fragments.db.execute(
        "SELECT 1 FROM flows WHERE payload_version=4"
    ).fetchone()


def test_fragment_windows(fragments, monkeypatch):
    from mitmproxy.io import sqlite_fragments

    db = fragments.db
    db.execute("INSERT INTO flow_fragment_packs VALUES (42,1,x'00',1)")
    db.execute("DELETE FROM flow_fragment_packs")
    monkeypatch.setattr(c, "_MIB", 32)
    worker = c.Compactor(fragments.path, (32, ("host",)))
    assert worker.compact()
    assert db.execute(
        "SELECT sequence FROM flows WHERE payload_version=4 ORDER BY sequence"
    ).fetchall() == [(1,), (2,)]
    assert not worker.compact()
    assert (
        db.execute("SELECT min(pack_id) FROM flow_fragment_packs").fetchone()[0] == 43
    )
    assert db.execute(
        "SELECT sequence FROM flows WHERE payload_version=1"
    ).fetchall() == [(5,)]

    reader = sqlite_fragments.Reader(db)
    recipes = db.execute(
        """SELECT payload FROM flows WHERE payload_version=4 AND codec='zstd-cdc'
           AND dictionary_id IS NULL AND raw_length=512 AND sequence<=4"""
    ).fetchall()
    assert [b"".join(reader.iter_raw(r, 512)) for (r,) in recipes] == [_RAW] * 4
    for (recipe,) in recipes:
        sqlite_fragments.release(db, recipe)
    assert not db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()


def test_fragment_new_flows(fragments):
    db = fragments.db
    db.execute(sqlite._BLOCKS)
    db.execute("UPDATE flows SET timestamp=?", (time.time(),))
    worker = c.Compactor(fragments.path, (64, ()))
    assert not worker.compact()
    db.executemany(
        """INSERT INTO flows(flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload)
           VALUES (?,1,'http',1,'zstd',?,?)""",
        [(key, len(_RAW), sqlite.zstd.compress(_RAW)) for key in ("a", "b")],
    )
    assert not worker.compact()
    assert db.execute(
        "SELECT sequence FROM flow_changes WHERE payload_version=4 ORDER BY sequence"
    ).fetchall() == [(6,), (7,)]
    assert not db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()


@pytest.mark.parametrize("race", ["payload", "highwater"])
def test_fragment_stale_window(fragments, monkeypatch, race):
    from mitmproxy.io import sqlite_fragments

    db = fragments.db
    db.execute(sqlite._BLOCKS)
    finish = sqlite_fragments.Writer.finish

    def concurrent_write(writer):
        finish(writer)
        if race == "payload":
            db.execute(
                "UPDATE flows SET payload=? WHERE sequence=3",
                (sqlite.zstd.compress(_RAW[::-1]),),
            )
        else:
            db.execute("INSERT INTO flow_fragment_packs VALUES (9,1,x'00',1)")
            db.execute("DELETE FROM flow_fragment_packs WHERE pack_id=9")

    monkeypatch.setattr(sqlite_fragments.Writer, "finish", concurrent_write)
    c.Compactor(fragments.path, (64, ("host",))).compact()
    if race == "payload":
        assert db.execute("SELECT payload FROM flows WHERE sequence=3").fetchone() == (
            sqlite.zstd.compress(_RAW[::-1]),
        )
    else:
        assert db.execute(
            "SELECT seq FROM sqlite_sequence WHERE name='flow_fragment_packs'"
        ).fetchone() == (9,)
    assert not db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()
    assert not db.execute("SELECT 1 FROM flows WHERE payload_version!=1").fetchone()


def test_fragment_unprofitable(fragments):
    db = fragments.db
    db.execute("DELETE FROM flows WHERE sequence>1")
    c.Compactor(fragments.path, (64, ())).compact()
    assert not db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()
    assert db.execute("SELECT payload_version FROM flows").fetchone() == (1,)


def test_fragment_verify_before_publish(fragments, monkeypatch):
    from mitmproxy.io import sqlite_fragments

    original = sqlite_fragments.Writer.add
    monkeypatch.setattr(
        sqlite_fragments.Writer,
        "add",
        lambda self, chunks: original(self, [b"x" * len(_RAW)]),
    )
    with pytest.raises(ValueError, match="roundtrip"):
        c.Compactor(fragments.path, (64, ())).compact()
    assert not fragments.db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()


def test_fragment_rollback(fragments):
    db = fragments.db
    db.execute(
        "CREATE TRIGGER fail BEFORE UPDATE ON flows WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT,'full'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="full"):
        c.Compactor(fragments.path, (64, ())).compact()
    assert not db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()
    assert not db.execute("SELECT 1 FROM flows WHERE payload_version!=1").fetchone()


def test_uppercase_blocks(store):
    store.db.execute(
        sqlite._BLOCKS.replace("flow_payload_blocks", "FLOW_PAYLOAD_BLOCKS")
    )
    c.Compactor(store.path, (64, ())).compact()
    assert store.db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()


def test_requires_blocks(store):
    worker = c.Compactor(store.path, (64, ("host",)))
    assert not worker.compact()
    assert not store.db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='flow_payload_blocks'"
    ).fetchone()


def test_bounded_progress_and_journal(store, monkeypatch):
    db = store.db
    db.execute("CREATE TABLE flow_payload_blocks(data BLOB)")
    db.execute("UPDATE flows SET payload=x'00' WHERE sequence=1")
    db.execute("UPDATE flows SET payload_version=2 WHERE sequence=2")
    monkeypatch.setattr(c, "_ROWS", 2)
    worker = c.Compactor(store.path, (32, ("host",)))

    def pack(rows, size, keys):
        assert (size, keys) == (32, ("host",))
        assert list(rows) == [(3, _RAW), (4, _RAW)]
        yield None, [(3, _RAW)]
        yield b"block", [(4, _RAW)]

    def save(conn, compressed, members):
        conn.execute("INSERT INTO flow_payload_blocks VALUES (?)", (compressed,))
        return {4: b"r" * 48}

    monkeypatch.setattr(c.sqlite_blocks, "pack", pack)
    monkeypatch.setattr(c.sqlite_blocks, "store_block", save)
    assert worker.compact()
    assert worker.compact()
    assert not worker.compact()
    assert db.execute(
        "SELECT payload_version FROM flows ORDER BY sequence"
    ).fetchall() == [(1,), (2,), (1,), (3,), (1,)]
    assert db.execute(
        "SELECT codec,dictionary_id,raw_length,payload FROM flows WHERE sequence=4"
    ).fetchone() == ("zstd-block", None, len(_RAW), b"r" * 48)
    assert db.execute(
        "SELECT sequence,payload_version FROM flow_changes ORDER BY revision DESC LIMIT 1"
    ).fetchone() == (4, 3)


def test_stale_block(store, monkeypatch):
    db = store.db
    db.execute("CREATE TABLE flow_payload_blocks(data BLOB)")

    def pack(rows, size, keys):
        members = list(rows)
        db.execute(
            "UPDATE flows SET payload=? WHERE sequence=3",
            (sqlite.zstd.compress(b"new"),),
        )
        yield b"stale", members

    monkeypatch.setattr(c.sqlite_blocks, "pack", pack)
    c.Compactor(store.path, (64, ("host",))).compact()
    assert not db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()
    assert not db.execute("SELECT 1 FROM flows WHERE payload_version!=1").fetchone()


def test_sparse_windows(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)
    db.execute("UPDATE flows SET raw_length=16777217 WHERE sequence IN (2,3)")
    monkeypatch.setattr(c, "_ROWS", 2)
    worker = c.Compactor(store.path, (64, ()))
    assert worker.compact()
    assert worker.compact()
    refs = db.execute("SELECT payload FROM flows WHERE payload_version=3").fetchall()
    assert [sqlite.read_block_flow(db, ref, len(_RAW)) for (ref,) in refs] == [
        _RAW,
        _RAW,
    ]


def test_sweep_includes_nonpositive_sequences(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)
    for sequence in (-2, 0):
        db.execute(
            "INSERT INTO flows(sequence,flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES (?,? ,?,'http',1,'zstd',?,?)",
            (
                sequence,
                f"nonpositive-{sequence}",
                time.time() - 7200,
                len(_RAW),
                sqlite.zstd.compress(_RAW),
            ),
        )
    monkeypatch.setattr(c, "_ROWS", 2)
    worker = c.Compactor(store.path, (64, ()))
    for _ in range(5):
        if not worker.compact():
            break
    assert db.execute(
        "SELECT sequence FROM flows WHERE payload_version=3 AND sequence<=0 ORDER BY sequence"
    ).fetchall() == [(-2,), (0,)]


def test_sweep_stops_at_captured_sequence(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_ROWS", 2)
    worker = c.Compactor(store.path, (64, ()))
    terminal = db.execute("SELECT max(sequence) FROM flows").fetchone()[0]
    for i in range(10):
        if not worker.compact():
            break
        db.execute(
            "INSERT INTO flows(flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES (?,1,'http',1,'zstd',?,?)",
            (f"late-{i}", len(_RAW), sqlite.zstd.compress(_RAW)),
        )
    else:
        pytest.fail("sweep did not terminate")
    assert worker._sweep_end is None
    assert db.execute("SELECT max(sequence) FROM flows").fetchone()[0] > terminal
    assert not db.execute(
        "SELECT 1 FROM flows WHERE sequence>(?) AND payload_version=3", (terminal,)
    ).fetchone()


def test_retry_busy_window(store, monkeypatch):
    store.db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_ROWS", 2)
    worker = c.Compactor(store.path, (64, ()))
    store.db.execute("BEGIN IMMEDIATE")
    try:
        assert worker.compact()
    finally:
        store.db.rollback()
    assert worker.compact()
    assert store.db.execute(
        "SELECT sequence FROM flows WHERE payload_version=3 ORDER BY sequence"
    ).fetchall() == [(1,), (2,)]


def test_operational_error(store):
    store.db.execute("CREATE TABLE flow_payload_blocks(wrong_column)")
    with pytest.raises(sqlite3.OperationalError):
        c.Compactor(store.path, (64, ())).compact()


def test_rollback(store):
    db = store.db
    db.execute(sqlite._BLOCKS)
    db.execute(
        "CREATE TRIGGER fail BEFORE UPDATE ON flows WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT,'full'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="full"):
        c.Compactor(store.path, (64, ())).compact()
    assert not db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()
    assert not db.execute("SELECT 1 FROM flows WHERE payload_version!=1").fetchone()
    assert not db.execute(
        "SELECT 1 FROM flow_changes WHERE payload_version=3"
    ).fetchone()


def test_periodic_retry_and_close(store, monkeypatch, caplog):
    store.db.execute(sqlite._BLOCKS)
    worker = c.Compactor(store.path, (64, ()))
    monkeypatch.setattr(c, "_INTERVAL", 0.01)
    monkeypatch.setattr(c, "_ROWS", 2)
    pack = c.sqlite_blocks.pack

    def interrupt(rows, size, keys):
        members = list(rows)
        if members[0][0] == 1:
            raise ValueError("bad group")
        worker.close()
        yield from pack(members, size, keys)

    monkeypatch.setattr(c.sqlite_blocks, "pack", interrupt)
    ready = Future()
    ready.set_result(None)
    worker.start(ready)
    try:
        worker.closed.result(timeout=3)
    finally:
        worker.close()
    assert "bad group" in caplog.text
    assert not store.db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()
    assert not worker.compact()


def test_stop_before_ready(store):
    worker = c.Compactor(store.path, (64, ()))
    worker.close()
    worker.start(Future())
    assert worker.closed.done()


def test_byte_budget(store, monkeypatch):
    store.db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_MIB", 32)
    worker = c.Compactor(store.path, (32, ()))
    assert worker.compact()
    assert store.db.execute(
        "SELECT count(*) FROM flows WHERE payload_version=3"
    ).fetchone() == (2,)
    assert not worker.compact()
    assert store.db.execute(
        "SELECT count(*) FROM flows WHERE payload_version=3"
    ).fetchone() == (4,)


def test_byte_budget_uses_raw_size(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_MIB", 1)
    worker = c.Compactor(store.path, (512, ()))
    assert worker.compact()
    assert worker._singleton == 1
    assert worker._after == 1


def test_skip_block_without_storage_savings(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)

    def pack(rows, size, keys):
        members = list(rows)
        yield (
            b"x"
            * sum(
                len(
                    db.execute(
                        "SELECT payload FROM flows WHERE sequence=?", (seq,)
                    ).fetchone()[0]
                )
                for seq, _ in members
            ),
            members,
        )

    monkeypatch.setattr(c.sqlite_blocks, "pack", pack)
    c.Compactor(store.path, (64, ())).compact()
    assert not db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()
    assert not db.execute("SELECT 1 FROM flows WHERE payload_version=3").fetchone()


def test_unprofitable_rows_are_not_retried_each_minute(store, monkeypatch):
    db = store.db
    db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_UNPROFITABLE_RETRY", 3600)
    calls = 0

    def pack(rows, size, keys):
        nonlocal calls
        calls += 1
        members = list(rows)
        yield (
            b"x"
            * sum(
                len(
                    db.execute(
                        "SELECT payload FROM flows WHERE sequence=?", (seq,)
                    ).fetchone()[0]
                )
                for seq, _ in members
            ),
            members,
        )

    monkeypatch.setattr(c.sqlite_blocks, "pack", pack)
    worker = c.Compactor(store.path, (64, ()))
    assert not worker.compact()
    assert not worker.compact()
    assert calls == 1
    db.execute(
        "INSERT INTO flows(flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES ('new',?, 'http',1,'zstd',?,?)",
        (time.time() - 7200, len(_RAW), sqlite.zstd.compress(_RAW)),
    )
    assert not worker.compact()
    assert calls == 2


def test_incremental_sweep_crossing_deadline(store, monkeypatch):
    store.db.execute(sqlite._BLOCKS)
    store.db.execute("UPDATE flows SET timestamp=?", (time.time(),))
    worker = c.Compactor(store.path, (64, ()))
    assert not worker.compact()
    store.db.execute("UPDATE flows SET timestamp=1 WHERE sequence<=2")
    store.db.execute("UPDATE flows SET sequence=6 WHERE sequence=5")
    monkeypatch.setattr(c, "_ROWS", 1)
    assert worker.compact()
    monkeypatch.setattr(time, "monotonic", lambda: 10**12)
    assert not worker.compact()
    monkeypatch.setattr(c, "_ROWS", 512)
    assert not worker.compact()
    assert store.db.execute("SELECT 1 FROM flow_payload_blocks").fetchone()


def test_singleton_retry_after_hour(store, monkeypatch):
    store.db.execute(sqlite._BLOCKS)
    store.db.execute("DELETE FROM flows WHERE sequence>1")
    worker = c.Compactor(store.path, (64, ()))
    calls = []
    decode = sqlite._decode_frame

    def track(payload, length):
        calls.append(length)
        return decode(payload, length)

    monkeypatch.setattr(sqlite, "_decode_frame", track)
    assert not worker.compact()
    assert not worker.compact()
    assert calls == [len(_RAW)]
    worker._retry_after = 0
    assert not worker.compact()
    assert calls == [len(_RAW)] * 2


def test_thread_start_failure_completes_closed(store, monkeypatch, caplog):
    worker = c.Compactor(store.path, (64, ()))
    ready = Future()
    ready.set_result(None)

    def fail_start(_):
        raise RuntimeError("thread unavailable")

    monkeypatch.setattr(c.threading.Thread, "start", fail_start)
    worker.start(ready)
    assert worker.closed.done()
    assert "thread unavailable" in caplog.text


def test_periodic_progress(store, monkeypatch):
    store.db.execute(sqlite._BLOCKS)
    monkeypatch.setattr(c, "_ROWS", 2)
    monkeypatch.setattr(c, "_INTERVAL", 0.01)
    worker = c.Compactor(store.path, (64, ()))
    ready = Future()
    ready.set_result(None)
    worker.start(ready)
    try:
        deadline = time.monotonic() + 3
        while store.db.execute(
            "SELECT count(*) FROM flow_payload_blocks"
        ).fetchone() != (2,):
            assert time.monotonic() < deadline
            time.sleep(0.02)
    finally:
        worker.close()
        worker.closed.result(timeout=3)
