import hashlib
import os
import sqlite3
from contextlib import closing
from contextlib import contextmanager

import pytest

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_blocks
from mitmproxy.io import sqlite_fragments
from mitmproxy.io import sqlite_repack as repack
from mitmproxy.io.sqlite_progress import Progress


@pytest.fixture
def stores():
    with (
        closing(sqlite3.connect(":memory:")) as src,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        for db in (src, dst):
            db.execute(sqlite._SCHEMA)
            db.execute(sqlite._BLOCKS)
            db.execute(sqlite._CHUNKS)
            db.execute("BEGIN")
        yield src, dst


def insert(db, seq, raw, version=1, payload=None):
    codec = {1: "zstd", 2: "zstd-chunks", 3: "zstd-block"}[version]
    db.execute(
        "INSERT INTO flows VALUES (?, ?, 1.5, 'http', 'GET', NULL, '/', 204, 3, 0, ?, ?, NULL, ?, ?)",
        (seq, str(seq), version, codec, len(raw), payload or sqlite.zstd.compress(raw)),
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX open-file unlink")
def test_scratch_does_not_leave_payloads(tmp_path):
    with (
        closing(sqlite3.connect(tmp_path / "dst")) as dst,
        repack._scratch(dst) as batch,
    ):
        batch.execute("CREATE TABLE data(payload)")
        batch.execute("INSERT INTO data VALUES(zeroblob(5000000))")
        assert not list(tmp_path.rglob("batch.db*"))
        assert batch.execute("SELECT length(payload) FROM data").fetchone() == (
            5000000,
        )


@pytest.mark.parametrize("cdc", [False, True])
def test_stream_large_inline(stores, monkeypatch, cdc):
    src, dst = stores
    if cdc:
        dst.execute(sqlite_fragments.SCHEMA)
    insert(src, 1, b"xyz" * 100000)
    monkeypatch.setattr(repack, "_MAX_MEMBER", 1024)
    monkeypatch.setattr(sqlite, "_decompress", lambda *_: pytest.fail("whole frame"))
    repack.copy_flows(src, dst, 32, (), 9)
    repack.verify_flows(src, dst)
    assert dst.execute("SELECT payload_version FROM flows").fetchone() == (
        4 if cdc else 1,
    )


def test_reset_conversion_journal(stores):
    db, _ = stores
    repack.reset_conversion_journal(db)
    sqlite._ensure_revision(db)
    insert(db, 1, b"test")
    old, rev = sqlite._read_revision(db)
    repack.reset_conversion_journal(db)
    identity, current = sqlite._read_revision(db)
    assert old != identity and rev == current
    assert db.execute("SELECT floor FROM flow_change_state").fetchone() == (rev,)
    assert not db.execute("SELECT 1 FROM flow_changes").fetchone()
    insert(db, 2, b"next")
    assert db.execute("SELECT revision FROM flow_changes").fetchall() == [(rev + 1,)]


def block(db, *ids):
    members = [(i, bytes([i]) * 100) for i in ids]
    frame = sqlite.zstd.compress(b"".join(raw for _, raw in members))
    refs = sqlite_blocks.store_block(db, frame, members)
    for i, raw in members:
        insert(db, i, raw, 3, refs[i])


def test_oversized_block_member_falls_back_to_inline(stores, monkeypatch):
    src, dst = stores
    block(src, 1, 2)
    monkeypatch.setattr(repack, "_MAX_MEMBER", 99)
    repack.copy_flows(src, dst, 32, (), 3)
    assert dst.execute("SELECT payload_version FROM flows").fetchall() == [(1,), (1,)]
    repack.verify_flows(src, dst)


def test_journal_already_captured(tmp_path):
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src = store.db
        settings = ("source", 32, 3, "", 0)
        insert(src, 1, b"old")
        repack.initialize(src, dst, settings)
        src.execute("UPDATE flows SET host='changed'")
        repack.resume(src, dst, settings, Progress())
        dst.execute(
            "CREATE TRIGGER keep BEFORE DELETE ON flows BEGIN SELECT RAISE(ABORT,'unchanged'); END"
        )
        repack.reconcile(src, dst, settings, Progress())
        repack.verify_flows(src, dst)


def test_fragment_sync(tmp_path):
    settings = ("source", 256, 9, "@cdc8", True)
    path = tmp_path / "src"
    body = b'\x00\xff{"a":1, "a":2}\r\ndata: [DONE]\r\n\r\n' * 10000
    with (
        sqlite.SQLiteFlowStore(path) as store,
        closing(sqlite3.connect(tmp_path / "dst")) as dst,
    ):
        src = store.db
        src.execute(sqlite._BLOCKS)
        src.execute(sqlite._CHUNKS)
        insert(src, 1, body)
        block(src, 2, 3)
        insert(src, 4, body, 2, hashlib.sha256(body).digest())
        for i, part in enumerate((body[:131], body[131:])):
            src.execute(
                "INSERT INTO flow_payload_chunks VALUES(4,?,?,?)",
                (i, len(part), sqlite.zstd.compress(part)),
            )
        repack.initialize(src, dst, settings)
        repack.sync(path, dst, settings, Progress())
        assert dst.execute(
            "SELECT DISTINCT payload_version,codec FROM flows"
        ).fetchall() == [(4, "zstd-cdc")]
        reader = sqlite_fragments.Reader(dst)
        for recipe, length in dst.execute(
            "SELECT payload,raw_length FROM flows WHERE sequence IN (1,4)"
        ):
            assert b"".join(reader.iter_raw(recipe, length)) == body
        src.execute("DELETE FROM flows WHERE sequence=1")
        insert(src, 5, b"next")
        repack.sync(path, dst, settings, Progress())
        repack.verify_flows(src, dst)
        with closing(sqlite3.connect(":memory:")) as second:
            second.execute(sqlite._SCHEMA)
            with pytest.raises(ValueError, match="--cdc"):
                repack.copy_flows(dst, second, 256, (), 9)
            second.execute(sqlite_fragments.SCHEMA)
            repack.copy_flows(dst, second, 256, (), 9)
            repack.verify_flows(src, second)
            second.execute("UPDATE flows SET codec='broken' WHERE sequence=4")
            with pytest.raises(ValueError):
                repack.verify_flows(src, second)
        repack.remove(dst, {2, 3, 4, 5})
        assert not dst.execute("SELECT 1 FROM flow_fragment_packs").fetchone()
        dst.commit()
        dst.execute("DROP TABLE flow_fragment_packs")
        with pytest.raises(ValueError, match="format"):
            repack.resume(path, dst, settings, Progress())
        src.execute(sqlite_fragments.SCHEMA)
        with pytest.raises(ValueError, match="--cdc"):
            repack.initialize(src, dst, (*settings[:3], "", True))


def test_initialize_without_count(tmp_path):
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        queries = []
        store.db.set_trace_callback(queries.append)
        repack.initialize(store.db, dst, ("source", 32, 3, "", 0))
        assert not any("count(*) from flows" in sql.lower() for sql in queries)


def test_resolve_deleted_ids_after_snapshot(tmp_path):
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src = store.db
        settings = ("source", 32, 3, "", 0)
        insert(src, 1, b"old")
        repack.initialize(src, dst, settings)
        repack.resume(src, dst, settings, Progress())
        src.execute("DELETE FROM flows")
        snapshots = []

        def trace(sql):
            if "WHERE flow_id=" in sql:
                snapshots.append(src.in_transaction)

        dst.set_trace_callback(trace)
        repack.reconcile(src, dst, settings, Progress())
        assert snapshots == [False]
        assert not dst.execute("SELECT 1 FROM flows").fetchone()


def test_reconcile_requires_matching_revision(tmp_path, monkeypatch):
    settings = ("source", 32, 3, "", 0)
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src = store.db
        repack.initialize(src, dst, settings)
        with pytest.raises(ValueError, match="BUILDING"):
            repack.reconcile(src, dst, (), Progress())
        insert(src, 1, b"new")
        revision = sqlite._read_revision(src)
        for values in ([None], [revision, revision, None]):
            replies = iter(values)
            monkeypatch.setattr(sqlite, "_read_revision", lambda db: next(replies))
            with pytest.raises(ValueError, match="rewound"):
                repack.reconcile(src, dst, settings, Progress())
        assert not dst.execute("SELECT 1 FROM flows").fetchone()


def test_recover_premature_terminal(tmp_path):
    path = tmp_path / "src"
    settings = (str(path), 128, 3, "host", 0)
    with (
        sqlite.SQLiteFlowStore(path) as store,
        closing(sqlite3.connect(tmp_path / "stage")) as dst,
    ):
        src = store.db
        for i in [1, 3, 264418, *range(264419, 264600)]:
            insert(src, i, b"old")
        repack.initialize(src, dst, settings)
        repack.copy_flows(src, dst, 128, ("host",), 3, {1, 264418})
        dst.execute(
            "UPDATE compact_checkpoint SET terminal=NULL,last=264418,completed=264418"
        )
        dst.execute(
            "CREATE TRIGGER keep BEFORE DELETE ON flows WHEN OLD.sequence=1 BEGIN SELECT raise(ABORT,'unchanged'); END"
        )
        dst.commit()
        insert(src, 264600, b"new")
        repack.sync(path, dst, settings, Progress())
        repack.verify_flows(src, dst)


@pytest.mark.parametrize("fallback", [False, True])
def test_false_empty_scan(tmp_path, monkeypatch, fallback):
    path = tmp_path / "src"
    settings = (str(path), 32, 3, "", 0)
    with (
        sqlite.SQLiteFlowStore(path) as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        insert(store.db, 42, b"missing")
        repack.initialize(store.db, dst, settings)
        dst.execute("UPDATE compact_checkpoint SET terminal=NULL")
        insert(dst, 50, b"stale")
        dst.commit()
        if fallback:
            insert(store.db, 43, b"new")
            store.db.execute("DELETE FROM flow_changes")

        snapshot = repack._snapshot
        empty = []
        checks = []

        @contextmanager
        def faulty(source):
            with snapshot(source) as db:

                class Reader:
                    def execute(self, sql, args=()):
                        if sql.startswith(
                            "SELECT sequence FROM flows WHERE sequence<="
                        ):
                            empty.append(db)
                            return []
                        if sql.startswith(
                            "SELECT max(sequence) FROM flows WHERE sequence<="
                        ):
                            checks.append(db)
                        return db.execute(sql, args)

                yield Reader()

        with monkeypatch.context() as patch:
            patch.setattr(repack, "_snapshot", faulty)
            with pytest.raises(ValueError, match="incomplete"):
                repack.sync(path, dst, settings, Progress())
        assert len(checks) == 1 and checks[0] not in empty
        assert dst.execute("SELECT last FROM compact_scan").fetchone() == (None,)
        repack.sync(path, dst, settings, Progress())
        repack.verify_flows(store.db, dst)


def test_interrupt_during_inventory(tmp_path):
    path = tmp_path / "src"
    stage = tmp_path / "stage"
    settings = (str(path), 32, 3, "", 0)
    with sqlite.SQLiteFlowStore(path) as store:
        for i in range(2050):
            insert(store.db, i, b"old")
        with closing(sqlite3.connect(stage)) as dst:
            repack.initialize(store.db, dst, settings)
            dst.execute("UPDATE compact_checkpoint SET terminal=NULL")
            dst.commit()
            insert(store.db, 2050, b"journal")
            target = sqlite._read_revision(store.db)
            progress = Progress()

            def interrupt(seq, nbytes):
                if progress.phase == "inventory" and seq == 2049:
                    raise KeyboardInterrupt

            progress.observe = interrupt
            with pytest.raises(KeyboardInterrupt):
                repack.sync(path, dst, settings, progress)

        insert(store.db, 2051, b"later")
        with closing(sqlite3.connect(stage)) as dst:
            assert dst.execute(
                "SELECT total,completed FROM compact_checkpoint"
            ).fetchone() == (2049, 0)
            assert dst.execute("SELECT count(*) FROM compact_pending").fetchone() == (
                2049,
            )
            assert dst.execute("SELECT last FROM compact_scan").fetchone() == (2047,)
            observed = []
            progress = Progress()

            def observe(seq, nbytes):
                if progress.phase == "inventory":
                    observed.append(seq)

            progress.observe = observe
            assert repack.reconcile(path, dst, settings, progress) == target
            assert observed == [2048, 2049, 2050]
            repack.sync(path, dst, settings, Progress())
            repack.verify_flows(store.db, dst)


def test_restart_inventory_delta(tmp_path, monkeypatch):
    path = tmp_path / "src"
    settings = (str(path), 32, 3, "", 0)
    with (
        sqlite.SQLiteFlowStore(path) as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        for i in range(2050):
            insert(store.db, i, b"old")
        repack.initialize(store.db, dst, settings)
        dst.execute("UPDATE compact_checkpoint SET terminal=NULL")
        dst.commit()

        def interrupt(*args):
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(repack.sqlite_batch, "capture_selected", interrupt)
            with pytest.raises(KeyboardInterrupt):
                repack.sync(path, dst, settings, Progress())
        # Legacy journal deltas persisted all pending keys without a scan table.
        dst.execute("DROP TABLE compact_scan")
        insert(store.db, 2050, b"later")
        repack.sync(path, dst, settings, Progress())
        repack.verify_flows(store.db, dst)


def test_premature_empty_capture(tmp_path, monkeypatch):
    path = tmp_path / "src"
    settings = (str(path), 32, 3, "", 0)
    with (
        sqlite.SQLiteFlowStore(path) as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        insert(store.db, 42, b"abc")
        repack.initialize(store.db, dst, settings)
        connections = []

        def empty(src, *args):
            connections.append(src)
            return set()

        monkeypatch.setattr(repack.sqlite_batch, "capture", empty)
        with pytest.raises(ValueError, match="incomplete"):
            repack.sync(path, dst, settings, Progress())
        assert dst.execute("SELECT terminal FROM compact_checkpoint").fetchone() == (
            42,
        )
        with pytest.raises(sqlite3.ProgrammingError):
            connections[0].execute("SELECT 1")


def test_resume(tmp_path, monkeypatch):
    settings = ("source", 32, 3, "", 0)
    with sqlite.SQLiteFlowStore(tmp_path / "src"):
        pass
    with (
        closing(sqlite3.connect(tmp_path / "src")) as src,
        closing(sqlite3.connect(tmp_path / "dst")) as dst,
    ):
        src.execute("PRAGMA journal_mode=WAL")
        for i in range(1, 2051):
            insert(src, i, b"old")
        src.commit()
        repack.initialize(src, dst, settings)
        original = repack.verify_flows

        def verify(batch, target, ids, *, progress=None):
            assert not src.in_transaction
            assert progress and progress._observed[0] == len(ids)
            original(batch, target, ids, progress=progress)
            if 2050 in ids:
                raise KeyboardInterrupt

        monkeypatch.setattr(repack, "verify_flows", verify)
        with pytest.raises(KeyboardInterrupt):
            repack.resume(src, dst, settings, Progress())
        assert dst.execute("SELECT max(sequence) FROM flows").fetchone() == (2048,)
        src.execute("UPDATE flows SET flow_id='changed' WHERE sequence=1")
        src.execute("UPDATE flows SET flow_id='1' WHERE sequence=2049")
        src.execute("DELETE FROM flows WHERE sequence=2")
        insert(src, 2051, b"new")
        src.commit()
    with (
        closing(sqlite3.connect(tmp_path / "src")) as src,
        closing(sqlite3.connect(tmp_path / "dst")) as dst,
    ):
        with pytest.raises(ValueError):
            repack.resume(src, dst, ("other", *settings[1:]), Progress())
        monkeypatch.setattr(repack, "verify_flows", original)
        base = repack.resume(src, dst, settings, Progress())
        assert dst.execute("SELECT max(sequence) FROM flows").fetchone() == (2050,)
        ids = repack.changes(src, dst, base)
        # Resume already captured the updated row at 2049.
        assert ids == {1, 2, 2051}
        repack.remove(dst, ids)
        repack.copy_flows(src, dst, 32, (), 3, ids)
        original(src, dst)


@pytest.mark.parametrize("gap", [False, True])
def test_reconcile(tmp_path, monkeypatch, gap):
    settings = ("source", 32, 3, "", False)
    progress = Progress()
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(tmp_path / "stage")) as dst,
    ):
        src = store.db
        for i in range(1, 5):
            insert(src, i, b"a" * 200)
        repack.initialize(src, dst, settings)
        base = repack.resume(src, dst, settings, progress)
        src.execute("UPDATE flows SET sequence=0 WHERE sequence=4")
        src.execute("DELETE FROM flows WHERE sequence=2")
        src.execute("UPDATE flows SET path='/new' WHERE sequence=3")
        target = sqlite._read_revision(src)
        if gap:
            src.execute("DELETE FROM flow_changes")
        monkeypatch.setattr(repack.sqlite_batch, "_MIB", 1)
        original = repack.verify_flows
        reads = []
        monkeypatch.setattr(
            progress,
            "read",
            lambda seq: reads.append(seq) if src.in_transaction else None,
        )

        def verify(batch, dest, ids, *, progress=None):
            assert not src.in_transaction and batch is not src
            original(batch, dest, ids)
            if 3 in ids:
                insert(src, 6, b"later")
                raise KeyboardInterrupt

        dst.execute(
            "CREATE TRIGGER untouched BEFORE DELETE ON flows WHEN OLD.sequence=1 BEGIN SELECT raise(ABORT,'unchanged'); END"
        )
        monkeypatch.setattr(repack, "verify_flows", verify)
        with pytest.raises(KeyboardInterrupt):
            repack.reconcile(src, dst, settings, progress)
        assert reads == ([0, 1, 2, 3, 4] if gap else [0, 2, 3, 4])
        reads.clear()
        assert dst.execute("SELECT flow_id FROM flows WHERE sequence=0").fetchone() == (
            "4",
        )
        assert repack.resume(src, dst, settings, progress) == base
        monkeypatch.setattr(repack, "verify_flows", original)
        assert repack.reconcile(src, dst, settings, progress) == target
        assert reads == [3, 4]
        assert not dst.execute("SELECT 1 FROM flows WHERE sequence=6").fetchone()
        assert repack.resume(src, dst, settings, progress) == target
        assert repack.reconcile(src, dst, settings, progress) == sqlite._read_revision(
            src
        )
        assert dst.execute("PRAGMA application_id").fetchone() == (repack.BUILDING,)
        original(src, dst)


@pytest.mark.parametrize("late", [False, True])
def test_resume_chunk_upgrade(tmp_path, late):
    settings = ("source", 32, 3, "host", False)
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src = store.db
        with pytest.raises(ValueError):
            repack.initialize(src, dst, (*settings[:-1], True))
        if not late:
            src.execute(sqlite._CHUNKS)
        insert(src, 1, b"abc")
        repack.initialize(src, dst, settings)
        if late:
            src.execute(sqlite._CHUNKS)
        src.execute(
            "UPDATE flows SET payload_version=2,codec='zstd-chunks',payload=?",
            (hashlib.sha256(b"abc").digest(),),
        )
        src.execute(
            "INSERT INTO flow_payload_chunks VALUES (1,0,3,?)",
            (sqlite.zstd.compress(b"abc"),),
        )
        repack.resume(src, dst, settings, Progress())
        repack.verify_flows(src, dst)
        src.execute("UPDATE flow_revision SET revision=0")
        with pytest.raises(ValueError):
            repack.resume(src, dst, settings, Progress())
        repack.remove(dst, {1})
        assert not dst.execute("SELECT * FROM flow_payload_chunks").fetchall()
        src.execute("PRAGMA journal_mode=DELETE")
        with pytest.raises(ValueError):
            repack.initialize(src, dst, settings)


def test_initial(stores):
    src, dst = stores
    src.execute("DROP TABLE flow_payload_blocks")
    raw = bytes(range(256)) * 10
    for i in range(5):
        insert(src, i, raw)
    repack.copy_flows(src, dst, 32, (), 3)
    for row in dst.execute("SELECT * FROM flows"):
        assert row[10] == 3
        assert sqlite._decompress(dst, row[10:]) == raw
    repack.verify_flows(src, dst)
    assert src.in_transaction and dst.in_transaction


@pytest.mark.parametrize("gap", [False, True, "missing", "legacy"])
def test_changes(stores, gap):
    src, dst = stores
    for db in stores:
        sqlite._ensure_revision(db)
        db.execute("UPDATE flow_revision SET database_id=?", ("a" * 32,))
        for i in range(1, 5):
            insert(db, i, b"old")
    assert repack.changes(src, dst) == set()
    src.execute("UPDATE flows SET payload=payload WHERE sequence=4")
    assert repack.changes(src, dst) == set()
    src.execute("UPDATE flows SET flow_id='new',sequence=8 WHERE sequence=1")
    src.execute("DELETE FROM flows WHERE sequence=2")
    insert(src, 9, b"new")
    if gap == "missing":
        src.execute("DELETE FROM flow_changes WHERE revision=6")
    elif gap == "legacy":
        for name in sqlite._JOURNAL_TRIGGERS:
            src.execute(f"DROP TRIGGER {name}")
        for sql in sqlite._REVISION_TRIGGERS.values():
            src.execute(sql)
        src.execute("DROP TABLE flow_changes")
        src.execute("DROP TABLE flow_change_state")
    elif gap:
        src.execute("UPDATE flow_change_state SET floor=7")
    progress = Progress()
    assert repack.changes(src, dst, progress=progress) == {1, 2, 8, 9}
    if gap:
        assert progress._observed == (4, 12)
    dst.execute("UPDATE flow_revision SET revision=10")
    with pytest.raises(ValueError):
        repack.changes(src, dst)


def test_legacy_changes(stores):
    with pytest.raises(ValueError):
        repack.changes(*stores)


def test_block_order(stores, monkeypatch):
    src, dst = stores
    block(src, 1, 3)
    block(src, 2, 4)
    block(dst, 4, 2)
    block(dst, 3, 1)
    decoded = []
    decode = sqlite._decode_frame

    def track(frame, length, *, block=False):
        assert block
        decoded.append(frame)
        return decode(frame, length, block=block)

    monkeypatch.setattr(sqlite, "_decode_frame", track)
    repack.verify_flows(src, dst)
    assert len(decoded) == 4
    decoded.clear()
    dst.execute("DELETE FROM flows")
    repack.copy_flows(src, dst, 32, (), 5)
    assert len(decoded) == 2
    dst.execute("DELETE FROM flow_payload_blocks WHERE block_id <= 2")
    repack.verify_flows(src, dst)


@pytest.mark.parametrize("mixed", [False, True])
@pytest.mark.parametrize("selection", [None, {1, 2, 3, 4, 5, 6, 9}])
def test_sequential_interleaved_blocks(stores, monkeypatch, mixed, selection):
    src, dst = stores
    block(src, 4, 1, 6)
    block(src, 2, 5, 7)
    if mixed:
        insert(src, 3, b"middle")
    decoded = []
    decode = sqlite._decode_frame

    def track(frame, length, *, block=False):
        if block:
            decoded.append(frame)
        return decode(frame, length, block=block)

    monkeypatch.setattr(sqlite, "_decode_frame", track)
    repack.copy_flows(src, dst, 32, (), 3, selection)
    expected = [1, 2, 3, 4, 5, 6] if mixed else [1, 2, 4, 5, 6]
    if selection is None:
        expected.append(7)
    assert [
        i for (i,) in dst.execute("SELECT sequence FROM flows ORDER BY payload")
    ] == expected
    assert len(decoded) == 2
    repack.verify_flows(src, dst, selection)


def test_corrupt_interleaved_member(stores):
    src, dst = stores
    block(src, 1, 3)
    block(src, 2, 4)
    src.execute("UPDATE flows SET raw_length=101 WHERE sequence=3")
    with pytest.raises(ValueError, match="Invalid block contents for flow 3"):
        repack.copy_flows(src, dst, 32, (), 3)
    assert src.in_transaction and dst.in_transaction


def test_sequential_mixed_versions_preserve_sequence(stores, monkeypatch):
    src, dst = stores
    block(src, 1, 3)
    insert(src, 2, b"middle")
    packed = []
    store = sqlite_blocks.store_block

    def track(db, frame, members):
        packed.extend(sequence for sequence, _ in members)
        return store(db, frame, members)

    monkeypatch.setattr(sqlite_blocks, "store_block", track)
    repack.copy_flows(src, dst, 32, (), 3)

    assert packed == [1, 2, 3]
    repack.verify_flows(src, dst)
    dst.execute("DELETE FROM flows")
    packed.clear()
    repack.copy_flows(src, dst, 32, (), 3, {1, 2, 3})
    assert packed == [1, 2, 3]
    repack.verify_flows(src, dst)


def test_inline_compression_uses_checksum(stores, monkeypatch):
    src, _ = stores
    block(src, 1)
    row = src.execute("SELECT * FROM flows").fetchone()
    options_seen = []
    compress = sqlite.zstd.compress

    def track(raw, *, options):
        options_seen.append(options)
        return compress(raw, options=options)

    monkeypatch.setattr(sqlite.zstd, "compress", track)
    repack._inline(row, b"payload", 3)

    assert options_seen
    assert options_seen[0][sqlite.zstd.CompressionParameter.checksum_flag] == 1


def test_delta(stores):
    src, dst = stores
    block(src, 1, 2)
    insert(dst, 2, b"ignored")
    insert(dst, 3, b"deleted")
    repack.copy_flows(src, dst, 32, (), 3, set())
    repack.verify_flows(src, dst, set())
    repack.copy_flows(src, dst, 32, (), 3, {1, 3})
    row = dst.execute("SELECT * FROM flows WHERE sequence=1").fetchone()
    assert row[10] == 1 and sqlite._decompress(dst, row[10:]) == b"\x01" * 100
    with pytest.raises(ValueError):
        repack.verify_flows(src, dst, {1, 3})
    dst.execute("DELETE FROM flows WHERE sequence=3")
    repack.verify_flows(src, dst, {1, 3})
    with pytest.raises(ValueError):
        repack.verify_flows(src, dst)
    dst.execute("DELETE FROM flows WHERE sequence=1")
    with pytest.raises(ValueError):
        repack.verify_flows(src, dst, {1})


@pytest.mark.parametrize("damage", ["ordinal=4", "raw_length=2", "payload=?"])
def test_mixed(stores, damage):
    src, dst = stores
    block(src, 1, 4)
    insert(src, 2, b"abcdef", 2, hashlib.sha256(b"abcdef").digest())
    for index, chunk in enumerate((b"abc", b"def")):
        src.execute(
            "INSERT INTO flow_payload_chunks VALUES (2, ?, 3, ?)",
            (index, sqlite.zstd.compress(chunk)),
        )
    insert(src, 3, b"X" * (16 * 1024**2 + 1))
    insert(src, 5, b"ordinary")
    repack.copy_flows(src, dst, 32, (), 3)
    for query in (
        "SELECT * FROM flows WHERE sequence IN (2,3) ORDER BY sequence",
        "SELECT * FROM flow_payload_chunks ORDER BY ordinal",
    ):
        assert list(src.execute(query)) == list(dst.execute(query))
    repack.verify_flows(src, dst)
    dst.execute(
        f"UPDATE flow_payload_chunks SET {damage} WHERE ordinal=0",
        (sqlite.zstd.compress(b"xyz"),) if "?" in damage else (),
    )
    with pytest.raises(ValueError):
        repack.verify_flows(src, dst)


@pytest.mark.parametrize(
    "damage",
    [
        "host='changed'",
        "payload=zeroblob(48)",
        "payload=x'ff'",
        "codec='bad'",
        "raw_length=101",
        "payload=substr(payload,1,16)||zeroblob(32)",
    ],
)
def test_corrupt_flow(stores, damage):
    src, dst = stores
    block(src, 1, 2)
    block(dst, 1, 2)
    dst.execute(f"UPDATE flows SET {damage} WHERE sequence=1")
    with pytest.raises(ValueError):
        repack.verify_flows(src, dst)


def test_decode_failure_progress(stores, capsys):
    src, dst = stores
    insert(src, 42, b"data", payload=b"broken")
    with pytest.raises((ValueError, sqlite.zstd.ZstdError)), Progress() as progress:
        repack.verify_flows(src, dst, progress=progress)
    assert "last_read=42" in capsys.readouterr().err


def test_stopped_progress(stores, capsys):
    src, dst = stores
    insert(src, 7, b"abc")
    insert(src, 9, b"de", 2, hashlib.sha256(b"de").digest())
    src.execute(
        "INSERT INTO flow_payload_chunks VALUES (9, 0, 2, ?)",
        (sqlite.zstd.compress(b"de"),),
    )
    with Progress() as progress:
        repack.copy_flows(src, dst, 32, (), 3, progress=progress)
        progress._report()
        line = capsys.readouterr().err
        assert "phase=copy last_read=9 checkpoint=None" in line
        assert "observed=2 bytes=5" in line
        repack.verify_flows(src, dst, progress=progress)
        progress._report()
        line = capsys.readouterr().err
        assert "phase=verify-destination last_read=9 checkpoint=None" in line
        assert "observed=2 bytes=5" in line
        src.execute("DELETE FROM flow_payload_chunks")
        with pytest.raises(ValueError, match="Invalid chunk contents"):
            repack.verify_flows(src, dst, progress=progress)
        progress._report()
        line = capsys.readouterr().err
        assert "phase=verify-source last_read=9 checkpoint=None" in line
        assert "observed=1 bytes=3" in line


def test_invalid_chunk_metadata(stores):
    src, dst = stores
    insert(src, 1, b"abc")
    src.execute("UPDATE flows SET payload_version=2")
    with pytest.raises(ValueError, match="chunk metadata"):
        repack.copy_flows(src, dst, 32, (), 3)


def test_missing_block(stores):
    src, dst = stores
    block(src, 1, 2)
    src.execute("DELETE FROM flow_payload_blocks")
    with pytest.raises(ValueError):
        repack.copy_flows(src, dst, 32, (), 3)


def test_frame_limit(stores, monkeypatch):
    src, dst = stores
    for seq in (1, 2):
        insert(src, seq, bytes(range(256)))
    monkeypatch.setattr(sqlite_blocks, "_MAX_BLOB", 1)
    repack.copy_flows(src, dst, 1024, (), 3)
    assert list(dst.execute("SELECT payload_version FROM flows")) == [(1,), (1,)]
    repack.verify_flows(src, dst)


@pytest.mark.parametrize("side", ["source", "destination"])
def test_reconcile_pending_resume(tmp_path, side):
    settings = ("source", 32, 3, "", False)
    stage = tmp_path / "stage"
    with sqlite.SQLiteFlowStore(tmp_path / "src") as store:
        src = store.db
        with closing(sqlite3.connect(stage)) as dst:
            repack.initialize(src, dst, settings)
            base = repack.resume(src, dst, settings, Progress())
            for i in range(-1, 2049):
                insert(src, i, b"same")
                insert(dst, i, b"same")
            insert(dst, 2050, b"deleted")
            dst.commit()
            insert(src, 2049, b"added")
            src.execute("DELETE FROM flow_changes")
            target = sqlite._read_revision(src)
            overlap = []

            def trace(sql):
                if src.in_transaction and sql.startswith(
                    ("INSERT", "UPDATE", "CREATE")
                ):
                    overlap.append(sql)

            dst.set_trace_callback(trace)
            progress = Progress()

            def interrupt(seq, nbytes):
                if progress.phase == f"pending-{side}" and seq == 2047:
                    raise KeyboardInterrupt

            progress.observe = interrupt
            with pytest.raises(KeyboardInterrupt):
                repack.reconcile(src, dst, settings, progress)
            assert not overlap
            assert not src.in_transaction
            assert dst.execute(
                "SELECT 1 FROM compact_pending WHERE sequence=-1"
            ).fetchone()

        insert(src, 2051, b"later")
        with closing(sqlite3.connect(stage)) as dst:
            progress = Progress()
            observed = []

            def observe(seq, nbytes):
                if progress.phase == f"pending-{side}":
                    observed.append(seq)

            progress.observe = observe
            assert repack.resume(src, dst, settings, progress) == base
            assert repack.reconcile(src, dst, settings, progress) == target
            assert observed == [2047, 2048, 2049 if side == "source" else 2050]
            assert dst.execute("SELECT max(sequence) FROM flows").fetchone() == (2049,)
            assert repack.reconcile(
                src, dst, settings, progress
            ) == sqlite._read_revision(src)
            repack.verify_flows(src, dst)


def test_reconcile_pending_identity(tmp_path):
    settings = ("source", 32, 3, "", False)
    with (
        sqlite.SQLiteFlowStore(tmp_path / "src") as store,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src = store.db
        repack.initialize(src, dst, settings)
        insert(src, 1, b"new")
        src.execute("DELETE FROM flow_changes")
        progress = Progress()

        def replace(seq, nbytes):
            assert not src.in_transaction
            src.execute("UPDATE flow_revision SET database_id=?", ("a" * 32,))

        progress.observe = replace
        with pytest.raises(ValueError, match="Unrelated"):
            repack.reconcile(src, dst, settings, progress)
        assert not dst.execute("SELECT 1 FROM flows").fetchone()
