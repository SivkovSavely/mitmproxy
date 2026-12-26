import asyncio
import hashlib
import io
import os
import sqlite3
import struct
import threading
from concurrent.futures import Future
from contextlib import closing

import pytest

from mitmproxy.io import sqlite
from mitmproxy.test import tflow


def test_invalid_fragment_schema(history_store):
    history_store.db.execute("CREATE TABLE flow_fragment_packs(pack_id INTEGER)")
    with pytest.raises(sqlite.StorageError, match="schema"):
        with sqlite.SQLiteFlowReader(history_store.path):
            pass


@pytest.fixture
def fragment_store(tmp_path):
    from mitmproxy.io import sqlite_fragments

    with sqlite.SQLiteFlowStore(tmp_path / "fragments.db") as store:
        f = tflow.tflow()
        f.request.content = bytes(range(256)) * 1024
        state = f.get_state()
        store.write(state)
        raw = sqlite.tnetstring.dumps(state)
        store.db.execute(sqlite_fragments.SCHEMA)
        store.db.execute("BEGIN")
        writer = sqlite_fragments.Writer(store.db)
        recipe = writer.add([raw[:100], raw[100:]])
        writer.finish()
        store.db.execute(
            "UPDATE flows SET payload_version=4,codec='zstd-cdc',payload=?", (recipe,)
        )
        store.db.commit()
        yield store, state, raw


@pytest.mark.parametrize("inline", [False, True])
def test_fragment_materialization_limit(fragment_store, monkeypatch, inline):
    store, state, raw = fragment_store
    if inline:
        store.db.execute(
            "UPDATE flows SET payload_version=1,codec='zstd',payload=?",
            (sqlite.zstd.compress(raw),),
        )
    monkeypatch.setattr(sqlite, "_MAX_FRAGMENT_MATERIALIZE", len(raw) - 1)
    with sqlite.SQLiteFlowReader(store.path) as reader:
        with pytest.raises(sqlite.StorageError, match="iter_raw"):
            reader.get_flow(state["id"])
        assert b"".join(reader.iter_raw(state["id"])) == raw


def test_fragment_duplicate_streams_and_verifies(fragment_store, monkeypatch):
    store, state, raw = fragment_store
    monkeypatch.setattr(sqlite, "_decompress", lambda *_: pytest.fail("materialized"))
    assert store.write(state) == 1
    # Even an early mismatch must not hide a failed final length check.
    store.db.execute("UPDATE flows SET raw_length=raw_length+1")
    with pytest.raises(sqlite.StorageError, match="ValueError"):
        store.write(dict(state, comment="changed"))


def test_fragment_large_recording(tmp_path):
    with sqlite.SQLiteFlowStore(tmp_path / "large.db") as store:
        f = tflow.tflow()
        f.request.content = bytes(range(256)) * 65536
        store.write(f.get_state())
        store.db.execute(sqlite.sqlite_fragments.SCHEMA)
        store.write(tflow.tflow().get_state())
        f.id = "large"
        state = f.get_state()
        assert store.write(state) == 3
        assert store.db.execute(
            "SELECT payload_version,codec FROM flows ORDER BY sequence"
        ).fetchall() == [(1, "zstd"), (1, "zstd"), (4, "zstd-cdc")]
        with sqlite.SQLiteFlowReader(store.path) as reader:
            assert b"".join(reader.iter_raw(f.id)) == sqlite.tnetstring.dumps(state)


def test_fragment_large_recording_verifies_before_commit(tmp_path, monkeypatch):
    writer = sqlite.sqlite_fragments.Writer
    add = writer.add

    def wrong_bytes(self, chunks):
        raw = b"".join(chunks)
        return add(self, [raw[:-1], b"!"])

    monkeypatch.setattr(writer, "add", wrong_bytes)
    with sqlite.SQLiteFlowStore(tmp_path / "large.db") as store:
        store.db.execute(sqlite.sqlite_fragments.SCHEMA)
        f = tflow.tflow()
        f.request.content = b"x" * (16 << 20)
        with pytest.raises(sqlite.StorageError, match="Fragment verification failed"):
            store.write(f.get_state())
        assert not store.db.in_transaction
        assert not store.db.execute("SELECT 1 FROM flows").fetchone()
        assert not store.db.execute("SELECT 1 FROM flow_fragment_packs").fetchone()


def test_fragment_roundtrip(fragment_store):
    store, state, raw = fragment_store
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert reader.changes(1, 2, 1)[0]["payload_version"] == 4
        assert reader.get_flow(state["id"]).get_state() == state
        chunks = list(reader.iter_raw(state["id"], chunk_size=997))
        assert max(map(len, chunks)) <= 997
        assert b"".join(chunks) == raw
        assert store.write(state) == 1
        with pytest.raises(sqlite.StorageError, match="conflicting state"):
            store.write(dict(state, comment="changed"))
        assert reader.revision()[1] == 2


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE flows SET payload=x'ff'",
        "UPDATE flows SET raw_length=raw_length+1",
        "UPDATE flows SET dictionary_id=1",
        "UPDATE flows SET codec='zstd'",
        "DELETE FROM flow_fragment_packs",
        "UPDATE flow_fragment_packs SET payload=x'ff'",
    ],
)
def test_fragment_corruption_after_read(fragment_store, change):
    store, state, raw = fragment_store
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert b"".join(reader.iter_raw(state["id"])) == raw
        store.db.execute(change)
        with pytest.raises(sqlite.StorageError):
            reader.get_flow(state["id"])
        with pytest.raises(sqlite.StorageError):
            list(reader.iter_raw(state["id"]))
        with pytest.raises(sqlite.StorageError):
            store.write(state)
        assert not reader.db.in_transaction


@pytest.fixture
def block_store(tmp_path):
    with sqlite.SQLiteFlowStore(tmp_path / "blocks.db") as store:
        state = tflow.tflow().get_state()
        store.write(state)
        raw = sqlite.tnetstring.dumps(state)
        block = b"prefix" + raw + b"suffix"
        store.db.execute("""CREATE TABLE flow_payload_blocks(
            block_id INTEGER PRIMARY KEY AUTOINCREMENT,
            raw_length INTEGER NOT NULL, payload BLOB NOT NULL)""")
        store.db.execute(
            "INSERT INTO flow_payload_blocks VALUES (1,?,?)",
            (len(block), sqlite.zstd.compress(block)),
        )
        ref = struct.pack(">QQ32s", 1, 6, hashlib.sha256(raw).digest())
        store.db.execute(
            "UPDATE flows SET payload_version=3,codec='zstd-block',payload=?", (ref,)
        )
        yield store, state, raw


def test_block_roundtrip(block_store):
    store, state, raw = block_store
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert reader.changes(1, 2, 1)[0]["payload_version"] == 3
        assert reader.get_flow(state["id"]).get_state() == state
        chunks = list(reader.iter_raw(state["id"], chunk_size=17))
        assert max(map(len, chunks)) == 17
        assert b"".join(chunks) == raw
        assert store.write(state) == 1
        assert reader.revision()[1] == 2
        with pytest.raises(sqlite.StorageError, match="conflicting state"):
            store.write(dict(state, comment="changed"))


def test_block_iter_raw_respects_output_cap(block_store):
    store, state, raw = block_store
    raw = raw + b"x" * 65536
    block = b"prefix" + raw + b"suffix"
    store.db.execute(
        "UPDATE flow_payload_blocks SET raw_length=?,payload=?",
        (len(block), sqlite.zstd.compress(block)),
    )
    ref = struct.pack(">QQ32s", 1, 6, hashlib.sha256(raw).digest())
    store.db.execute(
        "UPDATE flows SET raw_length=?,payload=? WHERE flow_id=?",
        (len(raw), ref, state["id"]),
    )

    with sqlite.SQLiteFlowReader(store.path) as reader:
        chunks = list(reader.iter_raw(state["id"], chunk_size=1024 * 1024))

    assert b"".join(chunks) == raw
    assert max(map(len, chunks)) <= 65536


def test_large_window_block(block_store):
    store, state, raw = block_store
    compressor = sqlite.zstd.ZstdCompressor(
        options={sqlite.zstd.CompressionParameter.window_log: 30}
    )
    frame = compressor.compress(b"prefix" + raw + b"suffix") + compressor.flush()
    store.db.execute("UPDATE flow_payload_blocks SET payload=?", (frame,))
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert reader.get_flow(state["id"]).get_state() == state


def test_get_flow_keeps_snapshot_until_block_read(block_store, monkeypatch):
    store, state, raw = block_store
    original = sqlite.read_block_flow

    def replace_before_block_read(db, ref, length):
        store.db.execute("BEGIN IMMEDIATE")
        store.db.execute(
            "UPDATE flows SET payload_version=1,codec='zstd',payload=?",
            (sqlite.zstd.compress(raw),),
        )
        store.db.execute("DELETE FROM flow_payload_blocks")
        store.db.execute("COMMIT")
        return original(db, ref, length)

    monkeypatch.setattr(sqlite, "read_block_flow", replace_before_block_read)
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert reader.get_flow(state["id"]).get_state() == state
        assert not reader.db.in_transaction


def test_get_flow_preserves_caller_transaction(block_store):
    store, state, _ = block_store
    with sqlite.SQLiteFlowReader(store.path) as reader:
        reader.db.execute("BEGIN")
        assert reader.get_flow(state["id"]).get_state() == state
        assert reader.db.in_transaction
        reader.db.rollback()


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE flows SET codec='zstd'",
        "UPDATE flows SET dictionary_id=1",
        "UPDATE flows SET payload=zeroblob(47)",
        "UPDATE flows SET payload=zeroblob(48)",
        "UPDATE flows SET raw_length=raw_length+7",
        "UPDATE flows SET raw_length=raw_length-1",
        "DELETE FROM flow_payload_blocks",
        "UPDATE flow_payload_blocks SET raw_length=1073741825",
        "UPDATE flow_payload_blocks SET raw_length=raw_length+1",
        "UPDATE flow_payload_blocks SET payload=x'ff'",
    ],
)
def test_block_corruption_after_cache_hit(block_store, change):
    store, state, raw = block_store
    with sqlite.SQLiteFlowReader(store.path) as reader:
        assert b"".join(reader.iter_raw(state["id"])) == raw
        store.db.execute(change)
        with pytest.raises(sqlite.StorageError):
            reader.get_flow(state["id"])
        with pytest.raises(sqlite.StorageError):
            next(reader.iter_raw(state["id"]))
        assert not reader.db.in_transaction


@pytest.mark.parametrize(
    "columns",
    [
        "block_id INTEGER",
        "block_id INTEGER PRIMARY KEY AUTOINCREMENT, raw_lengthINTEGER NOT NULL, payload BLOB NOT NULL",
    ],
)
def test_invalid_block_schema(history_store, columns):
    history_store.db.execute(f"CREATE TABLE flow_payload_blocks({columns})")
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowReader(history_store.path)


@pytest.fixture
def history_store(tmp_path):
    with sqlite.SQLiteFlowStore(tmp_path / "history.db") as store:
        store.db.executemany(
            "INSERT INTO flows (flow_id,timestamp,flow_type,method,host,path,status_code,request_size,response_size,payload_version,codec,raw_length,payload) VALUES (?,?,'http','GET','example.com','/',200,3,NULL,1,'zstd',1,x'00')",
            [("a", 30), ("b", 10), ("c", 20), ("d", 20), ("e", 40)],
        )
        yield store


def history_live(flow_id, timestamp, *, matches=True, highlighted=False):
    return {
        "id": flow_id,
        "timestamp_created": timestamp,
        "type": "http",
        "method": "PATCH",
        "host": "live.example",
        "path": "/live",
        "status_code": 201,
        "request_size": 10,
        "response_size": 20,
        "payload_version": None,
        "highlighted": highlighted,
        "matches": matches,
    }


def test_revision_tracks_commits_across_connections(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        identity, revision = reader.revision()
        assert len(identity) == 32
        assert revision == 5
        with sqlite.SQLiteFlowStore(history_store.path) as other:
            assert reader.revision() == (identity, 5)
            other.db.execute("BEGIN IMMEDIATE")
            other.db.execute("UPDATE flows SET host='changed' WHERE sequence=1")
            assert reader.revision() == (identity, 5)
            other.db.execute("ROLLBACK")
            assert reader.revision() == (identity, 5)
            other.db.execute("UPDATE flows SET host='changed' WHERE sequence=1")
            assert reader.revision() == (identity, 6)
            other.db.execute("DELETE FROM flows WHERE sequence=1")
            assert reader.revision() == (identity, 7)
        sqlite.ensure_history_index(history_store.path)
        assert reader.revision() == (identity, 7)
    with sqlite.SQLiteFlowReader(history_store.path) as reopened:
        assert reopened.revision() == (identity, 7)


def test_revision_uses_reader_snapshot(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        reader.db.execute("BEGIN")
        original = reader.revision()
        history_store.db.execute("DELETE FROM flows")
        assert reader.revision() == original
        assert len(reader.newest(10)) == 5
        reader.db.rollback()
        assert reader.revision() == (original[0], original[1] + 5)
        assert reader.newest(10) == []


def test_changes_preserve_versions_and_rollback(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        start = reader.revision()[1]
        history_store.db.execute("BEGIN")
        history_store.db.execute(
            "UPDATE flows SET host='rolled back' WHERE flow_id='a'"
        )
        history_store.db.rollback()
        history_store.db.execute(
            "UPDATE flows SET flow_id='renamed',timestamp=2,method=x'ff',payload_version=2 WHERE flow_id='a'"
        )
        history_store.db.execute(
            "UPDATE flows SET host='second' WHERE flow_id='renamed'"
        )
        history_store.db.execute("DELETE FROM flows WHERE flow_id='renamed'")
        rows = reader.changes(start, start + 3, 10)
        assert [r["revision"] for r in rows] == [start + 1, start + 2, start + 3]
        assert (
            rows[0]["old_flow_id"],
            rows[0]["flow_id"],
            rows[0]["timestamp"],
            rows[0]["method"],
            rows[0]["payload_version"],
        ) == ("a", "renamed", 2, b"\xff", 2)
        assert rows[0]["host"] == "example.com"
        assert rows[1]["host"] == "second"
        assert rows[2]["old_flow_id"] == "renamed"
        assert rows[2]["flow_id"] is None
        assert reader.changes(start, start + 3, 1) == rows[:1]


def test_changes_replace_conflict_expires_cursor(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        start = reader.revision()[1]
        history_store.db.execute(
            "UPDATE OR REPLACE flows SET flow_id='b' WHERE flow_id='a'"
        )
        with pytest.raises(sqlite.StorageError, match="journal.*expired"):
            reader.changes(start, reader.revision()[1], 10)


def test_changes_ignored_conflict_does_not_corrupt_revision(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        start = reader.revision()[1]
        history_store.db.execute(
            "INSERT OR IGNORE INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES ('a',1,'http',1,'zstd',1,x'00')"
        )
        assert reader.revision()[1] == start
        assert reader.changes(start, start, 1) == []
        history_store.db.execute("UPDATE flows SET host='changed' WHERE flow_id='a'")
        with pytest.raises(sqlite.StorageError, match="journal.*expired"):
            reader.changes(start, start + 1, 1)


def test_changes_bounds(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        for args in [
            (-1, 2, 1),
            (2, 1, 1),
            (0, 2**63, 1),
            (0, 1, 0),
            (0, 1, 8193),
            (False, 1, 1),
        ]:
            with pytest.raises(ValueError):
                reader.changes(*args)


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM flow_change_state",
        "UPDATE flow_change_state SET floor=6",
        "UPDATE flow_change_state SET watermark=-1",
        "UPDATE flow_change_state SET pending_gap=2",
    ],
)
def test_changes_reject_invalid_journal_state(history_store, statement):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        history_store.db.execute(statement)
        with pytest.raises(
            sqlite.StorageError, match="Invalid flow revision journal state"
        ):
            reader.revision()
        if statement.startswith("DELETE"):
            with pytest.raises(
                sqlite.StorageError, match="Invalid flow change journal state"
            ):
                reader.changes(0, 5, 1)


def test_changes_wraps_sqlite_read_failure(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:

        def authorize(action, table, column, database, trigger):
            if action == sqlite3.SQLITE_READ and table == "flow_changes":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        reader.db.set_authorizer(authorize)
        with pytest.raises(
            sqlite.StorageError, match="Cannot read flow change journal"
        ) as exc:
            reader.changes(0, 5, 1)
        assert isinstance(exc.value.__cause__, sqlite3.DatabaseError)


@pytest.mark.parametrize("initialize", ["writer", "history"])
def test_changes_migrate_counter_only(tmp_path, initialize):
    path = tmp_path / "legacy"
    with sqlite.SQLiteFlowStore(path) as store:
        db = store.db
        for name in sqlite._JOURNAL_TRIGGERS:
            db.execute(f"DROP TRIGGER {name}")
        db.execute("DROP TABLE flow_changes")
        db.execute("DROP TABLE flow_change_state")
        for sql in sqlite._REVISION_TRIGGERS.values():
            db.execute(sql)
        db.execute("UPDATE flow_revision SET revision=7")
        identity = db.execute("SELECT database_id FROM flow_revision").fetchone()[0]
    if initialize == "writer":
        with sqlite.SQLiteFlowStore(path):
            pass
    else:
        sqlite.ensure_history_index(path)
    sqlite.ensure_history_index(path)
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.revision() == (identity, 7)
        with pytest.raises(sqlite.StorageError, match="journal.*expired"):
            reader.changes(6, 7, 1)
        assert reader.changes(7, 7, 1) == []


def test_changes_retention_and_oversized_metadata(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        start = reader.revision()[1]
        history_store.db.execute(
            "UPDATE flows SET flow_type=?,method=?,host=?,path=? WHERE flow_id='a'",
            ("t" * 1048577, b"m" * 1048577, "h" * 1048577, "p" * 5000),
        )
        change = reader.changes(start, start + 1, 1)[0]
        assert change["oversized"] == 7
        assert (change["flow_type"], change["method"], change["host"]) == (
            None,
            None,
            None,
        )
        assert change["path"] == "p" * 4096
        # Each retained record is just under 1 MiB, so this exceeds 64 MiB.
        history_store.db.execute(
            "UPDATE flows SET flow_type='http', method=?,host=NULL,path=NULL WHERE flow_id='a'",
            (b"x" * 1048576,),
        )
        for _ in range(66):
            history_store.db.execute(
                "UPDATE flows SET timestamp=timestamp+1 WHERE flow_id='a'"
            )
        with pytest.raises(sqlite.StorageError, match="journal.*expired"):
            reader.changes(start, reader.revision()[1], 8192)
        floor, watermark = history_store.db.execute(
            "SELECT floor,watermark FROM flow_change_state"
        ).fetchone()
        first = history_store.db.execute(
            "SELECT min(watermark) FROM flow_changes"
        ).fetchone()[0]
        assert watermark - first <= 64 * 1024 * 1024
        assert reader.changes(floor, reader.revision()[1], 8192)


def test_changes_watermark_rollover_and_rollback(history_store):
    db = history_store.db
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        identity, start = reader.revision()
        before = reader.changes(0, start, 10)
        db.execute("UPDATE flow_change_state SET watermark=?", (2**63 - 100,))
        db.execute("BEGIN")
        db.execute("UPDATE flows SET host='rolled back' WHERE flow_id='a'")
        db.rollback()
        assert reader.revision() == (identity, start)
        assert reader.changes(0, start, 10) == before
        assert db.execute(
            "SELECT floor,watermark FROM flow_change_state"
        ).fetchone() == (
            0,
            2**63 - 100,
        )

        db.execute("UPDATE flows SET host='rollover',method=x'ff' WHERE flow_id='a'")
        assert reader.revision() == (identity, start + 1)
        with pytest.raises(sqlite.StorageError, match="journal.*expired"):
            reader.changes(start - 1, start + 1, 10)
        rows = reader.changes(start, start + 1, 10)
        assert len(rows) == 1
        assert (
            rows[0]["old_flow_id"],
            rows[0]["flow_id"],
            rows[0]["host"],
            rows[0]["method"],
        ) == ("a", "a", "rollover", b"\xff")
        floor, watermark = db.execute(
            "SELECT floor,watermark FROM flow_change_state"
        ).fetchone()
        assert floor == start
        assert type(watermark) is int and 0 < watermark < 4096
        assert db.execute("SELECT count(*) FROM flow_changes").fetchone()[0] == 1
        db.execute("UPDATE flows SET host='continued' WHERE flow_id='a'")
        assert [row["host"] for row in reader.changes(start, start + 2, 10)] == [
            "rollover",
            "continued",
        ]


def test_changes_snapshot_and_no_payload_reads(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        reader.db.execute("BEGIN")
        start = reader.revision()[1]
        history_store.db.execute("UPDATE flows SET host='later' WHERE flow_id='a'")
        assert reader.changes(start, start + 1, 10) == []
        reader.db.rollback()

        def authorize(action, table, column, database, trigger):
            if action == sqlite3.SQLITE_READ and (
                table == "flows" or column in ("payload", "codec", "raw_length")
            ):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        reader.db.set_authorizer(authorize)
        assert reader.changes(start, start + 1, 10)[0]["host"] == "later"


@pytest.mark.parametrize("initialize", ["writer", "history"])
def test_revision_initializes_legacy_database(tmp_path, initialize):
    path = tmp_path / "legacy.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sqlite._SCHEMA)
        db.execute(f"PRAGMA application_id={sqlite._APP_ID}")
        db.execute("PRAGMA user_version=1")
        db.execute(
            "INSERT INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES ('old',1,'http',1,'zstd',1,x'00')"
        )
    with sqlite.SQLiteFlowReader(path) as reader:
        with pytest.raises(sqlite.StorageError, match="revision"):
            reader.revision()
    if initialize == "writer":
        with sqlite.SQLiteFlowStore(path):
            pass
    else:
        sqlite.ensure_history_index(path)
    with sqlite.SQLiteFlowReader(path) as reader:
        identity, revision = reader.revision()
        assert revision == 0
        assert reader.newest(1)[0].flow_id == "old"
    sqlite.ensure_history_index(path)
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.revision() == (identity, 0)


def test_revision_idempotent_write_and_conflict(tmp_path):
    path = tmp_path / "db"
    state = tflow.tflow().get_state()
    with sqlite.SQLiteFlowStore(path) as store, sqlite.SQLiteFlowReader(path) as reader:
        store.write(state)
        original = reader.revision()
        store.write(state)
        assert reader.revision() == original
        state["comment"] = "different"
        with pytest.raises(sqlite.StorageError, match="conflicting"):
            store.write(state)
        assert reader.revision() == original


def test_revision_overflow_rolls_back_mutation(history_store):
    history_store.db.execute("UPDATE flow_revision SET revision=9223372036854775807")
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        original = reader.revision()
        with pytest.raises(sqlite3.IntegrityError, match="revision"):
            history_store.db.execute("DELETE FROM flows")
        assert reader.revision() == original
        assert len(reader.newest(10)) == 5


@pytest.mark.parametrize("damage", ["table", "trigger", "row"])
def test_revision_rejects_invalid_state(history_store, damage):
    if damage == "table":
        history_store.db.execute("DROP TABLE flow_revision")
        history_store.db.execute("CREATE TABLE flow_revision (wrong)")
    elif damage == "trigger":
        history_store.db.execute("DROP TRIGGER flows_revision_update")
    else:
        history_store.db.execute("DELETE FROM flow_revision")
    with pytest.raises(sqlite.StorageError, match="revision"):
        sqlite.ensure_history_index(history_store.path)
    with pytest.raises(sqlite.StorageError, match="revision"):
        sqlite.SQLiteFlowStore(history_store.path)
    with pytest.raises(sqlite.StorageError, match="revision"):
        sqlite.SQLiteFlowReader(history_store.path)


def test_revision_distinguishes_replacement(tmp_path):
    identities = []
    for name in ("first", "replacement"):
        with sqlite.SQLiteFlowStore(tmp_path / name):
            pass
        with sqlite.SQLiteFlowReader(tmp_path / name) as reader:
            identities.append(reader.revision())
    (tmp_path / "replacement").replace(tmp_path / "first")
    with sqlite.SQLiteFlowReader(tmp_path / "first") as reader:
        assert reader.revision() == identities[1]
        assert reader.revision() != identities[0]


@pytest.mark.parametrize(
    "column,value",
    [
        ("singleton", 2),
        ("database_id", b"a" * 32),
        ("database_id", "short"),
        ("database_id", "z" * 32),
        ("revision", 0.5),
        ("revision", -1),
    ],
)
def test_revision_revalidates_corrupt_values_after_open(history_store, column, value):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        assert reader.revision()[1] == 5
        history_store.db.execute("PRAGMA ignore_check_constraints=ON")
        history_store.db.execute(f"UPDATE flow_revision SET {column}=?", (value,))
        with pytest.raises(sqlite.StorageError, match="Invalid flow revision state"):
            reader.revision()


def test_revision_wraps_sqlite_read_failure(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:

        def authorize(action, table, column, database, trigger):
            if action == sqlite3.SQLITE_READ and table == "flow_revision":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        reader.db.set_authorizer(authorize)
        with pytest.raises(
            sqlite.StorageError, match="Cannot read flow revision"
        ) as exc:
            reader.revision()
        assert isinstance(exc.value.__cause__, sqlite3.DatabaseError)


def test_history_index_created_by_writer(history_store):
    plan = history_store.db.execute(
        "EXPLAIN QUERY PLAN SELECT timestamp,sequence FROM flows WHERE timestamp>=? AND timestamp<=? ORDER BY timestamp,sequence LIMIT 2 OFFSET 1",
        (10, 30),
    ).fetchall()
    assert any("COVERING INDEX" in row[3] for row in plan)
    assert not any("TEMP B-TREE" in row[3] for row in plan)


def test_history_merge_uses_covering_index(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        statements = []
        reader.db.set_trace_callback(statements.append)
        result = reader.history_page(live=[history_live("c", 20)], offset=1, limit=2)
        assert [row["id"] for row in result["rows"]] == ["c", "d"]
        reader.db.set_trace_callback(None)
        for prefix in ("SELECT sum(n)", "WITH page"):
            sql = next(sql for sql in statements if sql.startswith(prefix))
            plan = reader.db.execute("EXPLAIN QUERY PLAN " + sql).fetchall()
            assert any(
                "SEARCH f USING COVERING INDEX flows_chronological" in row[3]
                for row in plan
            )


def test_ensure_history_index_only_changes_index(history_store, monkeypatch):
    path = history_store.path
    history_store.db.execute(sqlite._CHUNKS)
    history_store.db.execute(
        "UPDATE flows SET payload_version=2,codec='zstd-chunks' WHERE sequence=1"
    )
    history_store.db.execute("INSERT INTO flow_payload_chunks VALUES (1,0,1,x'001122')")
    history_store.db.execute("DROP INDEX flows_chronological")
    before = history_store.db.execute("SELECT * FROM flows").fetchall()
    chunks = history_store.db.execute("SELECT * FROM flow_payload_chunks").fetchall()
    connect = sqlite3.connect

    def authorize(action, table, column, database, trigger):
        if table in ("flows", "flow_payload_chunks") and (
            action
            in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE)
            or (
                action == sqlite3.SQLITE_READ
                and (column == "payload" or table == "flow_payload_chunks")
            )
        ):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def connection(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_authorizer(authorize)
        return db

    def forbid_store(*args, **kwargs):
        raise AssertionError("Index setup must not construct a payload writer")

    monkeypatch.setattr(sqlite.sqlite3, "connect", connection)
    monkeypatch.setattr(sqlite, "SQLiteFlowStore", forbid_store)
    sqlite.ensure_history_index(path)
    sqlite.ensure_history_index(path)
    assert history_store.db.execute("SELECT * FROM flows").fetchall() == before
    assert (
        history_store.db.execute("SELECT * FROM flow_payload_chunks").fetchall()
        == chunks
    )
    plan = history_store.db.execute(
        "EXPLAIN QUERY PLAN SELECT timestamp,sequence FROM flows ORDER BY timestamp,sequence"
    ).fetchall()
    assert any("COVERING INDEX" in row[3] for row in plan)


def test_ensure_history_index_rejects_missing_unsafe_and_invalid(tmp_path):
    missing = tmp_path / "missing"
    with pytest.raises(sqlite.StorageError):
        sqlite.ensure_history_index(missing)
    assert not missing.exists()
    invalid = tmp_path / "invalid"
    with closing(sqlite3.connect(invalid)) as db:
        db.execute("CREATE TABLE flows (wrong)")
    before = invalid.read_bytes()
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.ensure_history_index(invalid)
    assert invalid.read_bytes() == before
    link = tmp_path / "link"
    link.symlink_to(invalid)
    with pytest.raises(sqlite.StorageError):
        sqlite.ensure_history_index(link)


def test_ensure_history_index_precancelled_does_not_open_database(
    history_store, monkeypatch
):
    def forbidden(*args, **kwargs):
        raise AssertionError("Cancelled index setup must not open SQLite")

    monkeypatch.setattr(sqlite3, "connect", forbidden)
    with pytest.raises(sqlite.StorageError, match="cancelled"):
        sqlite.ensure_history_index(history_store.path, cancel=lambda: True)


@pytest.mark.parametrize("stage", ["before_index", "during_index", "after_index"])
def test_ensure_history_index_cancellation_rolls_back(
    history_store, monkeypatch, stage
):
    history_store.db.execute("DROP INDEX flows_chronological")
    if stage == "during_index":
        history_store.db.executemany(
            "INSERT INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES (?,1,'http',1,'zstd',1,x'00')",
            [(f"bulk-{i}",) for i in range(2000)],
        )
    cancel = threading.Event()
    opened = []

    class IndexConnection(sqlite3.Connection):
        indexing = False
        progress = None

        def set_progress_handler(self, callback, n):
            self.progress = callback

            def progress():
                if self.indexing:
                    cancel.set()
                return callback()

            return super().set_progress_handler(progress if callback else None, n)

        def execute(self, sql, *args):
            if sql == sqlite._HISTORY_INDEX:
                self.indexing = True
            result = super().execute(sql, *args)
            if (stage == "before_index" and "name='flow_payload_chunks'" in sql) or (
                self.indexing and stage == "after_index"
            ):
                cancel.set()
            return result

        def rollback(self):
            assert self.progress is None
            return super().rollback()

        def close(self):
            assert self.progress is None
            assert not self.in_transaction
            return super().close()

    connect = sqlite3.connect

    def connection(*args, **kwargs):
        db = connect(*args, **kwargs, factory=IndexConnection)
        opened.append(db)
        return db

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connection)
        with pytest.raises(
            sqlite.StorageError,
            match="interrupted" if stage == "during_index" else "cancelled",
        ):
            sqlite.ensure_history_index(history_store.path, cancel=cancel.is_set)
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        opened[0].execute("SELECT 1")
    assert cancel.is_set()
    assert (
        history_store.db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flows_chronological'"
        ).fetchone()
        is None
    )
    sqlite.ensure_history_index(history_store.path)
    assert history_store.db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='flows_chronological'"
    ).fetchone() == (1,)


async def test_ensure_history_index_lock_wait_is_bounded(history_store, monkeypatch):
    entered = threading.Event()
    cancel = threading.Event()
    connect = sqlite3.connect

    def connection(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(
            lambda sql: entered.set() if sql == "BEGIN IMMEDIATE" else None
        )
        return db

    monkeypatch.setattr(sqlite3, "connect", connection)
    history_store.db.execute("BEGIN IMMEDIATE")
    task = asyncio.create_task(
        asyncio.to_thread(
            sqlite.ensure_history_index,
            history_store.path,
            cancel=cancel.is_set,
        )
    )
    try:
        assert await asyncio.wait_for(asyncio.to_thread(entered.wait, 1), 2)
        cancel.set()
        with pytest.raises(sqlite.StorageError):
            await asyncio.wait_for(asyncio.shield(task), 0.5)
    finally:
        history_store.db.rollback()
        await asyncio.gather(task, return_exceptions=True)


def test_history_absolute_and_newest(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        newest = reader.history_page(limit=2)
        assert (newest["count"], newest["offset"]) == (5, 3)
        assert [row["id"] for row in newest["rows"]] == ["a", "e"]
        page = reader.history_page(offset=1, limit=2, anchor="d", selected="a")
        assert (
            page["count"],
            page["offset"],
            page["anchor_position"],
            page["selected_eligible"],
        ) == (5, 1, 2, True)
        assert [row["id"] for row in page["rows"]] == ["c", "d"]
        assert page["rows"][0] == {
            "id": "c",
            "sequence": 3,
            "timestamp_created": 20.0,
            "type": "http",
            "method": "GET",
            "host": "example.com",
            "path": "/",
            "status_code": 200,
            "request_size": 3,
            "response_size": None,
            "payload_version": 1,
            "live": False,
            "highlighted": False,
        }
        beyond = reader.history_page(offset=2**53 - 1)
        assert (beyond["offset"], beyond["rows"]) == (5, [])
        assert [row.flow_id for row in reader.newest(2)] == ["e", "d"]
        assert [row.flow_id for row in reader.older(4, 2)] == ["c", "b"]


def test_history_surrogateescaped_methods(history_store):
    first = history_live("first", 10) | {"method": "G\udcffT"}
    second = history_live("second", 20) | {"method": "G\udcfeT"}
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        arguments = {"live": [first, second], "include_history": False}
        rows = reader.history_page(**arguments)["rows"]
        assert [(row["id"], row["method"]) for row in rows] == [
            ("first", "G\ufffdT"),
            ("second", "G\ufffdT"),
        ]


@pytest.mark.parametrize(
    "bounds,ids",
    [
        ({}, ["b", "c", "d", "a", "e"]),
        ({"lower": 20, "upper": 30}, ["c", "d", "a"]),
        ({"lower": 20, "upper": 20}, ["c", "d"]),
        ({"upper": 10}, ["b"]),
        ({"lower": 30}, ["a", "e"]),
        ({"lower": 21, "upper": 29}, []),
    ],
)
def test_history_inclusive_open_and_empty_ranges(history_store, bounds, ids):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        result = reader.history_page(**bounds, offset=0, anchor="c", selected="c")
        assert [row["id"] for row in result["rows"]] == ids
        assert result["count"] == len(ids)
        assert result["anchor_position"] == (ids.index("c") if "c" in ids else None)
        assert result["selected_eligible"] == ("c" in ids)


def test_history_keyset_and_anchor_positions(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        first = reader.history_page(offset=0, limit=2)
        assert [row["id"] for row in first["rows"]] == ["b", "c"]
        middle = reader.history_page(after=(20, 3, "c"), limit=2)
        assert (middle["count"], middle["offset"]) == (5, 2)
        assert [row["id"] for row in middle["rows"]] == ["d", "a"]
        previous = reader.history_page(before=(20, 4, "d"), limit=2)
        assert previous["offset"] == 0
        assert [row["id"] for row in previous["rows"]] == ["b", "c"]
        last = reader.history_page(after=(40, 5, "e"))
        assert (last["offset"], last["rows"]) == (5, [])
        empty = reader.history_page(before=(10, 2, "b"))
        assert (empty["offset"], empty["rows"]) == (0, [])
        history_store.db.execute("UPDATE flows SET timestamp=5 WHERE flow_id='e'")
        shifted = reader.history_page(offset=1, anchor="c", selected="missing")
        assert shifted["anchor_position"] == 2
        assert shifted["selected_eligible"] is False


@pytest.mark.parametrize("include_history", [True, False])
def test_history_live_dedup_and_visibility(history_store, include_history):
    live = [
        history_live("a", 30, matches=False),
        history_live("b", 10, matches=False),
        history_live("c", 25, highlighted=True),
        history_live("d", 100),
        history_live("y", 20),
        history_live("x", 20),
    ]
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        result = reader.history_page(
            lower=20,
            upper=30,
            live=live,
            include_history=include_history,
            anchor="c",
            selected="d",
        )
        assert (
            result["count"],
            result["anchor_position"],
            result["selected_eligible"],
        ) == (3, 2, False)
        assert [row["id"] for row in result["rows"]] == ["x", "y", "c"]
        assert [row["sequence"] for row in result["rows"]] == [
            9223372036854775807,
            9223372036854775807,
            3,
        ]
        assert all(row["live"] for row in result["rows"])
        assert result["rows"][2]["highlighted"] is True
        assert result["rows"][2]["host"] == "live.example"
        second = reader.history_page(
            lower=20, upper=30, live=live, after=(20, 9223372036854775807, "x"), limit=1
        )
        assert (second["offset"], second["rows"][0]["id"]) == (1, "y")
        previous = reader.history_page(
            lower=20, upper=30, live=live, before=(25, 3, "c"), limit=1
        )
        assert (previous["offset"], previous["rows"][0]["id"]) == (1, "y")
        reset = reader.history_page(include_history=False)
        assert (reset["count"], reset["offset"], reset["rows"]) == (0, 0, [])


def test_history_live_to_durable_transition(history_store):
    live = [history_live("z", 20)]
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        before = reader.history_page(live=live, anchor="z", selected="z")
        assert before["count"] == 6
        assert before["anchor_position"] == 3
        assert before["selected_eligible"] is True
        history_store.db.execute(
            "INSERT INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES ('z',20,'http',2,'zstd-chunks',1,x'00')"
        )
        during = reader.history_page(live=live)
        assert during["count"] == 6
        assert [
            (row["sequence"], row["live"]) for row in during["rows"] if row["id"] == "z"
        ] == [(6, True)]
        after = reader.history_page(anchor="z")
        assert after["count"] == 6
        assert after["anchor_position"] == 3
        assert [
            (row["sequence"], row["live"]) for row in after["rows"] if row["id"] == "z"
        ] == [(6, False)]


def test_history_payload_free_v2_and_bounded_metadata(history_store):
    history_store.db.execute(sqlite._CHUNKS)
    history_store.db.execute(
        "UPDATE flows SET flow_id=?,flow_type=?,method=?,host=?,path=?,payload_version=2,codec='zstd-chunks' WHERE sequence=1",
        ("i" * 200, "t" * 100, "m" * 100, "h" * 2000, "p" * 10000),
    )
    history_store.db.execute("INSERT INTO flow_payload_chunks VALUES (1,0,1,x'00')")

    def authorize(action, table, column, database, trigger):
        if action == sqlite3.SQLITE_READ and (
            table == "flow_payload_chunks"
            or (table == "flows" and column in ("payload", "raw_length", "codec"))
        ):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        reader.db.set_authorizer(authorize)
        page = reader.history_page(lower=30, upper=30)
        assert page["count"] == 1
        row = page["rows"][0]
        assert [len(row[key]) for key in ("id", "type", "method", "host", "path")] == [
            128,
            32,
            64,
            1024,
            4096,
        ]
        assert row["payload_version"] == 2
        assert row["request_size"] == 3
        assert row["response_size"] is None
        with pytest.raises(sqlite3.DatabaseError):
            reader.db.execute("SELECT payload FROM flows")


def test_history_count_only_skips_row_projection(history_store):
    def authorize(action, table, column, database, trigger):
        if (
            action == sqlite3.SQLITE_READ
            and table == "flows"
            and column not in ("", "timestamp", "sequence", "flow_id")
        ):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        reader.db.set_authorizer(authorize)
        result = reader.history_page(
            lower=20,
            count_only=True,
            live=[history_live("b", 30)],
            anchor="a",
            selected="b",
        )
        assert result["count"] == 5
        assert result["rows"] == []
        assert result["anchor_position"] == 2
        assert result["selected_eligible"] is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"lower": float("nan")},
        {"upper": float("inf")},
        {"lower": -8.64e12 - 1},
        {"upper": 8.64e12 + 1},
        {"lower": "20"},
        {"lower": True},
        {"lower": 2, "upper": 1},
        {"offset": -1},
        {"offset": 1.5},
        {"offset": True},
        {"offset": 2**53},
        {"limit": 0},
        {"limit": 501},
        {"limit": True},
        {"limit": 1.5},
        {"after": (float("nan"), 1, "a")},
        {"after": (20, -1, "a")},
        {"after": (20, 2**63, "a")},
        {"after": (20, True, "a")},
        {"after": (20, 1.5, "a")},
        {"after": (20, 1, "")},
        {"after": (20, 1, "a" * 129)},
        {"before": (20, 1)},
        {"after": (20, 1, "a"), "before": (30, 2, "b")},
        {"after": (20, 1, "a"), "offset": 0},
        {"anchor": 1},
        {"selected": "s" * 129},
        {"live": [history_live("z", float("nan"))]},
        {"live": [history_live("z", 1, matches=1)]},
    ],
)
def test_history_invalid_arguments(history_store, kwargs):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        with pytest.raises(ValueError):
            reader.history_page(**kwargs)
        assert not reader.db.in_transaction


def test_history_snapshot_and_error_cleanup(history_store):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        real = reader.db

        class ConcurrentInsert:
            inserted = False

            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                cursor = real.execute(sql, *args)
                if "count(*)" in sql.lower() and not self.inserted:
                    self.inserted = True
                    history_store.db.execute(
                        "INSERT INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES ('new',15,'http',1,'zstd',1,x'00')"
                    )
                return cursor

        reader.db = ConcurrentInsert()
        try:
            result = reader.history_page(offset=0)
            assert result["count"] == 5
            assert [row["id"] for row in result["rows"]] == ["b", "c", "d", "a", "e"]
        finally:
            reader.db = real
        assert not reader.db.in_transaction
        assert reader.history_page()["count"] == 6
        reader.db.set_progress_handler(lambda: 1, 1)
        with pytest.raises(sqlite.StorageError):
            reader.history_page()
        reader.db.set_progress_handler(None, 0)
        assert not reader.db.in_transaction
        assert reader.history_page()["count"] == 6
        reader.db.execute("BEGIN")
        with pytest.raises(sqlite.StorageError, match="transaction"):
            reader.history_page()
        assert reader.db.in_transaction
        reader.db.execute("ROLLBACK")
        reader.db.set_authorizer(lambda *args: sqlite3.SQLITE_DENY)
        with pytest.raises(sqlite.StorageError):
            reader.history_page()
        reader.db.set_authorizer(None)
        assert not reader.db.in_transaction


def test_history_keyset_page_seeks_to_cursor(history_store):
    history_store.db.execute("BEGIN")
    history_store.db.executemany(
        "INSERT INTO flows (flow_id,timestamp,flow_type,payload_version,codec,raw_length,payload) VALUES (?,?,'http',1,'zstd',0,x'')",
        ((f"bulk-{i}", i + 100) for i in range(10_000)),
    )
    history_store.db.execute("COMMIT")
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        real = reader.db

        class PageBudget:
            steps = 0

            def __getattr__(self, name):
                return getattr(real, name)

            def check(self):
                self.steps += 1
                return self.steps > 200

            def execute(self, sql, *args):
                if sql.startswith("WITH page"):
                    real.set_progress_handler(self.check, 100)
                return real.execute(sql, *args)

        reader.db = PageBudget()
        try:
            result = reader.history_page(after=(10090, 9996, "bulk-9990"), limit=2)
            assert result["offset"] == 9996
            assert [row["id"] for row in result["rows"]] == ["bulk-9991", "bulk-9992"]
        finally:
            real.set_progress_handler(None, 0)
            reader.db = real


@pytest.mark.parametrize("failure", ["denied", "cancelled"])
def test_history_page_failure_releases_snapshot(history_store, failure):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        real = reader.db

        class PageFailure:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql.startswith("WITH page"):
                    if failure == "cancelled":
                        real.set_progress_handler(lambda: 1, 1)
                    else:
                        real.set_authorizer(
                            lambda action, table, column, *args: (
                                sqlite3.SQLITE_DENY
                                if action == sqlite3.SQLITE_READ
                                and table == "flows"
                                and column == "method"
                                else sqlite3.SQLITE_OK
                            )
                        )
                return real.execute(sql, *args)

        reader.db = PageFailure()
        try:
            with pytest.raises(sqlite.StorageError):
                reader.history_page()
        finally:
            real.set_progress_handler(None, 0)
            real.set_authorizer(None)
            reader.db = real
        assert not real.in_transaction
        assert reader.history_page()["count"] == 5


@pytest.mark.parametrize("failure", [sqlite3.SQLITE_INTERRUPT, sqlite3.SQLITE_IOERR])
def test_history_rollback_failure_cleanup(history_store, failure):
    with sqlite.SQLiteFlowReader(history_store.path) as reader:
        real = reader.db

        class RollbackFailure:
            failed = False

            def __getattr__(self, name):
                return getattr(real, name)

            def rollback(self):
                if not self.failed:
                    self.failed = True
                    real.set_progress_handler(lambda: 1, 1)
                    error = sqlite3.OperationalError("rollback failed")
                    error.sqlite_errorcode = failure
                    raise error
                return real.rollback()

        reader.db = RollbackFailure()
        try:
            if failure == sqlite3.SQLITE_INTERRUPT:
                assert reader.history_page()["count"] == 5
                assert not real.in_transaction
            else:
                with pytest.raises(
                    sqlite.StorageError, match="end history read transaction"
                ):
                    reader.history_page()
        finally:
            real.set_progress_handler(None, 0)
            real.rollback()
            reader.db = real
        assert reader.history_page()["count"] == 5


def test_chunked_roundtrip_and_v1_stream(tmp_path):
    path = tmp_path / "db"
    first, second = tflow.tflow(), tflow.tflow()
    raw = sqlite.tnetstring.dumps(second.get_state())
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(first.get_state())
        store.db.execute("BEGIN IMMEDIATE")
        sequence = store._write_chunked(
            sqlite._metadata(second),
            io.BytesIO(raw),
            len(raw),
            hashlib.sha256(raw).digest(),
            chunk_size=100,
        )
        store.db.execute("COMMIT")
        assert store._stored_size(sequence) > 32
        with sqlite.SQLiteFlowReader(path) as reader:
            assert b"".join(
                reader.iter_raw(first.id, chunk_size=7)
            ) == sqlite.tnetstring.dumps(first.get_state())
            assert b"".join(reader.iter_raw(second.id, chunk_size=7)) == raw
            with pytest.raises(sqlite.StorageError, match="iter_raw"):
                reader.get_flow(second.id)


@pytest.mark.parametrize(
    "damage",
    ["missing", "reorder", "digest", "truncated", "trailing", "version", "length"],
)
def test_chunked_corruption(tmp_path, damage):
    path = tmp_path / "db"
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    with sqlite.SQLiteFlowStore(path) as store:
        store.db.execute("BEGIN IMMEDIATE")
        store._write_chunked(
            sqlite._metadata(f),
            io.BytesIO(raw),
            len(raw),
            hashlib.sha256(raw).digest(),
            chunk_size=100,
        )
        store.db.execute("COMMIT")
        if damage == "missing":
            store.db.execute("DELETE FROM flow_payload_chunks WHERE ordinal=1")
        elif damage == "reorder":
            store.db.execute(
                "UPDATE flow_payload_chunks SET ordinal=1000 WHERE ordinal=0"
            )
        elif damage == "digest":
            store.db.execute("UPDATE flows SET payload=zeroblob(32)")
        elif damage == "version":
            store.db.execute("UPDATE flows SET codec='unknown'")
        elif damage == "length":
            store.db.execute(
                "UPDATE flow_payload_chunks SET raw_length=raw_length+1 WHERE ordinal=0"
            )
        elif damage == "truncated":
            store.db.execute(
                "UPDATE flow_payload_chunks SET payload=substr(payload,1,length(payload)-1) WHERE ordinal=0"
            )
        else:
            store.db.execute(
                "UPDATE flow_payload_chunks SET payload=CAST(payload || x'00' AS BLOB) WHERE ordinal=0"
            )
        with sqlite.SQLiteFlowReader(path) as reader:
            with pytest.raises(sqlite.StorageError):
                b"".join(reader.iter_raw(f.id))


def test_chunked_rollback_and_snapshot(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    digest = hashlib.sha256(raw).digest()
    with sqlite.SQLiteFlowStore(path) as store:
        store.db.execute("BEGIN IMMEDIATE")

        def interrupt():
            raise RuntimeError("interrupted")

        with pytest.raises(RuntimeError):
            store._write_chunked(
                sqlite._metadata(f),
                io.BytesIO(raw),
                len(raw),
                digest,
                chunk_size=100,
                check=interrupt,
            )
        store.db.execute("ROLLBACK")
        assert not store.db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_payload_chunks'"
        ).fetchone()
        store.db.execute("BEGIN IMMEDIATE")
        sequence = store._write_chunked(
            sqlite._metadata(f), io.BytesIO(raw), len(raw), digest, chunk_size=100
        )
        store.db.execute("COMMIT")
        with sqlite.SQLiteFlowReader(path) as reader:
            stream = reader.iter_raw(f.id, chunk_size=10)
            first = next(stream)
            f.comment = "new"
            store.db.execute("BEGIN IMMEDIATE")
            store._write_payload(f, sqlite.tnetstring.dumps(f.get_state()), sequence)
            store.db.execute("COMMIT")
            assert first + b"".join(stream) == raw
            assert (
                store.db.execute("SELECT count(*) FROM flow_payload_chunks").fetchone()[
                    0
                ]
                == 0
            )
            with pytest.raises(sqlite.StorageError):
                list(reader.iter_raw("missing"))


def test_foreign_chunk_schema_rejected(tmp_path):
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path) as store:
        store.db.execute("CREATE TABLE flow_payload_chunks (wrong)")
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowReader(path)


def test_chunked_validation_and_update_rollback(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    digest = hashlib.sha256(raw).digest()
    with sqlite.SQLiteFlowStore(path) as store:
        sequence = store.write(f.get_state())
        assert store._stored_size(sequence) > 0
        with pytest.raises(sqlite.StorageError):
            store._stored_size(999)
        with pytest.raises(sqlite.StorageError, match="transaction"):
            store._write_chunked(sqlite._metadata(f), io.BytesIO(raw), len(raw), digest)
        store.db.execute("BEGIN IMMEDIATE")
        for data, length, expected, size in [
            (raw, len(raw), digest, 0),
            (raw, 0, digest, 100),
            (raw[:-1], len(raw), digest, 100),
            (raw + b"x", len(raw), digest, 100),
            (raw, len(raw), bytes(32), 100),
        ]:
            with pytest.raises(sqlite.StorageError):
                store._write_chunked(
                    sqlite._metadata(f),
                    io.BytesIO(data),
                    length,
                    expected,
                    sequence,
                    chunk_size=size,
                )
        store.db.execute("ROLLBACK")
        with sqlite.SQLiteFlowReader(path) as reader:
            assert b"".join(reader.iter_raw(f.id)) == raw
        store.db.execute("BEGIN IMMEDIATE")
        store._write_chunked(
            sqlite._metadata(f),
            io.BytesIO(raw),
            len(raw),
            digest,
            sequence,
            chunk_size=100,
        )
        store.db.execute("COMMIT")
        with pytest.raises(sqlite.StorageError, match="conflict"):
            store.write(f.get_state())
        with sqlite.SQLiteFlowReader(path) as reader:
            stream = reader.iter_raw(f.id, chunk_size=1)
            next(stream)
            with pytest.raises(sqlite.StorageError, match="transaction"):
                next(reader.iter_raw(f.id))
            stream.close()
            assert not reader.db.in_transaction
            with pytest.raises(ValueError):
                next(reader.iter_raw(f.id, chunk_size=0))


def test_compress_diagnostic_hides_error_data(tmp_path, monkeypatch):
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:

        def fail(*args, **kwargs):
            raise ValueError("sensitive payload")

        monkeypatch.setattr(sqlite.zstd, "compress", fail)
        with pytest.raises(sqlite.StorageError, match="stage=zstd.compress") as exc:
            store.write(tflow.tflow().get_state())
        assert "sensitive payload" not in str(exc.value)


@pytest.mark.parametrize("stage", ["compress", "chunk", "insert", "update"])
def test_chunked_failure_diagnostics(tmp_path, monkeypatch, stage):
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        sequence = store.write(f.get_state()) if stage == "update" else None
        store.db.execute("BEGIN IMMEDIATE")
        if stage == "compress":

            def fail(*args, **kwargs):
                raise ValueError("secret raw payload")

            monkeypatch.setattr(sqlite.zstd, "compress", fail)
        elif stage == "chunk":
            store.db.execute(sqlite._CHUNKS)
            store.db.execute(
                "CREATE TRIGGER fail_chunk BEFORE INSERT ON flow_payload_chunks BEGIN SELECT RAISE(ABORT, 'secret chunk payload'); END"
            )
        else:
            operation = "UPDATE" if stage == "update" else "INSERT"
            store.db.execute(
                f"CREATE TRIGGER fail_flow BEFORE {operation} ON flows BEGIN SELECT RAISE(ABORT, 'secret flow payload'); END"
            )
        with pytest.raises(sqlite.StorageError) as exc:
            store._write_chunked(
                sqlite._metadata(f),
                io.BytesIO(raw),
                len(raw),
                hashlib.sha256(raw).digest(),
                sequence,
                chunk_size=100,
            )
        message = str(exc.value)
        expected = {
            "compress": "zstd.compress.chunk",
            "chunk": "sqlite.chunk.insert",
            "insert": "sqlite.flow.insert",
            "update": "sqlite.flow.update",
        }[stage]
        assert f"stage={expected}" in message
        assert f"raw_length={len(raw)}" in message
        assert (
            "chunk_index=" in message
            and "chunk_raw_length=" in message
            and "compressed_length=" in message
        )
        assert ("ValueError" if stage == "compress" else "IntegrityError") in message
        assert "secret" not in message
        store.db.execute("ROLLBACK")


def test_chunk_schema_revalidated_after_open(tmp_path):
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        store.db.execute("CREATE TABLE flow_payload_chunks (wrong)")
        store.db.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite.StorageError, match="schema"):
            store._write_chunked(
                sqlite._metadata(f),
                io.BytesIO(raw),
                len(raw),
                hashlib.sha256(raw).digest(),
            )
        store.db.execute("ROLLBACK")


@pytest.mark.parametrize("version", [1, 2])
def test_stream_output_is_capped_even_with_large_request(tmp_path, version):
    f = tflow.tflow()
    f.request.raw_content = b"x" * 300_000
    raw = sqlite.tnetstring.dumps(f.get_state())
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path) as store:
        if version == 1:
            store.write(f.get_state())
        else:
            store.db.execute("BEGIN IMMEDIATE")
            store._write_chunked(
                sqlite._metadata(f),
                io.BytesIO(raw),
                len(raw),
                hashlib.sha256(raw).digest(),
            )
            store.db.execute("COMMIT")
        with sqlite.SQLiteFlowReader(path) as reader:
            chunks = list(reader.iter_raw(f.id, chunk_size=10**9))
            assert max(map(len, chunks)) <= 65536
            assert b"".join(chunks) == raw


def test_reader_invalid_metadata_and_short_length(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
        with sqlite.SQLiteFlowReader(path) as reader:
            for mutation in (
                "dictionary_id=1",
                "raw_length=-1",
                "codec='future'",
                "raw_length=1",
            ):
                store.db.execute(f"UPDATE flows SET {mutation}")
                with pytest.raises(sqlite.StorageError):
                    b"".join(reader.iter_raw(f.id))
                store.db.execute(
                    "UPDATE flows SET dictionary_id=NULL, codec='zstd', raw_length=?",
                    (len(sqlite.tnetstring.dumps(f.get_state())),),
                )


def test_missing_update_and_get_flow_race(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    with sqlite.SQLiteFlowStore(path) as store:
        store.db.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite.StorageError, match="not found"):
            store._write_chunked(
                sqlite._metadata(f),
                io.BytesIO(raw),
                len(raw),
                hashlib.sha256(raw).digest(),
                999,
            )
        store.db.execute("ROLLBACK")
        store.write(f.get_state())
        with sqlite.SQLiteFlowReader(path) as reader:
            real = reader.db

            class ConcurrentUpdate:
                @property
                def in_transaction(self):
                    return real.in_transaction

                def rollback(self):
                    real.rollback()

                def execute(self, sql, *args):
                    result = real.execute(sql, *args)
                    if sql.startswith("SELECT payload_version,raw_length FROM"):
                        store.db.execute("UPDATE flows SET payload_version=2")
                    return result

            reader.db = ConcurrentUpdate()
            try:
                assert reader.get_flow(f.id).get_state() == f.get_state()
            finally:
                reader.db = real


def test_chunk_length_limit_and_real_disk_full(tmp_path):
    f = tflow.tflow()
    f.request.raw_content = os.urandom(128 * 1024)
    raw = sqlite.tnetstring.dumps(f.get_state())
    digest = hashlib.sha256(raw).digest()
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        store.db.execute("BEGIN IMMEDIATE")
        old = store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2000)
        try:
            with pytest.raises(sqlite.StorageError, match="limit"):
                store._write_chunked(
                    sqlite._metadata(f), io.BytesIO(raw), len(raw), digest
                )
        finally:
            store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, old)
        store.db.execute("ROLLBACK")
        store.db.execute("BEGIN IMMEDIATE")
        store.db.execute(sqlite._CHUNKS)
        store.db.execute("COMMIT")
        pages = store.db.execute("PRAGMA page_count").fetchone()[0]
        store.db.execute(f"PRAGMA max_page_count={pages}")
        try:
            store.db.execute("BEGIN IMMEDIATE")
            with pytest.raises(
                sqlite.StorageError, match=r"stage=sqlite.chunk.insert.*full"
            ):
                store._write_chunked(
                    sqlite._metadata(f),
                    io.BytesIO(raw),
                    len(raw),
                    digest,
                    chunk_size=8192,
                )
        finally:
            if store.db.in_transaction:
                store.db.execute("ROLLBACK")
            store.db.execute("PRAGMA max_page_count=1073741823")


@pytest.mark.parametrize("limit", [4096, None])
def test_chunk_writer_caps_read_size(tmp_path, limit):
    class TrackingInput(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.requested = []

        def read(self, size=-1):
            self.requested.append(size)
            return super().read(size)

    f = tflow.tflow()
    raw = b"x" * (sqlite._MAX_CHUNK + 100)
    source = TrackingInput(raw)
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        store.db.execute("BEGIN IMMEDIATE")
        if limit is not None:
            previous = store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
        try:
            store._write_chunked(
                sqlite._metadata(f),
                source,
                len(raw),
                hashlib.sha256(raw).digest(),
                chunk_size=10**9,
            )
        finally:
            if limit is not None:
                store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, previous)
        store.db.execute("ROLLBACK")
    expected = (limit - 1024) // 2 if limit else sqlite._MAX_CHUNK
    assert max(source.requested) == expected


def test_chunked_flow_binding_error_is_sanitized(tmp_path):
    f = tflow.tflow()
    raw = sqlite.tnetstring.dumps(f.get_state())
    metadata = (object(), *sqlite._metadata(f)[1:])
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        store.db.execute("BEGIN IMMEDIATE")
        with pytest.raises(
            sqlite.StorageError, match=r"stage=sqlite.flow.insert.*ProgrammingError"
        ) as exc:
            store._write_chunked(
                metadata, io.BytesIO(raw), len(raw), hashlib.sha256(raw).digest()
            )
        assert "not supported" not in str(exc.value)
        store.db.execute("ROLLBACK")


def test_roundtrip_and_duplicate(tmp_path):
    path = tmp_path / "flows.db"
    flows = tflow.tflows()
    expected = [f.get_state() for f in flows]
    with sqlite.SQLiteFlowStore(path) as store:
        for i, f in enumerate(flows, 1):
            assert store.write(f.get_state()) == i
        assert store.write(flows[0].get_state()) == 1
        flows[0].comment = "later"
        with pytest.raises(sqlite.StorageError, match="conflict"):
            store.write(flows[0].get_state())
        with sqlite.SQLiteFlowReader(path) as reader:
            assert [x.sequence for x in reader.newest(2)] == list(
                range(len(flows), len(flows) - 2, -1)
            )
            assert reader.get_flow(flows[0].id).get_state() == expected[0]
            assert reader.get_flow("missing") is None
    with sqlite.SQLiteFlowReader(path) as reader:
        assert [reader.get_flow(f.id).get_state() for f in flows] == expected
        assert [x.sequence for x in reader.older(3, 10)] == [2, 1]


def test_payload_helper_updates_sequence(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        sequence = store.write(f.get_state())
        f.comment = "updated"
        store.db.execute("BEGIN IMMEDIATE")
        assert (
            store._write_payload(f, sqlite.tnetstring.dumps(f.get_state()), sequence)
            == sequence
        )
        store.db.execute("COMMIT")
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(f.id).comment == "updated"
            assert reader.newest(1)[0].sequence == sequence


def test_read_only_validation_of_empty_database(tmp_path):
    path = tmp_path / "db"
    path.touch()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        sqlite._validate(db, allow_empty=True)
        with pytest.raises(sqlite.StorageError, match="schema"):
            sqlite._validate(db)
    assert path.stat().st_size == 0
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unrelated (keep)")
        with pytest.raises(sqlite.StorageError, match="schema"):
            sqlite._validate(db, allow_empty=True)


def test_close_empty_writer_before_start(tmp_path):
    path = tmp_path / "db"
    start: Future[None] = Future()
    writer = sqlite.SQLiteFlowWriter(path, after=start)
    writer.close()
    start.set_result(None)
    writer.closed.result(timeout=10)
    writer.ready.result(timeout=10)
    assert not path.exists()


def test_conflicting_snapshot_after_reopen_and_writer_recovery(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        assert store.write(f.get_state()) == 1
    writer = sqlite.SQLiteFlowWriter(path)
    try:
        writer.ready.result(timeout=10)
        assert writer.submit(f).result(timeout=10) == 1
        f.comment = "sensitive body content"
        with pytest.raises(sqlite.StorageError, match=f.id) as error:
            writer.submit(f).result(timeout=10)
        assert "conflict" in str(error.value)
        assert "sensitive body content" not in str(error.value)
        assert writer.submit(tflow.tflow()).result(timeout=10) == 2
    finally:
        writer.close().result(timeout=10)
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.get_flow(f.id).comment != f.comment


def test_untrusted_writable_directory_rejected(tmp_path):
    directory = tmp_path / "shared"
    directory.mkdir(mode=0o777)
    directory.chmod(0o777)
    path = directory / "db"
    with pytest.raises(sqlite.StorageError, match="directory"):
        sqlite.SQLiteFlowStore(path)
    assert not path.exists()


def test_unsafe_paths_and_sidecars_rejected(tmp_path, monkeypatch):
    with pytest.raises(sqlite.StorageError, match="directory"):
        sqlite.SQLiteFlowStore(tmp_path / ".." / "db")
    path = tmp_path / "db"
    path.touch()
    fstat = os.fstat

    def unowned(fd):
        info = fstat(fd)

        class Stat:
            st_mode = info.st_mode
            st_uid = os.geteuid() + 1

        return Stat()

    with monkeypatch.context() as patch:
        patch.setattr(sqlite.os, "fstat", unowned)
        with pytest.raises(sqlite.StorageError, match="not owned"):
            sqlite.SQLiteFlowStore(path)
    (tmp_path / "db-wal").mkdir()
    with pytest.raises(sqlite.StorageError, match="sidecar"):
        sqlite.SQLiteFlowStore(path)


def test_symlinked_ancestor_and_shared_sticky_parent_rejected(tmp_path):
    directory = tmp_path / "real"
    directory.mkdir()
    (tmp_path / "alias").symlink_to(directory, target_is_directory=True)
    with pytest.raises(sqlite.StorageError, match="directory"):
        sqlite.SQLiteFlowStore(tmp_path / "alias" / "db")
    directory.chmod(0o1777)
    with pytest.raises(sqlite.StorageError, match="directory"):
        sqlite.SQLiteFlowStore(directory / "db")
    assert not (directory / "db").exists()


def test_duplicate_compares_uncompressed_bytes(tmp_path):
    path = tmp_path / "db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
        raw = sqlite.tnetstring.dumps(f.get_state())
        store.db.execute(
            "UPDATE flows SET payload=?", (sqlite.zstd.compress(raw, level=1),)
        )
        assert store.write(f.get_state()) == 1


def test_actual_sqlite_full_recovers(tmp_path):
    path = tmp_path / "db"
    first, failed, last = (tflow.tflow() for _ in range(3))
    failed.request.raw_content = os.urandom(128 * 1024)
    with sqlite.SQLiteFlowStore(path) as store:
        assert store.write(first.get_state()) == 1
        pages = store.db.execute("PRAGMA page_count").fetchone()[0]
        store.db.execute(f"PRAGMA max_page_count={pages}")
        with pytest.raises(sqlite.StorageError, match="full"):
            store.write(failed.get_state())
        store.db.execute("PRAGMA max_page_count=1073741823")
        assert store.write(last.get_state()) == 2
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(first.id).id == first.id
            assert reader.get_flow(failed.id) is None
            assert reader.get_flow(last.id).id == last.id


def test_corrupt_payload_is_not_empty_flow(tmp_path):
    path = tmp_path / "flows.db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE flows SET payload = ?", (b"corrupt",))
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.newest(1)[0].flow_id == f.id
        with pytest.raises(sqlite.StorageError, match=f.id):
            reader.get_flow(f.id)


def test_deferred_bounded_writer_snapshot_and_close(tmp_path):
    path = tmp_path / "flows.db"
    predecessor = Future()
    writer = sqlite.SQLiteFlowWriter(path, queue_size=1, after=predecessor)
    f = tflow.tflow()
    result = writer.submit(f)
    f.comment = "changed"
    with pytest.raises(sqlite.WriterFull):
        writer.submit(tflow.tflow())
    closed = writer.close()
    assert not closed.done()
    predecessor.set_result(None)
    assert result.result(timeout=10) == 1
    closed.result(timeout=10)
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.get_flow(f.id).comment != "changed"


def test_recovery_after_transaction_failure(tmp_path):
    path = tmp_path / "flows.db"
    with sqlite.SQLiteFlowStore(path) as store:
        store.db.execute(
            "CREATE TRIGGER reject_insert BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT, 'disk full'); END"
        )
        with pytest.raises(sqlite.StorageError, match="disk full"):
            store.write(tflow.tflow().get_state())
        store.db.execute("DROP TRIGGER reject_insert")
        assert store.write(tflow.tflow().get_state()) == 1


def test_invalid_schema_not_modified(tmp_path):
    path = tmp_path / "other.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE unrelated (x INTEGER)")
    before = path.read_bytes()
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowStore(path)
    assert path.read_bytes() == before
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowReader(path)


@pytest.mark.parametrize("interrupted", ["zero", "rolled_back"])
def test_recover_interrupted_empty_initialization(tmp_path, interrupted):
    path = tmp_path / "db"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(fd)
    if interrupted == "rolled_back":
        with closing(sqlite3.connect(path, isolation_level=None)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(sqlite._SCHEMA)
            db.execute(f"PRAGMA application_id={sqlite._APP_ID}")
            db.execute("PRAGMA user_version=1")
            db.execute("ROLLBACK")
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        assert store.write(f.get_state()) == 1
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.get_flow(f.id).id == f.id


def test_schema_initialization_failure_can_be_reopened(tmp_path, monkeypatch):
    path = tmp_path / "db"
    connect = sqlite.sqlite3.connect

    class FailSchemaCommit:
        def __init__(self, *args, **kwargs):
            self.db = connect(*args, **kwargs)

        def execute(self, sql, *args):
            if sql == "COMMIT":
                raise sqlite3.OperationalError("injected init failure")
            return self.db.execute(sql, *args)

        def close(self):
            self.db.close()

    with monkeypatch.context() as patch:
        patch.setattr(sqlite.sqlite3, "connect", FailSchemaCommit)
        with pytest.raises(sqlite.StorageError, match="injected init failure"):
            sqlite.SQLiteFlowStore(path)
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("PRAGMA application_id").fetchone()[0] == 0
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT name FROM sqlite_master").fetchall() == []
    with sqlite.SQLiteFlowStore(path) as store:
        assert store.write(tflow.tflow().get_state()) == 1


@pytest.mark.parametrize("other_schema", [False, True])
def test_initialization_checks_schema_after_acquiring_lock(
    tmp_path, monkeypatch, other_schema
):
    path = tmp_path / "db"
    connect = sqlite3.connect
    blocker = connect(path, isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    attempting = threading.Event()
    outcome = []

    class SignalBegin:
        def __init__(self, *args, **kwargs):
            self.db = connect(*args, **kwargs)

        def execute(self, sql, *args):
            if sql == "BEGIN IMMEDIATE":
                attempting.set()
            return self.db.execute(sql, *args)

        def close(self):
            self.db.close()

    def initialize():
        try:
            with sqlite.SQLiteFlowStore(path):
                outcome.append("initialized")
        except Exception as e:
            outcome.append(e)

    monkeypatch.setattr(sqlite.sqlite3, "connect", SignalBegin)
    worker = threading.Thread(target=initialize, daemon=True)
    worker.start()
    try:
        assert attempting.wait(5)
        if other_schema:
            blocker.execute("CREATE TABLE unrelated (x INTEGER)")
        else:
            blocker.execute(sqlite._SCHEMA)
            blocker.execute(f"PRAGMA application_id={sqlite._APP_ID}")
            blocker.execute("PRAGMA user_version=1")
        blocker.execute("COMMIT")
    finally:
        blocker.close()
        worker.join(10)
    assert not worker.is_alive()
    if other_schema:
        assert len(outcome) == 1 and isinstance(outcome[0], sqlite.StorageError)
        with closing(connect(path)) as db, db:
            assert db.execute("SELECT name FROM sqlite_master").fetchall() == [
                ("unrelated",)
            ]
    else:
        assert outcome == ["initialized"]


@pytest.mark.parametrize("pragma", ["application_id", "user_version"])
def test_empty_database_with_nonzero_version_is_rejected(tmp_path, pragma):
    path = tmp_path / "db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f"PRAGMA {pragma}=42")
    before = path.read_bytes()
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowStore(path)
    assert path.read_bytes() == before


def test_future_schema_rejected_without_modification(tmp_path):
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA user_version=999")
    before = path.read_bytes()
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowStore(path)
    assert path.read_bytes() == before
    with pytest.raises(sqlite.StorageError, match="schema"):
        sqlite.SQLiteFlowReader(path)


def test_http_metadata_and_full_snapshot(tmp_path):
    f = tflow.tflow(resp=True)
    f.request.method = "POST"
    f.request.host = "example.com"
    f.request.path = "/resource?x=1"
    f.request.raw_content = b"abc"
    f.response.status_code = 201
    f.response.raw_content = b"response"
    f.request.headers["X-Test"] = "request-header"
    f.response.headers["X-Test"] = "response-header"
    f.comment = "comment"
    f.marked = ":star:"
    f.metadata["custom"] = ["value"]
    f.backup()
    f.comment = "changed after backup"
    expected = f.get_state()
    missing = tflow.tflow(resp=True)
    missing.request.raw_content = None
    missing.response.raw_content = None
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
        store.write(missing.get_state())
        with sqlite.SQLiteFlowReader(path) as reader:
            absent, metadata = reader.newest(2)
            assert (
                metadata.method,
                metadata.host,
                metadata.path,
                metadata.status_code,
            ) == ("POST", "example.com", "/resource?x=1", 201)
            assert (metadata.request_size, metadata.response_size) == (3, 8)
            assert (absent.request_size, absent.response_size) == (None, None)
            restored = reader.get_flow(f.id)
            assert restored.get_state() == expected
            assert restored.request.headers["X-Test"] == "request-header"
            assert restored.response.headers["X-Test"] == "response-header"
            assert restored.request.raw_content == b"abc"
            assert restored.response.raw_content == b"response"
            assert restored.comment == "changed after backup"
            assert restored.marked == ":star:"
            assert restored.metadata == {**f.metadata}
            assert restored._backup == f._backup
            assert restored.client_conn.get_state() == f.client_conn.get_state()
            assert restored.server_conn.get_state() == f.server_conn.get_state()


def test_large_flow_and_permissions(tmp_path):
    path = tmp_path / "flows.db"
    f = tflow.tflow()
    f.request.raw_content = b"x" * (17 * 1024 * 1024)
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
        assert os.stat(path).st_mode & 0o777 == 0o600
        for suffix in ("-wal", "-shm"):
            assert os.stat(str(path) + suffix).st_mode & 0o777 == 0o600
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(f.id).request.raw_content == f.request.raw_content
            assert reader.newest(1)[0].request_size == len(f.request.raw_content)


def test_cancelled_jobs_and_failed_startup(tmp_path):
    after = Future()
    writer = sqlite.SQLiteFlowWriter(tmp_path / "missing" / "db", after=after)
    first = writer.submit(tflow.tflow())
    cancelled = writer.submit(tflow.tflow())
    try:
        assert not writer.ready.cancel()
        assert not writer.closed.cancel()
        assert not cancelled.cancel()
    finally:
        after.set_result(None)
    with pytest.raises(sqlite.StorageError):
        writer.ready.result(timeout=10)
    with pytest.raises(sqlite.StorageError):
        first.result(timeout=10)
    with pytest.raises(sqlite.StorageError):
        cancelled.result(timeout=10)
    writer.closed.result(timeout=10)
    with pytest.raises(sqlite.StorageError):
        writer.submit(tflow.tflow())


def test_symlink_rejected(tmp_path):
    path = tmp_path / "target"
    path.write_text("untouched")
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(sqlite.StorageError):
        sqlite.SQLiteFlowStore(link)
    assert path.read_text() == "untouched"


@pytest.mark.parametrize(
    "change",
    [
        "version",
        "codec",
        "dictionary",
        "length",
        "trailing",
        "checksum",
        "truncated",
        "state",
        "id",
    ],
)
def test_invalid_payload_variants(tmp_path, change):
    path = tmp_path / "flows.db"
    f = tflow.tflow()
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(f.get_state())
        if change == "version":
            store.db.execute("UPDATE flows SET payload_version=2")
        elif change == "codec":
            store.db.execute("UPDATE flows SET codec='future'")
        elif change == "dictionary":
            store.db.execute("UPDATE flows SET dictionary_id=1")
        elif change == "length":
            store.db.execute("UPDATE flows SET raw_length=raw_length-1")
        elif change in ("trailing", "checksum"):
            payload = store.db.execute("SELECT payload FROM flows").fetchone()[0]
            payload = (
                payload + b"trailing"
                if change == "trailing"
                else payload[:-1] + bytes([payload[-1] ^ 1])
            )
            store.db.execute("UPDATE flows SET payload=?", (payload,))
        elif change == "truncated":
            store.db.execute(
                "UPDATE flows SET payload=substr(payload,1,length(payload)-1)"
            )
        elif change == "state":
            raw = sqlite.tnetstring.dumps([1])
            store.db.execute(
                "UPDATE flows SET payload=?, raw_length=?",
                (sqlite.zstd.compress(raw), len(raw)),
            )
        else:
            store.db.execute("UPDATE flows SET flow_id='different'")
    with sqlite.SQLiteFlowReader(path) as reader:
        with pytest.raises(sqlite.StorageError):
            reader.get_flow("different" if change == "id" else f.id)
        with pytest.raises(ValueError):
            reader.newest(-1)


def test_writer_runs_and_recovers(tmp_path, monkeypatch):
    path = tmp_path / "flows.db"
    original = sqlite.SQLiteFlowStore.write

    def write(store, state):
        if state["comment"] == "fail":
            raise sqlite.StorageError("failed")
        return original(store, state)

    monkeypatch.setattr(sqlite.SQLiteFlowStore, "write", write)
    writer = sqlite.SQLiteFlowWriter(path)
    writer.ready.result(timeout=10)
    f = tflow.tflow()
    f.comment = "fail"
    with pytest.raises(sqlite.StorageError):
        writer.submit(f).result(timeout=10)
    f.comment = "ok"
    assert writer.submit(f).result(timeout=10) == 1
    writer.close().result(timeout=10)
    assert writer.close() is writer.closed


def test_cancel_queued_success(tmp_path):
    after = Future()
    path = tmp_path / "db"
    writer = sqlite.SQLiteFlowWriter(path, after=after)
    f = tflow.tflow()
    receipt = writer.submit(f)
    try:
        assert not receipt.cancel()
        assert not writer.ready.cancel()
        assert not writer.closed.cancel()
    finally:
        writer.close()
        after.set_result(None)
        writer.closed.result(timeout=10)
    assert receipt.result(timeout=10) == 1
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.get_flow(f.id).id == f.id


async def test_asyncio_wrapper_cancellation_does_not_cancel_receipt(tmp_path):
    predecessor = Future()
    path = tmp_path / "db"
    writer = sqlite.SQLiteFlowWriter(path, after=predecessor)
    f = tflow.tflow()
    receipt = writer.submit(f)
    try:
        wrappers = [
            asyncio.wrap_future(future)
            for future in (writer.ready, writer.closed, receipt)
        ]
        for wrapper in wrappers:
            wrapper.cancel()
        await asyncio.sleep(0)
        assert not writer.ready.cancelled()
        assert not writer.closed.cancelled()
        assert not receipt.cancelled()
    finally:
        writer.close()
        predecessor.set_result(None)
        await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(writer.closed)), 10)
    assert receipt.result() == 1
    with sqlite.SQLiteFlowReader(path) as reader:
        assert reader.get_flow(f.id).id == f.id


def test_other_error_paths(tmp_path):
    with pytest.raises(ValueError):
        sqlite.SQLiteFlowWriter(tmp_path / "db", queue_size=0)
    with pytest.raises(sqlite.StorageError):
        sqlite.SQLiteFlowReader(tmp_path)
    (tmp_path / "db-wal").symlink_to(tmp_path / "nope")
    with pytest.raises(sqlite.StorageError):
        sqlite.SQLiteFlowStore(tmp_path / "db")


def test_metadata_error(tmp_path):
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path):
        pass
    reader = sqlite.SQLiteFlowReader(path)
    reader.close()
    with pytest.raises(sqlite.StorageError):
        reader.newest(1)


def test_serialization_error_does_not_expose_payload(tmp_path):
    class Secret:
        def __repr__(self):
            return "sensitive-payload"

    f = tflow.tflow()
    f.metadata["secret"] = Secret()
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        with pytest.raises(sqlite.StorageError) as exc:
            store.write(f.get_state())
        assert "sensitive-payload" not in str(exc.value)


def test_websocket_response_sizes(tmp_path):
    f = tflow.tflow(resp=True, ws=True)
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        store.write(f.get_state())
        with sqlite.SQLiteFlowReader(tmp_path / "db") as reader:
            metadata = reader.newest(1)[0]
            assert metadata.response_size == len(f.response.raw_content) + sum(
                len(m.content) for m in f.websocket.messages if not m.from_client
            )


def test_existing_sidecars(tmp_path):
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path) as first:
        first.write(tflow.tflow().get_state())
        with sqlite.SQLiteFlowStore(path) as second:
            assert second.write(tflow.tflow().get_state()) == 2


def test_connection_errors(tmp_path, monkeypatch):
    path = tmp_path / "db"
    with sqlite.SQLiteFlowStore(path):
        pass

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("connection failed")

    monkeypatch.setattr(sqlite.sqlite3, "connect", fail)
    with pytest.raises(sqlite.StorageError, match="connection failed"):
        sqlite.SQLiteFlowStore(path)
    with pytest.raises(sqlite.StorageError, match="connection failed"):
        sqlite.SQLiteFlowReader(path)


def test_worker_close_error(tmp_path, monkeypatch):
    original = sqlite.SQLiteFlowStore.close

    def close(store):
        original(store)
        raise sqlite.StorageError("close failed")

    monkeypatch.setattr(sqlite.SQLiteFlowStore, "close", close)
    writer = sqlite.SQLiteFlowWriter(tmp_path / "db")
    writer.ready.result(timeout=10)
    with pytest.raises(sqlite.StorageError, match="close failed"):
        writer.close().result(timeout=10)


def test_wal_unavailable(tmp_path, monkeypatch):
    connect = sqlite.sqlite3.connect

    class Connection:
        def __init__(self, *args, **kwargs):
            self.db = connect(*args, **kwargs)

        def execute(self, sql, *args):
            if sql == "PRAGMA journal_mode=WAL":
                return self.db.execute("SELECT 'delete'")
            return self.db.execute(sql, *args)

        def close(self):
            self.db.close()

    monkeypatch.setattr(sqlite.sqlite3, "connect", Connection)
    with pytest.raises(sqlite.StorageError, match="WAL"):
        sqlite.SQLiteFlowStore(tmp_path / "db")


def test_commit_failure_rolls_back_and_recovers(tmp_path):
    path = tmp_path / "db"
    first, failed, last = (tflow.tflow() for _ in range(3))
    with sqlite.SQLiteFlowStore(path) as store:
        assert store.write(first.get_state()) == 1
        real = store.db

        class FailCommit:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql == "COMMIT":
                    raise sqlite3.OperationalError("injected commit failure")
                return real.execute(sql, *args)

        store.db = FailCommit()
        with pytest.raises(sqlite.StorageError, match="commit failure"):
            store.write(failed.get_state())
        store.db = real
        assert not real.in_transaction
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(first.id).id == first.id
            assert reader.get_flow(failed.id) is None
        assert store.write(last.get_state()) == 2


def test_rollback_failure_is_reported_as_storage_error(tmp_path):
    with sqlite.SQLiteFlowStore(tmp_path / "db") as store:
        real = store.db

        class FailRollback:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql in ("COMMIT", "ROLLBACK"):
                    raise sqlite3.OperationalError(f"{sql} failed")
                return real.execute(sql, *args)

        store.db = FailRollback()
        try:
            with pytest.raises(sqlite.StorageError, match="rollback"):
                store.write(tflow.tflow().get_state())
            with pytest.raises(sqlite.StorageError, match="previous rollback failed"):
                store.write(tflow.tflow().get_state())
        finally:
            store.db = real
            if real.in_transaction:
                real.execute("ROLLBACK")


def test_fifo_path_rejected_without_blocking(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)
    finished = threading.Event()
    errors = []

    def open_fifo():
        try:
            sqlite.SQLiteFlowReader(path)
        except Exception as e:
            errors.append(e)
        finally:
            finished.set()

    thread = threading.Thread(target=open_fifo, daemon=True)
    thread.start()
    assert finished.wait(5)
    assert isinstance(errors[0], sqlite.StorageError)


def test_sqlite_length_limit_rollback_and_recovery(tmp_path):
    path = tmp_path / "db"
    first, failed, last = (tflow.tflow() for _ in range(3))
    failed.request.raw_content = os.urandom(8192)
    with sqlite.SQLiteFlowStore(path) as store:
        store.write(first.get_state())
        old_limit = store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
        try:
            with pytest.raises(sqlite.StorageError, match="too big"):
                store.write(failed.get_state())
        finally:
            store.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, old_limit)
        assert store.write(last.get_state()) == 2
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(first.id).id == first.id
            assert reader.get_flow(failed.id) is None
            assert reader.get_flow(last.id).id == last.id


def test_reopen_keyset_and_query_plans(tmp_path):
    path = tmp_path / "db"
    flows = [tflow.tflow() for _ in range(4)]
    with sqlite.SQLiteFlowStore(path) as store:
        for f in flows[:3]:
            store.write(f.get_state())
        assert store.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert store.db.execute("PRAGMA synchronous").fetchone()[0] == 2
    with sqlite.SQLiteFlowStore(path) as store:
        statements = []
        store.db.set_trace_callback(statements.append)
        with sqlite.SQLiteFlowReader(path) as reader:
            page = reader.newest(2)
            assert [m.sequence for m in page] == [3, 2]
            assert store.write(flows[3].get_state()) == 4
            assert [m.sequence for m in reader.older(page[-1].sequence, 10)] == [1]
            assert [m.sequence for m in reader.newest(10)] == [4, 3, 2, 1]
            plan_id = reader.db.execute(
                "EXPLAIN QUERY PLAN SELECT payload FROM flows WHERE flow_id=?",
                (flows[0].id,),
            ).fetchone()[3]
            plan_seq = reader.db.execute(
                "EXPLAIN QUERY PLAN SELECT sequence FROM flows WHERE sequence < ? ORDER BY sequence DESC LIMIT ?",
                (3, 2),
            ).fetchone()[3]
            assert "INDEX" in plan_id
            assert "INTEGER PRIMARY KEY" in plan_seq
        store.write(tflow.tflow().get_state())
        assert sum(s == "BEGIN IMMEDIATE" for s in statements) == 2
        assert sum(s == "COMMIT" for s in statements) == 2


@pytest.mark.parametrize("stage", ["compress", "commit"])
async def test_worker_does_not_block_event_loop(tmp_path, monkeypatch, stage):
    path = tmp_path / "db"
    entered = threading.Event()
    release = threading.Event()
    original_compress = sqlite.zstd.compress
    original_write = sqlite.SQLiteFlowStore.write

    def block():
        entered.set()
        if not release.wait(10):
            raise TimeoutError("test barrier timed out")

    def compress(*args, **kwargs):
        if stage == "compress":
            block()
        return original_compress(*args, **kwargs)

    def write(store, state):
        real = store.db

        class Connection:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql == "COMMIT" and stage == "commit":
                    block()
                return real.execute(sql, *args)

        store.db = Connection()
        try:
            return original_write(store, state)
        finally:
            store.db = real

    monkeypatch.setattr(sqlite.zstd, "compress", compress)
    monkeypatch.setattr(sqlite.SQLiteFlowStore, "write", write)
    writer = sqlite.SQLiteFlowWriter(path)
    try:
        await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(writer.ready)), 10)
        f = tflow.tflow()
        receipt = writer.submit(f)
        assert await asyncio.wait_for(asyncio.to_thread(entered.wait, 5), 10)
        heartbeat = asyncio.Event()
        asyncio.get_running_loop().call_soon(heartbeat.set)
        await asyncio.wait_for(heartbeat.wait(), 5)
        assert not receipt.done()
        with sqlite.SQLiteFlowReader(path) as reader:
            assert reader.get_flow(f.id) is None
        release.set()
        assert (
            await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(receipt)), 10)
            == 1
        )
    finally:
        release.set()
        await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(writer.close())), 10)
