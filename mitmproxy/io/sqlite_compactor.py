"""Periodic, opportunistic compaction for block or fragment flow databases."""

import logging
import sqlite3
import threading
import time
from concurrent.futures import Future
from contextlib import closing
from pathlib import Path

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_blocks

_ROWS = 512
_MIB = 1024 * 1024
_INTERVAL = 60
_UNPROFITABLE_RETRY = 60 * 60
_ELIGIBLE = """payload_version=1 AND codec='zstd' AND dictionary_id IS NULL
    AND timestamp<? AND typeof(raw_length)='integer' AND raw_length BETWEEN 1 AND 16777216
    AND typeof(payload)='blob' AND length(payload)<=17825792"""


def _unchanged(
    db: sqlite3.Connection,
    cutoff: float,
    members: list[tuple[int, bytes]],
    originals: dict[int, bytes],
) -> bool:
    return all(
        db.execute(
            f"SELECT 1 FROM flows WHERE sequence=? AND {_ELIGIBLE} AND raw_length=? AND payload=?",
            (seq, cutoff, len(raw), originals[seq]),
        ).fetchone()
        for seq, raw in members
    )


def _highwater(db: sqlite3.Connection) -> int:
    return db.execute(
        """SELECT coalesce(max(seq), 0) FROM sqlite_sequence
           WHERE name='flow_fragment_packs' COLLATE NOCASE"""
    ).fetchone()[0]


class Compactor:
    def __init__(self, path: Path, settings: tuple[int, tuple[str, ...]]):
        self.path = path
        self.settings = settings
        self.closed: Future[None] = Future()
        self._stop = threading.Event()
        self._after: int | None = None
        self._singleton: int | None = None
        self._sweep_end: int | None = None
        self._retry_after = 0.0

    def start(self, ready: Future[None]) -> None:
        if self._stop.is_set() or ready.exception():
            self.closed.set_result(None)
        else:
            try:
                threading.Thread(target=self._run, name="sqlite-compactor").start()
            except Exception as e:
                logging.warning(
                    "Could not start SQLite compactor at %s: %s", self.path, e
                )
                self.closed.set_result(None)

    def close(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        try:
            delay = _INTERVAL
            while not self._stop.wait(delay):
                delay = _INTERVAL
                try:
                    if self.compact():
                        delay = 1
                except Exception as e:
                    logging.warning("SQLite compaction failed at %s: %s", self.path, e)
        finally:
            self.closed.set_result(None)

    def compact(self) -> bool:
        """Visit one bounded sequence window. Return whether to continue soon."""
        checkpoint = self._after, self._singleton, self._sweep_end, self._retry_after
        try:
            return self._compact_window()
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 255 not in (
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
            ):
                raise
            self._after, self._singleton, self._sweep_end, self._retry_after = (
                checkpoint
            )
            return True

    def _compact_window(self) -> bool:
        uri = self.path.as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            tables = db.execute(
                """SELECT lower(name) FROM sqlite_master WHERE type='table' AND
                   name COLLATE NOCASE IN ('flow_fragment_packs','flow_payload_blocks')"""
            ).fetchall()
            if not tables:
                return False
            size, keys = self.settings
            if self._sweep_end is None:
                if time.monotonic() >= self._retry_after:
                    self._after = None
                    self._retry_after = 0.0  # Full sweep in progress.
                self._sweep_end = db.execute(
                    "SELECT coalesce(max(sequence), 0) FROM flows"
                ).fetchone()[0]
            cutoff = time.time() - 3600
            remaining = size * _MIB
            rows = []
            originals = {}
            lower = "AND sequence>?" if self._after is not None else ""
            # Limit scanned rows too, including already compacted and recent flows.
            cursor = db.execute(
                f"""SELECT sequence,raw_length,CASE WHEN {_ELIGIBLE} THEN payload END
                    FROM flows WHERE sequence=? AND sequence<=?
                    UNION ALL
                    SELECT sequence,raw_length,CASE WHEN {_ELIGIBLE} THEN payload END
                    FROM flows WHERE sequence<=? {lower}
                    ORDER BY sequence LIMIT ?""",
                (
                    cutoff,
                    self._singleton,
                    self._sweep_end,
                    cutoff,
                    self._sweep_end,
                    *((self._after,) if lower else ()),
                    _ROWS + int(self._singleton is not None),
                ),
            )
            scanned = 0
            with closing(cursor):
                for sequence, length, payload in cursor:
                    if self._stop.is_set():
                        return False
                    if payload is not None and length > remaining:
                        break
                    if sequence != self._singleton:
                        self._after = sequence
                        scanned += 1
                    if payload is not None:
                        remaining -= length
                        try:
                            raw = sqlite._decode_frame(payload, length)
                        except (ValueError, sqlite.zstd.ZstdError):
                            logging.warning(
                                "Invalid SQLite payload at sequence %d", sequence
                            )
                            continue
                        rows.append((sequence, raw))
                        originals[sequence] = payload
                else:
                    if scanned < _ROWS:
                        # Poll only new sequences between hourly historical sweeps.
                        if self._retry_after == 0.0:
                            self._retry_after = time.monotonic() + _UNPROFITABLE_RETRY
                        self._singleton = None
                        self._sweep_end = None

            self._singleton = None
            if len(rows) == 1 and self._sweep_end is not None:
                self._singleton = rows[0][0]
            elif rows and ("flow_fragment_packs",) in tables:
                self._compact_fragments(db, cutoff, rows, originals)
                if self._stop.is_set():
                    return False
            elif rows:
                for compressed, members in sqlite_blocks.pack(rows, size, keys):
                    if self._stop.is_set():
                        return False
                    if compressed is None or len(compressed) > sqlite._MAX_BLOCK:
                        continue
                    if len(compressed) + 48 * len(members) >= sum(
                        len(originals[seq]) for seq, _ in members
                    ):
                        continue
                    # Take the writer lock only for one already-compressed block.
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        if not _unchanged(db, cutoff, members, originals):
                            continue
                        refs = sqlite_blocks.store_block(db, compressed, members)
                        db.executemany(
                            """UPDATE flows SET payload_version=3,codec='zstd-block',payload=?
                               WHERE sequence=?""",
                            ((refs[seq], seq) for seq, _ in members),
                        )
            return self._sweep_end is not None

    def _compact_fragments(
        self,
        db: sqlite3.Connection,
        cutoff: float,
        rows: list[tuple[int, bytes]],
        originals: dict[int, bytes],
    ) -> None:
        from mitmproxy.io import sqlite_fragments

        # Recipes embed pack IDs. Allocate them optimistically for this window.
        highwater = _highwater(db)
        with closing(sqlite3.connect(":memory:")) as scratch:
            scratch.execute(sqlite_fragments.SCHEMA)
            scratch.execute(
                "INSERT INTO sqlite_sequence(name,seq) VALUES ('flow_fragment_packs',?)",
                (highwater,),
            )
            writer = sqlite_fragments.Writer(scratch, level=9)
            recipes = []
            for seq, raw in rows:
                if self._stop.is_set():
                    return
                recipes.append((writer.add((raw,)), seq))
            writer.finish()
            packed = scratch.execute(
                "SELECT coalesce(sum(length(payload)),0) FROM flow_fragment_packs"
            ).fetchone()[0]
            if self._stop.is_set() or packed + sum(
                len(recipe) for recipe, _ in recipes
            ) >= sum(map(len, originals.values())):
                return

            reader = sqlite_fragments.Reader(scratch)
            for (recipe, _), (_, raw) in zip(recipes, rows, strict=True):
                if b"".join(reader.iter_raw(recipe, len(raw))) != raw:
                    raise ValueError("Fragment roundtrip mismatch")

            with db:
                db.execute("BEGIN IMMEDIATE")
                if _highwater(db) != highwater or not _unchanged(
                    db, cutoff, rows, originals
                ):
                    return
                db.executemany(
                    "INSERT INTO flow_fragment_packs(pack_id,raw_length,payload,refs) VALUES (?,?,?,?)",
                    scratch.execute(
                        "SELECT pack_id,raw_length,payload,refs FROM flow_fragment_packs"
                    ),
                )
                db.executemany(
                    """UPDATE flows SET payload_version=4,codec='zstd-cdc',dictionary_id=NULL,
                       payload=? WHERE sequence=?""",
                    recipes,
                )
