"""Copy and verify SQLite flows within caller-managed transactions."""

import hashlib
import os
import sqlite3
import tempfile
import uuid
from collections.abc import Iterable
from collections.abc import Iterator
from contextlib import closing
from contextlib import contextmanager
from pathlib import Path

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_batch
from mitmproxy.io import sqlite_blocks
from mitmproxy.io import sqlite_fragments
from mitmproxy.io.sqlite_progress import Progress

_MAX_MEMBER = 16 * 1024**2
_INSERT = "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"


BUILDING = 0x53544732
CDC = "@cdc8"  # Reserved checkpoint key, not a v3 grouping option.
REF_INDEX = (
    "CREATE INDEX flows_block_ref ON flows(substr(payload,1,8)) WHERE payload_version=3"
)


def initialize(
    src: sqlite3.Connection, dst: sqlite3.Connection, settings: tuple
) -> None:
    with src, dst:
        src.execute("BEGIN")
        sqlite._validate(src)
        if has_fragments(src) and settings[3] != CDC:
            raise ValueError("A fragment store requires --cdc")
        revision = sqlite._read_revision(src)
        if not revision or src.execute("PRAGMA journal_mode").fetchone() != ("wal",):
            raise ValueError("Live conversion requires WAL and flow revisions")
        if bool(
            src.execute(
                "SELECT 1 FROM sqlite_master WHERE name='flow_payload_blocks' COLLATE NOCASE"
            ).fetchone()
        ) != bool(settings[4]):
            raise ValueError("Use --repack exactly when the source is block-enabled")
        end = src.execute("SELECT max(sequence) FROM flows").fetchone()[0]
        # Estimate only: deleted sequences leave gaps. Never scan for a progress bar.
        total = max(0, end or 0)
        dst.execute("BEGIN EXCLUSIVE")
        dst.execute(f"PRAGMA application_id={BUILDING}")
        dst.execute("PRAGMA user_version=1")
        for sql in (sqlite._SCHEMA, sqlite._BLOCKS, REF_INDEX):
            dst.execute(sql)
        if settings[3] == CDC:
            dst.execute(sqlite_fragments.SCHEMA)
        if src.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_payload_chunks'"
        ).fetchone():
            dst.execute(sqlite._CHUNKS)
        dst.execute(
            "CREATE TABLE compact_checkpoint(source,size,level,keys,repack,identity,base,terminal,total,last,completed,nbytes,seen)"
        )
        dst.execute(
            "INSERT INTO compact_checkpoint VALUES (?,?,?,?,?,?,?,?,?,NULL,0,0,?)",
            (*settings, *revision, end, total, revision[1]),
        )


@contextmanager
def _snapshot(source: Path | sqlite3.Connection):
    if isinstance(source, Path):
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            yield db
    else:
        with source:
            source.execute("BEGIN")
            yield source


def sync(path: Path, dst: sqlite3.Connection, settings: tuple, progress: Progress):
    resume(path, dst, settings, progress)
    if dst.execute("SELECT 1 FROM sqlite_master WHERE name='compact_delta'").fetchone():
        reconcile(path, dst, settings, progress)
    return reconcile(path, dst, settings, progress)


@contextmanager
def _scratch(dst):
    # A single chunked record may exceed available tmpfs space.
    filename = dst.execute("PRAGMA database_list").fetchone()[2]
    with tempfile.TemporaryDirectory(
        dir=Path(filename).parent if filename else None
    ) as work:
        path = Path(work) / "batch.db"
        with closing(sqlite3.connect(path)) as batch:
            if os.name == "posix":
                # Disposable, single-transaction scratch: release space even on SIGKILL.
                batch.execute("PRAGMA journal_mode=OFF")
                batch.execute("BEGIN EXCLUSIVE")
                path.unlink()
            yield batch


def reset_conversion_journal(dst: sqlite3.Connection) -> None:
    # Old history cursors describe different payload versions, even at the same revision.
    if sqlite._read_revision(dst):
        dst.execute("UPDATE flow_revision SET database_id=?", (uuid.uuid4().hex,))
        if dst.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_changes'"
        ).fetchone():
            dst.execute("DELETE FROM flow_changes")
            dst.execute(
                "UPDATE flow_change_state SET floor=(SELECT revision FROM flow_revision),watermark=0,pending_gap=0"
            )


def resume(
    source: Path | sqlite3.Connection,
    dst: sqlite3.Connection,
    settings: tuple,
    progress: Progress,
) -> tuple[str, int]:
    size = settings[1]
    while True:
        with dst, _scratch(dst) as batch:
            dst.execute("BEGIN EXCLUSIVE")
            (state,) = dst.execute("SELECT * FROM compact_checkpoint")
            if state[:5] != settings:
                raise ValueError("Checkpoint does not match source and packing options")
            if has_fragments(dst) != (settings[3] == CDC):
                raise ValueError("Checkpoint storage format mismatch")
            identity, base, end, total, after, count, nbytes, seen = state[5:]
            progress.checkpoint(after, count, total, nbytes)
            progress.phase = "capture"
            with _snapshot(source) as src:
                revision = sqlite._read_revision(src)
                if not revision or revision[0] != identity or revision[1] < seen:
                    raise ValueError("Unrelated or rewound source")
                progress.resumable = True
                if end is None:
                    return identity, base
                ids = sqlite_batch.capture(src, batch, after, end, size, progress)
            if not ids:
                seen = _confirm_exhausted(
                    source, identity, revision[1], end, after, "Historical capture"
                )
                dst.execute(
                    "UPDATE compact_checkpoint SET terminal=NULL,seen=?", (seen,)
                )
                return identity, base
            _apply(batch, dst, settings, progress, ids, historical=True)
            nbytes += batch.execute("SELECT sum(raw_length) FROM flows").fetchone()[0]
            dst.execute(
                "UPDATE compact_checkpoint SET last=?,completed=?,nbytes=?,seen=?",
                (max(ids), count + len(ids), nbytes, revision[1]),
            )


def _apply(batch, dst, settings, progress, ids, *, historical=False):
    _, size, level, groups, _ = settings
    keys = groups.split(",") if groups else ()
    progress.phase = "compress"
    # An ID may have moved across batch boundaries in either direction.
    stale = {
        i
        for seq, fid in batch.execute("SELECT sequence,flow_id FROM flows")
        if seq in ids
        for (i,) in dst.execute("SELECT sequence FROM flows WHERE flow_id=?", (fid,))
    }
    remove(dst, stale if historical else stale | ids)
    if (
        not has_chunks(dst)
        and batch.execute("SELECT 1 FROM flow_payload_chunks LIMIT 1").fetchone()
    ):
        dst.execute(sqlite._CHUNKS)
    copy_flows(
        batch, dst, size, keys, level, None if historical else ids, progress=progress
    )
    verify_flows(batch, dst, ids, progress=progress)


def has_fragments(db: sqlite3.Connection) -> bool:
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_fragment_packs' COLLATE NOCASE"
        ).fetchone()
    )


def has_chunks(db: sqlite3.Connection) -> bool:
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_payload_chunks'"
        ).fetchone()
    )


def remove(dst: sqlite3.Connection, selection: set[int]) -> None:
    if has_fragments(dst):
        for i in selection:
            for (recipe,) in dst.execute(
                "SELECT payload FROM flows WHERE sequence=? AND payload_version=4", (i,)
            ):
                sqlite_fragments.release(dst, recipe)
    candidates = {
        ref[:8]
        for i in selection
        for (ref,) in dst.execute(
            "SELECT payload FROM flows WHERE sequence=? AND payload_version=3", (i,)
        )
    }
    if has_chunks(dst):
        dst.executemany(
            "DELETE FROM flow_payload_chunks WHERE sequence=?",
            ((i,) for i in selection),
        )
    dst.executemany("DELETE FROM flows WHERE sequence=?", ((i,) for i in selection))
    dst.executemany(
        "DELETE FROM flow_payload_blocks WHERE block_id=? AND NOT EXISTS (SELECT 1 FROM flows WHERE payload_version=3 AND substr(payload,1,8)=?)",
        ((int.from_bytes(ref, "big"), ref) for ref in candidates),
    )


def changes(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    previous: tuple[str, int] | None = None,
    *,
    deferred_ids: set[str] | None = None,
    progress: Progress | None = None,
) -> set[int] | None:
    current = sqlite._read_revision(src)
    previous = previous or sqlite._read_revision(dst)
    if (
        not current
        or not previous
        or current[0] != previous[0]
        or current[1] < previous[1]
    ):
        raise ValueError("Missing, unrelated or rewound source revision")
    if src.execute(
        "SELECT 1 FROM sqlite_master WHERE name='flow_change_state'"
    ).fetchone():
        floor = src.execute("SELECT floor FROM flow_change_state").fetchone()[0]
        if floor <= previous[1]:
            affected = set()
            old_ids = set()
            cursor = previous[1]
            for rev, old, seq in src.execute(
                "SELECT revision,old_flow_id,sequence FROM flow_changes WHERE revision>? ORDER BY revision",
                (cursor,),
            ):
                if rev != cursor + 1:
                    break
                cursor = rev
                if old is not None:
                    old_ids.add(old)
                if seq is not None:
                    affected.add(seq)
            if cursor == current[1]:
                if deferred_ids is None:
                    affected.update(_resolve_ids(dst, old_ids))
                    return _differences(src, dst, affected, progress)
                deferred_ids.update(old_ids)
                return affected
    # Expired log or legacy revision-only store. Repack only logical differences.
    if deferred_ids is not None:
        return None
    return _differences(src, dst, None, progress)


def _differences(src, dst, selection, progress):
    if progress:
        progress.reset("compare-destination")
    before = dict(_digests(dst, selection, progress))
    if progress:
        progress.reset("compare-source")
    after = dict(_digests(src, selection, progress))
    return {i for i in before.keys() | after.keys() if before.get(i) != after.get(i)}


def _resolve_ids(dst, old_ids):
    for old in old_ids:
        for (seq,) in dst.execute("SELECT sequence FROM flows WHERE flow_id=?", (old,)):
            yield seq


def _delta_revision(src, identity, seen):
    revision = sqlite._read_revision(src)
    if not revision or revision[0] != identity or revision[1] < seen:
        raise ValueError("Unrelated or rewound source")
    return revision[1]


def _confirm_exhausted(source, identity, seen, terminal, last, phase):
    with _snapshot(source) as check:
        seen = _delta_revision(check, identity, seen)
        maximum = check.execute(
            "SELECT max(sequence) FROM flows WHERE sequence<=?", (terminal,)
        ).fetchone()[0]
        if maximum is not None and (last is None or maximum > last):
            raise ValueError(f"{phase} incomplete after {last}")
        return seen


def _inventory(left, right, progress):
    # Only the prefix through the earlier page boundary is known on both sides.
    last = min((page[-1][0] for page in (left, right) if page), default=None)
    for (seq,) in left:
        if seq <= last:
            progress.observe(seq, 0)
    return last, [row for row in set(left) ^ set(right) if row[0] <= last]


def _enumerate_pending(source, dst, identity, seen, total, progress):
    scans = list(
        dst.execute("SELECT side,terminal,last FROM compact_scan ORDER BY rowid")
    )
    for side, terminal, last in scans:
        progress.reset("inventory" if side == "inventory" else f"pending-{side}")
        while True:
            lower = "AND sequence>?" if last is not None else ""
            query = f"SELECT sequence FROM flows WHERE sequence<=? {lower} ORDER BY sequence LIMIT 2048"
            args = (terminal, last) if lower else (terminal,)
            with _snapshot(source) as src:
                db = dst if side == "destination" else src
                seen = _delta_revision(src, identity, seen)
                page = list(db.execute(query, args))
            if not page and side != "destination":
                seen = _confirm_exhausted(
                    source, identity, seen, terminal, last, progress.phase
                )
            with dst:
                dst.execute("BEGIN EXCLUSIVE")
                if side == "inventory":
                    last, page = _inventory(
                        page, list(dst.execute(query, args)), progress
                    )
                else:
                    last = page[-1][0] if page else None
                    for (seq,) in page:
                        progress.observe(seq, 0)
                if last is not None:
                    total += dst.executemany(
                        "INSERT OR IGNORE INTO compact_pending VALUES (?)", page
                    ).rowcount
                    dst.execute(
                        "UPDATE compact_scan SET last=? WHERE side=?", (last, side)
                    )
                else:
                    dst.execute("DELETE FROM compact_scan WHERE side=?", (side,))
                dst.execute(
                    "UPDATE compact_checkpoint SET total=?,seen=?", (total, seen)
                )
            if last is None:
                break
    return seen, total


def reconcile(
    source: Path | sqlite3.Connection,
    dst: sqlite3.Connection,
    settings: tuple,
    progress: Progress,
) -> tuple[str, int]:
    """Finish one durable delta after resume, leaving the stage BUILDING."""
    progress.reset("delta")
    with dst:
        dst.execute("BEGIN EXCLUSIVE")
        (state,) = dst.execute("SELECT * FROM compact_checkpoint")
        identity, base, end, total, after, count, nbytes, seen = state[5:]
        if (
            state[:5] != settings
            or end is not None
            or dst.execute("PRAGMA application_id").fetchone() != (BUILDING,)
        ):
            raise ValueError("Expected a resumed BUILDING checkpoint")
        dst.execute("CREATE TABLE IF NOT EXISTS compact_delta(target, fallback)")
        delta = dst.execute("SELECT target,fallback FROM compact_delta").fetchone()
        with _snapshot(source) as src:
            seen = _delta_revision(src, identity, seen)
            if delta:
                target, fallback = delta
            else:
                target = seen
                old_ids: set[str] = set()
                affected = changes(src, dst, (identity, base), deferred_ids=old_ids)
                end = src.execute("SELECT max(sequence) FROM flows").fetchone()[0]
                fallback = affected is None
        # Older interrupted deltas already populated pending in one transaction.
        dst.execute("CREATE TABLE IF NOT EXISTS compact_scan(side,terminal,last)")
        if not delta:
            dst.execute("INSERT INTO compact_delta VALUES (?,?)", (target, fallback))
            dst.execute("CREATE TABLE compact_pending(sequence INTEGER PRIMARY KEY)")
            if affected is None:
                dst.execute("INSERT INTO compact_scan VALUES ('source',?,NULL)", (end,))
                dst.execute(
                    "INSERT INTO compact_scan SELECT 'destination',max(sequence),NULL FROM flows"
                )
                total = 0
            else:
                affected.update(_resolve_ids(dst, old_ids))
                terminal = dst.execute("SELECT max(sequence) FROM flows").fetchone()[0]
                bound = max((i for i in (end, terminal) if i is not None), default=None)
                dst.execute(
                    "INSERT INTO compact_scan VALUES ('inventory',?,NULL)", (bound,)
                )
                dst.executemany(
                    "INSERT INTO compact_pending VALUES (?)", ((i,) for i in affected)
                )
                total = len(affected)
            after = None
            count = nbytes = 0
            dst.execute(
                "UPDATE compact_checkpoint SET total=?,last=NULL,completed=0,nbytes=0,seen=?",
                (total, seen),
            )

    seen, total = _enumerate_pending(source, dst, identity, seen, total, progress)
    progress.reset("delta")

    while True:
        progress.checkpoint(after, count, total, nbytes)
        with dst, _scratch(dst) as batch:
            dst.execute("BEGIN EXCLUSIVE")
            if count == total:
                dst.execute("UPDATE compact_checkpoint SET base=?", (target,))
                dst.execute("DROP TABLE compact_pending")
                dst.execute("DROP TABLE compact_delta")
                dst.execute("DROP TABLE IF EXISTS compact_scan")
                return identity, target
            pending = [
                i
                for (i,) in dst.execute(
                    "SELECT sequence FROM compact_pending ORDER BY sequence LIMIT 2048"
                )
            ]
            progress.phase = "delta"
            with _snapshot(source) as src:
                seen = _delta_revision(src, identity, seen)
                page = sqlite_batch.capture_selected(
                    src, batch, pending, settings[1], progress
                )
            ids = _differences(batch, dst, page, progress)
            if ids:
                _apply(batch, dst, settings, progress, ids)
            dst.execute("DELETE FROM compact_pending WHERE sequence<=?", (max(page),))
            after = max(page)
            count += len(page)
            nbytes += batch.execute(
                "SELECT coalesce(sum(raw_length),0) FROM flows"
            ).fetchone()[0]
            dst.execute(
                "UPDATE compact_checkpoint SET last=?,completed=?,nbytes=?,seen=?",
                (after, count, nbytes, seen),
            )


def _rows(
    db: sqlite3.Connection, sequences: set[int] | None, sequential: bool = False
) -> Iterator[tuple]:
    # Big-endian references sort by block ID, then offset. Never sort large v1 blobs.
    if sequential:
        if sequences is None:
            yield from db.execute("SELECT * FROM flows ORDER BY sequence")
        else:
            for seq in sorted(sequences):
                yield from db.execute("SELECT * FROM flows WHERE sequence=?", (seq,))
        return
    if sequences is None:
        yield from db.execute(
            "SELECT * FROM flows WHERE payload_version != 3 ORDER BY sequence"
        )
        yield from db.execute(
            "SELECT * FROM flows WHERE payload_version = 3 ORDER BY payload"
        )
    else:
        refs = []
        for seq in sorted(sequences):
            for row in db.execute("SELECT * FROM flows WHERE sequence=?", (seq,)):
                if row[10] == 3:
                    refs.append(row)
                else:
                    yield row
        yield from sorted(refs, key=lambda row: row[-1])


def _flows(
    db: sqlite3.Connection,
    sequences: set[int] | None,
    sequential: bool = False,
    progress: Progress | None = None,
    stream_inline: bool = False,
) -> Iterator[tuple[tuple, bytes | None]]:
    if not sequential:
        yield from _decode_rows(db, _rows(db, sequences), None, progress, stream_inline)
        return

    # An empty filename gives SQLite a private, file-backed temporary database.
    # Index only references, never inline payloads, and spill interrupted blocks only.
    with closing(sqlite3.connect("")) as spill:
        spill.execute(
            "CREATE TABLE refs (id BLOB, seq INTEGER, start BLOB, size INTEGER, "
            "PRIMARY KEY(id, seq)) WITHOUT ROWID"
        )
        spill.execute("CREATE TABLE pending (seq INTEGER PRIMARY KEY, raw BLOB)")
        # Keep both unsigned fields in their big-endian representation. Invalid
        # references are rejected by _decode_rows when their sequence is reached.
        query = (
            "SELECT substr(payload,1,8), sequence, substr(payload,9,8), raw_length "
            "FROM flows WHERE payload_version=3 AND typeof(payload)='blob' "
            "AND typeof(raw_length)='integer' AND raw_length>0"
        )
        refs: Iterable[tuple]
        if sequences is None:
            refs = db.execute(query)
        else:
            refs = (
                row
                for seq in sequences
                for row in db.execute(query + " AND sequence=?", (seq,))
            )
        spill.executemany("INSERT INTO refs VALUES (?,?,?,?)", refs)
        yield from _decode_rows(
            db, _rows(db, sequences, sequential=True), spill, progress, stream_inline
        )


def _decode_rows(
    db: sqlite3.Connection,
    rows: Iterator[tuple],
    spill: sqlite3.Connection | None,
    progress: Progress | None,
    stream_inline: bool,
) -> Iterator[tuple[tuple, bytes | None]]:
    current = None
    block = b""
    for row in rows:
        if progress is not None:
            progress.read(row[0])
        version, codec, dictionary, length, payload = row[10:]
        if (
            stream_inline
            and version == 1
            and length > _MAX_MEMBER
            and codec == "zstd"
            and dictionary is None
        ):
            yield row, None
        elif version == 4:
            if codec != "zstd-cdc" or dictionary is not None:
                raise ValueError(f"Invalid fragment metadata for flow {row[0]}")
            yield row, None
        elif version == 2:
            if codec != "zstd-chunks" or dictionary is not None:
                raise ValueError(f"Invalid chunk metadata for flow {row[0]}")
            yield row, None
        elif version == 3:
            if (
                codec != "zstd-block"
                or dictionary is not None
                or not isinstance(payload, bytes)
                or len(payload) != sqlite._BLOCK_REF.size
                or type(length) is not int
                or length <= 0
            ):
                raise ValueError(f"Invalid block reference for flow {row[0]}")
            block_id, offset, digest = sqlite._BLOCK_REF.unpack(payload)
            if not 0 < block_id < 2**63:
                raise ValueError(f"Invalid block ID for flow {row[0]}")
            cached = None
            if spill is not None and current != block_id:
                cached = spill.execute(
                    "DELETE FROM pending WHERE seq=? RETURNING raw", (row[0],)
                ).fetchone()
            if cached is not None:
                raw = cached[0]
            elif current == block_id:
                raw = block[offset : offset + length]
            else:
                if spill is not None and current is not None:
                    for seq, position, size in spill.execute(
                        "SELECT seq, start, size FROM refs WHERE id=? AND seq>?",
                        (current.to_bytes(8, "big"), row[0]),
                    ):
                        start = int.from_bytes(position, "big")
                        spill.execute(
                            "INSERT INTO pending VALUES (?,?)",
                            (seq, block[start : start + size]),
                        )
                block = b""
                record = db.execute(
                    "SELECT payload, raw_length FROM flow_payload_blocks WHERE block_id=? AND raw_length BETWEEN 1 AND ? AND length(payload) BETWEEN 1 AND ?",
                    (block_id, sqlite._MAX_BLOCK, sqlite_blocks._MAX_BLOB),
                ).fetchone()
                if not record:
                    raise ValueError(f"Missing or invalid block {block_id}")
                block = sqlite._decode_frame(*record, block=True)
                del record
                current = block_id
                raw = block[offset : offset + length]
            if len(raw) != length or hashlib.sha256(raw).digest() != digest:
                raise ValueError(f"Invalid block contents for flow {row[0]}")
            yield row, raw
        else:
            yield row, sqlite._decompress(db, row[10:])


def _chunk_pairs(db: sqlite3.Connection, row: tuple) -> Iterator[tuple]:
    digest = hashlib.sha256()
    total = 0
    chunks = db.execute(
        "SELECT * FROM flow_payload_chunks WHERE sequence=? ORDER BY ordinal", (row[0],)
    )
    for index, chunk in enumerate(chunks):
        _, ordinal, length, payload = chunk
        if (
            ordinal != index
            or type(length) is not int
            or not 0 < length <= sqlite._MAX_CHUNK
        ):
            raise ValueError(f"Invalid chunk for flow {row[0]}")
        data = sqlite._decode_frame(payload, length)
        digest.update(data)
        total += length
        yield chunk, data
    if not total or total != row[13] or digest.digest() != row[14]:
        raise ValueError(f"Invalid chunk contents for flow {row[0]}")


def _chunks(db, row):
    for chunk, _ in _chunk_pairs(db, row):
        yield chunk


def _inline(row: tuple, raw: bytes, level: int) -> tuple:
    if row[10] == 1:
        return row
    return (
        *row[:10],
        1,
        "zstd",
        None,
        len(raw),
        sqlite.zstd.compress(
            raw,
            options={
                sqlite.zstd.CompressionParameter.compression_level: level,
                sqlite.zstd.CompressionParameter.checksum_flag: 1,
            },
        ),
    )


def copy_flows(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    size: int,
    keys: Iterable[str],
    level: int,
    sequences: set[int] | None = None,
    *,
    progress: Progress | None = None,
) -> None:
    """Insert selected flows and their chunks, allocating fresh destination blocks."""
    if progress is not None:
        progress.reset("copy-delta" if sequences is not None else "copy")
    if has_fragments(dst):
        writer = sqlite_fragments.Writer(dst, level)
        reader = sqlite_fragments.Reader(src)
        for row, raw in _flows(src, sequences, progress=progress, stream_inline=True):
            if row[10] == 1 and raw is None:
                recipe = writer.add(sqlite._stream_frame(src, "flows", row[0], row[13]))
            elif row[10] == 4:
                recipe = writer.add(reader.iter_raw(row[14], row[13]))
            elif raw is None:
                recipe = writer.add(data for _, data in _chunk_pairs(src, row))
            else:
                recipe = writer.add((raw,))
            dst.execute(_INSERT, (*row[:10], 4, "zstd-cdc", None, row[13], recipe))
            if progress is not None:
                progress.observe(row[0], row[13])
        writer.finish()
        return
    originals = {}

    def eligible() -> Iterator[tuple[int, bytes]]:
        for row, raw in _flows(
            src, sequences, sequential=not keys, progress=progress, stream_inline=True
        ):
            if row[10] == 4:
                raise ValueError("A fragment store requires --cdc")
            if raw is None:
                dst.execute(_INSERT, row)
                if row[10] == 2:
                    dst.executemany(
                        "INSERT INTO flow_payload_chunks VALUES (?,?,?,?)",
                        _chunks(src, row),
                    )
            if progress is not None:
                progress.observe(row[0], row[13])
            if raw is None:
                continue
            if len(raw) > _MAX_MEMBER:
                dst.execute(_INSERT, _inline(row, raw, level))
            else:
                originals[row[0]] = row
                yield row[0], raw

    for frame, members in sqlite_blocks.pack(eligible(), size, keys, level=level):
        refs = {}
        if frame and len(frame) <= sqlite_blocks._MAX_BLOB:
            # A source reference isn't an independent compressed payload to compare against.
            if any(originals[i][10] == 3 for i, _ in members) or (
                len(frame) + sqlite._BLOCK_REF.size * len(members)
                < sum(len(originals[i][-1]) for i, _ in members)
            ):
                refs = sqlite_blocks.store_block(dst, frame, members)
        for seq, raw in members:
            row = originals.pop(seq)
            if refs:
                row = (*row[:10], 3, "zstd-block", None, len(raw), refs[seq])
            else:
                row = _inline(row, raw, level)
            dst.execute(_INSERT, row)


def _digests(
    db: sqlite3.Connection, sequences: set[int] | None, progress: Progress | None = None
) -> Iterator[tuple[int, bytes]]:
    reader = sqlite_fragments.Reader(db)
    for row, raw in _flows(db, sequences, progress=progress, stream_inline=True):
        if row[10] == 4 or (row[10] == 1 and raw is None):
            check = hashlib.sha256()
            pieces = (
                reader.iter_raw(row[14], row[13])
                if row[10] == 4
                else sqlite._stream_frame(db, "flows", row[0], row[13])
            )
            for piece in pieces:
                check.update(piece)
            digest = check.digest()
        elif raw is None:
            for _ in _chunks(db, row):
                pass
            digest = row[14]
        elif row[10] == 3:
            # Already authenticated against the decoded slice.
            digest = row[14][-32:]
        else:
            digest = hashlib.sha256(raw).digest()
        metadata = (*row[:10], row[13])
        if progress is not None:
            progress.observe(row[0], row[13])
        yield row[0], hashlib.sha256(repr(metadata).encode() + digest).digest()


def verify_flows(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    sequences: set[int] | None = None,
    *,
    progress: Progress | None = None,
) -> None:
    """Raise ValueError for missing, extra or changed logical flows in the selection."""
    if progress is not None:
        progress.reset("verify-source")
    expected = dict(_digests(src, sequences, progress))
    if progress is not None:
        progress.reset("verify-destination")
    for seq, digest in _digests(dst, sequences, progress):
        if expected.pop(seq, None) != digest:
            raise ValueError(f"Changed or unexpected flow {seq}")
    if expected:
        raise ValueError(f"Missing flow {next(iter(expected))}")
