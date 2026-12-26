"""Capture a bounded page of stored flows without decoding their payloads."""

import sqlite3

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_fragments

_MIB = 1024**2


def capture(
    src: sqlite3.Connection,
    batch: sqlite3.Connection,
    after: int | None,
    end: int,
    size: int,
    progress,
) -> set[int]:
    """Copy (after, end] into fresh scratch storage and return captured sequences.

    The caller owns both connections and the source snapshot. Flow raw bytes and
    distinct compressed frames each get max(256, 2 * size) MiB, allowing one
    oversized first row so pagination always advances.
    """
    lower = "AND sequence > :after" if after is not None else ""
    rows = src.execute(
        f"SELECT * FROM flows WHERE sequence <= :end {lower} ORDER BY sequence LIMIT 2048",
        {"after": after, "end": end},
    )
    return _capture(src, batch, ((row[0], row) for row in rows), size, progress)


def capture_selected(
    src: sqlite3.Connection,
    batch: sqlite3.Connection,
    selection: list[int],
    size: int,
    progress,
) -> set[int]:
    """Capture a prefix of pending sequences, counting missing rows as deletes."""
    rows = (
        (i, src.execute("SELECT * FROM flows WHERE sequence=?", (i,)).fetchone())
        for i in selection[:2048]
    )
    return _capture(src, batch, rows, size, progress)


def _capture(src, batch, rows, size, progress) -> set[int]:
    for schema in (
        sqlite._SCHEMA,
        sqlite._BLOCKS,
        sqlite._CHUNKS,
        sqlite_fragments.SCHEMA,
    ):
        batch.execute(schema)

    limit = max(256, 2 * size) * _MIB
    raw_bytes = frame_bytes = 0
    sequences: set[int] = set()
    blocks: set[int] = set()
    packs: set[int] = set()
    captured = False
    for sequence, row in rows:
        if row is None:
            sequences.add(sequence)
            progress.read(sequence)
            continue
        version, raw_length, payload = row[10], row[-2], row[-1]
        if captured and raw_bytes + raw_length > limit:
            break
        if version == 3:
            if not isinstance(payload, bytes) or len(payload) != sqlite._BLOCK_REF.size:
                raise sqlite.StorageError("Invalid block reference")
            block_id, _, _ = sqlite._BLOCK_REF.unpack(payload)
            if not 0 < block_id < 2**63:
                raise sqlite.StorageError("Invalid block reference")
            if block_id not in blocks:
                length = src.execute(
                    "SELECT length(payload) FROM flow_payload_blocks WHERE block_id=?",
                    (block_id,),
                ).fetchone()
                if length is None:
                    raise sqlite.StorageError(f"Missing block {block_id}")
                if captured and frame_bytes + length[0] > limit:
                    break
                batch.execute(
                    "INSERT INTO flow_payload_blocks VALUES (?,?,?)",
                    src.execute(
                        "SELECT * FROM flow_payload_blocks WHERE block_id=?",
                        (block_id,),
                    ).fetchone(),
                )
                blocks.add(block_id)
                frame_bytes += length[0]
        elif version == 4:
            try:
                spans = sqlite_fragments._spans(
                    sqlite_fragments._decode(payload, sqlite_fragments._MAX_RECIPE)
                )
                new_packs = {pid for pid, _, _ in spans if pid not in packs}
            except ValueError as exc:
                raise sqlite.StorageError(str(exc)) from exc

            # Check the whole recipe before fetching any compressed pack data.
            for pid in new_packs:
                length = src.execute(
                    "SELECT length(payload) FROM flow_fragment_packs WHERE pack_id=?",
                    (pid,),
                ).fetchone()
                if length is None:
                    raise sqlite.StorageError(f"Missing fragment pack {pid}")
                frame_bytes += length[0]
            if new_packs and captured and frame_bytes > limit:
                break
            for pid in new_packs:
                batch.execute(
                    "INSERT INTO flow_fragment_packs VALUES (?,?,?,?)",
                    src.execute(
                        "SELECT * FROM flow_fragment_packs WHERE pack_id=?", (pid,)
                    ).fetchone(),
                )
            packs.update(new_packs)

        batch.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
        if version == 2:
            batch.executemany(
                "INSERT INTO flow_payload_chunks VALUES (?,?,?,?)",
                src.execute(
                    "SELECT * FROM flow_payload_chunks WHERE sequence=? ORDER BY ordinal",
                    (sequence,),
                ),
            )
        raw_bytes += raw_length
        captured = True
        sequences.add(sequence)
        progress.read(sequence)
    return sequences
