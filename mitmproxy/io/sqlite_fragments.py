"""Version 4 zstd-cdc storage. The caller owns the transaction and flow rows."""

import hashlib
import sqlite3
import struct
import sys
from collections import Counter
from collections import OrderedDict
from collections.abc import Iterable
from collections.abc import Iterator

if sys.version_info >= (3, 14):
    from compression import zstd
else:
    from backports import zstd  # pragma: no cover

SCHEMA = """CREATE TABLE flow_fragment_packs (
    pack_id INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_length INTEGER NOT NULL,
    payload BLOB NOT NULL,
    refs INTEGER NOT NULL
)"""
_PACK = 4 << 20
_REGION = 512 << 20
_CACHE_SIZE = 4
_MAX_RECIPE = 64 << 20  # Includes >5.5 GiB at one span per minimum CDC cut.
_SPAN = struct.Struct("<qII")  # pack id, offset, length
_BITS = bytes(i.bit_count() & 1 for i in range(256))
_PATTERN = bytes(map(int, "1011000100110"))


def validate(db: sqlite3.Connection) -> None:
    row = db.execute(
        "SELECT type,sql FROM sqlite_master WHERE name='flow_fragment_packs' COLLATE NOCASE"
    ).fetchone()
    if row and tuple(row) != ("table", SCHEMA):
        raise ValueError("Invalid fragment pack schema")


def _cdc(chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Streaming scripts/flow_parts.py CDC8. Retain the last undecided cut."""
    buf = bytearray()
    for chunk in chunks:
        for pos in range(0, len(chunk), 65536):
            buf.extend(chunk[pos : pos + 65536])
            if len(buf) < 32768:
                continue
            bits = buf.translate(_BITS)
            start = 0
            while len(buf) - start >= 32768:
                limit = start + 32768
                hit = bits.find(_PATTERN, start + 2048 - 13, limit)
                end = limit if hit < 0 else hit + 13
                yield bytes(buf[start:end])
                start = end
            del buf[:start]
    bits = buf.translate(_BITS)
    start = 0
    while start < len(buf):
        hit = bits.find(_PATTERN, start + 2048 - 13)
        end = len(buf) if hit < 0 else hit + 13
        yield bytes(buf[start:end])
        start = end


def _compress(data: bytes | bytearray, level: int) -> bytes:
    return zstd.compress(
        data,
        options={
            zstd.CompressionParameter.compression_level: level,
            zstd.CompressionParameter.checksum_flag: 1,
            zstd.CompressionParameter.window_log: 22,
        },
    )


def _decode(data: bytes, limit: int) -> bytes:
    if not isinstance(data, bytes) or len(data) < 5 or not data[4] & 4:
        raise ValueError("Missing zstd checksum")
    decoder = zstd.ZstdDecompressor(
        options={zstd.DecompressionParameter.window_log_max: 22}
    )
    try:
        raw = decoder.decompress(data, limit + 1)
    except zstd.ZstdError as e:
        raise ValueError("Corrupt zstd frame") from e
    if not decoder.eof or decoder.unused_data or len(raw) > limit:
        raise ValueError("Invalid zstd frame length")
    return raw


class Writer:
    """Use within one write transaction. Discard on rollback or error."""

    def __init__(self, db: sqlite3.Connection, level: int = 9):
        self.db = db
        self.level = level
        self._index: dict[bytes, tuple[int, int]] = {}
        self._logical = 0
        self._pack = bytearray()
        self._id = 0
        self._refs: Counter[int] = Counter()

    def _flush(self) -> None:
        if self._pack:
            self.db.execute(
                "UPDATE flow_fragment_packs SET raw_length=?,payload=?,refs=? WHERE pack_id=?",
                (
                    len(self._pack),
                    _compress(self._pack, self.level),
                    self._refs.pop(self._id),
                    self._id,
                ),
            )
            self._pack.clear()

    def add(self, chunks: Iterable[bytes]) -> bytes:
        """Return a checksummed frame of SHA-256 followed by coalesced spans."""
        digest = hashlib.sha256()
        recipe = bytearray(32)
        seen: set[int] = set()
        previous = start = end = 0
        for part in _cdc(chunks):
            size = len(part)
            digest.update(part)
            if self._logical + size > _REGION:
                self._logical = 0
                self._index.clear()
            self._logical += size
            key = hashlib.sha256(part).digest()
            location = self._index.get(key)
            if location is None:
                if len(self._pack) + size > _PACK:
                    self._flush()
                if not self._pack:
                    # Reserve an AUTOINCREMENT id before returning any recipe.
                    cursor = self.db.execute(
                        "INSERT INTO flow_fragment_packs(raw_length,payload,refs) VALUES(0,x'',0)"
                    )
                    assert cursor.lastrowid is not None
                    self._id = cursor.lastrowid
                location = self._id, len(self._pack)
                self._pack.extend(part)
                # Bound distinct tiny flow tails as well as full CDC fragments.
                if len(self._index) < _REGION // 2048:
                    self._index[key] = location
            pack_id, offset = location
            if pack_id not in seen:
                seen.add(pack_id)
                self._refs[pack_id] += 1
            if previous == pack_id and end == offset:
                _SPAN.pack_into(
                    recipe,
                    len(recipe) - _SPAN.size,
                    pack_id,
                    start,
                    offset + size - start,
                )
            else:
                if len(recipe) + _SPAN.size > _MAX_RECIPE:
                    raise ValueError("Fragment recipe too large")
                start = offset
                recipe.extend(_SPAN.pack(pack_id, offset, size))
            previous, end = pack_id, offset + size
        recipe[:32] = digest.digest()
        return _compress(recipe, self.level)

    def finish(self) -> None:
        """Seal the last pack and account for reuse of already sealed packs."""
        self._flush()
        self.db.executemany(
            "UPDATE flow_fragment_packs SET refs=refs+? WHERE pack_id=?",
            ((count, pid) for pid, count in self._refs.items()),
        )
        self._refs.clear()
        self._index.clear()
        self._logical = 0


def _spans(raw: bytes) -> Iterator[tuple[int, int, int]]:
    if len(raw) < 32 or len(raw) % _SPAN.size:
        raise ValueError("Invalid fragment recipe")
    for pid, offset, size in _SPAN.iter_unpack(memoryview(raw)[32:]):
        if pid <= 0 or not size or offset + size > _PACK:
            raise ValueError("Invalid fragment span")
        yield pid, offset, size


class Reader:
    """Keep one Reader per SQLite snapshot. Exhaust iter_raw to verify SHA-256."""

    def __init__(self, db: sqlite3.Connection):
        self.db = db
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def _get(self, pid: int) -> bytes:
        if pid in self._cache:
            self._cache.move_to_end(pid)
            return self._cache[pid]
        row = self.db.execute(
            "SELECT raw_length,payload FROM flow_fragment_packs WHERE pack_id=? "
            "AND typeof(raw_length)='integer' AND raw_length BETWEEN 1 AND ? "
            "AND typeof(payload)='blob' AND length(payload)<=? AND typeof(refs)='integer' AND refs>0",
            (pid, _PACK, _PACK + 65536),
        ).fetchone()
        if not row:
            raise ValueError("Missing or invalid fragment pack")
        data = _decode(row[1], row[0])
        if len(data) != row[0]:
            raise ValueError("Fragment pack length mismatch")
        self._cache[pid] = data
        if len(self._cache) > _CACHE_SIZE:
            self._cache.popitem(last=False)
        return data

    def iter_raw(
        self, recipe: bytes, raw_length: int, chunk_size: int = 65536
    ) -> Iterator[bytes]:
        if (
            type(raw_length) is not int
            or raw_length < 0
            or type(chunk_size) is not int
            or chunk_size <= 0
        ):
            raise ValueError("Invalid output length or chunk size")
        raw = _decode(
            recipe, min(_MAX_RECIPE, 32 + _SPAN.size * ((raw_length + 2047) // 2048))
        )
        digest = hashlib.sha256()
        for pid, offset, size in _spans(raw):
            data = self._get(pid)
            end = offset + size
            if end > len(data) or size > raw_length:
                raise ValueError("Fragment exceeds declared length")
            raw_length -= size
            for pos in range(offset, end, chunk_size):
                part = data[pos : min(pos + chunk_size, end)]
                digest.update(part)
                yield part
        if raw_length or digest.digest() != raw[:32]:
            raise ValueError("Fragment length or SHA-256 mismatch")


def verify_refs(db: sqlite3.Connection) -> None:
    expected: Counter[int] = Counter()
    for (recipe,) in db.execute("SELECT payload FROM flows WHERE payload_version=4"):
        expected.update({pid for pid, _, _ in _spans(_decode(recipe, _MAX_RECIPE))})
    for pid, refs in db.execute("SELECT pack_id,refs FROM flow_fragment_packs"):
        if expected.pop(pid, None) != refs:
            raise ValueError(f"Invalid reference count for fragment pack {pid}")
    if expected:
        raise ValueError(f"Missing fragment pack {next(iter(expected))}")


def release(db: sqlite3.Connection, recipe: bytes) -> None:
    """Release one flow's references in the caller's write transaction."""
    raw = _decode(recipe, _MAX_RECIPE)
    for pid in {pid for pid, _, _ in _spans(raw)}:
        cursor = db.execute(
            "UPDATE flow_fragment_packs SET refs=refs-1 WHERE pack_id=? AND typeof(refs)='integer' AND refs>0",
            (pid,),
        )
        if cursor.rowcount != 1:
            raise ValueError("Invalid fragment reference count")
        db.execute("DELETE FROM flow_fragment_packs WHERE pack_id=? AND refs=0", (pid,))
