"""Experimental fragment packs for a private benchmark database."""

import sqlite3
from collections import OrderedDict
from collections.abc import Iterable
from hashlib import sha256
from struct import Struct

from mitmproxy.io.sqlite import zstd

_SPAN = Struct("<III")  # pack id, start, exclusive end


class Writer:
    """Build once on an empty connection. Finish before committing or reading."""

    def __init__(self, db: sqlite3.Connection, pack_bytes: int, level: int):
        if pack_bytes <= 0:
            raise ValueError("pack_bytes must be positive")
        self._db = db
        self._limit = pack_bytes
        self._options = {
            zstd.CompressionParameter.compression_level: level,
            zstd.CompressionParameter.checksum_flag: 1,
        }
        self._pending: dict[str, tuple[int, bytearray]] = {}
        self._next_id = 1
        db.execute(
            "CREATE TABLE packs(id INTEGER PRIMARY KEY, size INTEGER, data BLOB)"
        )
        db.execute(
            "CREATE TABLE flows(sequence INTEGER PRIMARY KEY, size INTEGER, recipe BLOB)"
        )
        # SQLite can spill this index to disk without inflating the finished file.
        db.execute(
            "CREATE TEMP TABLE fragments(digest BLOB PRIMARY KEY, pack INTEGER, start INTEGER, size INTEGER) WITHOUT ROWID"
        )

    def _flush(self, category: str) -> None:
        pack, data = self._pending.pop(category)
        self._db.execute(
            "INSERT INTO packs VALUES(?,?,?)",
            (pack, len(data), zstd.compress(data, options=self._options)),
        )

    def _locate(self, category: str, data: bytes) -> tuple[int, int]:
        digest = sha256(data).digest()
        row = self._db.execute(
            "SELECT pack,start,size FROM fragments WHERE digest=?", (digest,)
        ).fetchone()
        if row is not None:
            pack, start, size = row
            if size != len(data):
                raise ValueError("fragment length mismatch")
            return pack, start

        if (
            category in self._pending
            and len(self._pending[category][1]) + len(data) > self._limit
        ):
            self._flush(category)
        if category not in self._pending:
            self._pending[category] = self._next_id, bytearray()
            self._next_id += 1
        pack, buffer = self._pending[category]
        start = len(buffer)
        buffer.extend(data)
        self._db.execute(
            "INSERT INTO fragments VALUES(?,?,?,?)", (digest, pack, start, len(data))
        )
        if len(buffer) >= self._limit:
            self._flush(category)
        return pack, start

    def add(self, sequence: int, fragments: Iterable[tuple[str, bytes]]) -> None:
        recipe = bytearray()
        total = previous = start = end = 0
        for category, data in fragments:
            if not data:
                continue
            pack, offset = self._locate(category, data)
            # Consecutive novel tokens usually form one contiguous slice.
            if pack != previous or offset != end:
                if previous:
                    recipe.extend(_SPAN.pack(previous, start, end))
                previous, start = pack, offset
            end = offset + len(data)
            total += len(data)
        if previous:
            recipe.extend(_SPAN.pack(previous, start, end))
        self._db.execute(
            "INSERT INTO flows VALUES(?,?,?)",
            (sequence, total, zstd.compress(recipe, options=self._options)),
        )

    def finish(self) -> None:
        for category in list(self._pending):
            self._flush(category)
        self._db.execute("DROP TABLE temp.fragments")


def _decode(data: bytes, limit: int) -> bytes:
    decoder = zstd.ZstdDecompressor()
    try:
        raw = decoder.decompress(data, max_length=limit + 1)
    except zstd.ZstdError as exc:
        raise ValueError("invalid Zstd frame") from exc
    if not decoder.eof or decoder.unused_data or len(raw) > limit:
        raise ValueError("invalid frame length")
    return raw


class Reader:
    """Random access to a finished, immutable database."""

    def __init__(self, db: sqlite3.Connection, cache_bytes: int):
        if cache_bytes < 0:
            raise ValueError("cache_bytes must be nonnegative")
        self._db = db
        self._limit = cache_bytes
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._used = 0

    def _pack(self, pack: int) -> bytes:
        if pack in self._cache:
            self._cache.move_to_end(pack)
            return self._cache[pack]
        row = self._db.execute(
            "SELECT size,data FROM packs WHERE id=?", (pack,)
        ).fetchone()
        if row is None:
            raise ValueError("missing pack")
        size, data = row
        raw = _decode(data, size)
        if len(raw) != size:
            raise ValueError("pack length mismatch")
        if size <= self._limit:
            while self._used + size > self._limit:
                self._used -= len(self._cache.popitem(last=False)[1])
            self._cache[pack] = raw
            self._used += size
        return raw

    def read(self, sequence: int) -> bytes:
        row = self._db.execute(
            "SELECT size,recipe FROM flows WHERE sequence=?", (sequence,)
        ).fetchone()
        if row is None:
            raise KeyError(sequence)
        size, recipe = row
        spans = _decode(recipe, size * _SPAN.size)
        if len(spans) % _SPAN.size:
            raise ValueError("invalid recipe length")
        result = bytearray()
        for pack, start, end in _SPAN.iter_unpack(spans):
            raw = self._pack(pack)
            if not start < end <= len(raw) or len(result) + end - start > size:
                raise ValueError("invalid recipe range")
            result.extend(memoryview(raw)[start:end])
        if len(result) != size:
            raise ValueError("flow length mismatch")
        return bytes(result)
