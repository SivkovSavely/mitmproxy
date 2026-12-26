"""Pack validated SQLite flow payloads into shared zstd frames."""

import hashlib
import re
import sqlite3
import struct
import sys
from collections import OrderedDict
from collections.abc import Iterable
from collections.abc import Iterator
from typing import Any

if sys.version_info >= (3, 14):
    from compression import zstd
else:
    from backports import zstd  # pragma: no cover

from mitmproxy.io import tnetstring

DEFAULT_KEYS = ("header:session-id", "header:x-session-affinity", "host")
BLOCK_SIZES = (32, 64, 128, 256, 512, 1024)
_MIB = 1024**2
# Leave room for SQLite row overhead below the default 1,000,000,000 byte limit.
_MAX_BLOB = 950_000_000
BLOCK_DECODE_OPTIONS = {zstd.DecompressionParameter.window_log_max: 30}
_BUFFER_BYTES = 256 * _MIB
_Row = tuple[int, bytes]


def validate_keys(keys: Iterable[str]) -> tuple[str, ...]:
    """Return normalized grouping keys in priority order; empty means sequential."""
    result = []
    for key in keys:
        if key not in ("host", "url", "date") and not re.fullmatch(
            r"header:[!#$%&'*+.^_`|~0-9A-Za-z-]+", key
        ):
            raise ValueError(f"Invalid grouping key: {key!r}")
        result.append(key.lower())
    return tuple(result)


def _group(raw: bytes, keys: tuple[str, ...]) -> tuple | None:
    if not keys:
        return None
    try:
        state: Any = tnetstring.loads(raw)
        request = state.get("request") or {}
        host = request.get("host")
        for key in keys:
            if key.startswith("header:"):
                name = key[7:].encode()
                for field, value in request.get("headers", ()):
                    if field.lower() == name and value:
                        candidate = key, value
                        hash(candidate)
                        return candidate
            elif key == "host" and host:
                candidate = key, host.lower()
                hash(candidate)
                return candidate
            elif key == "url" and host and request.get("path"):
                candidate = (
                    key,
                    request.get("scheme"),
                    host.lower(),
                    request.get("port"),
                    request["path"],
                )
                hash(candidate)
                return candidate
            elif key == "date":
                timestamp = request.get(
                    "timestamp_start", state.get("timestamp_created")
                )
                if timestamp is not None:
                    candidate = key, timestamp // 86400
                    hash(candidate)
                    return candidate  # UTC days since the Unix epoch.
    except (AttributeError, TypeError, ValueError, OverflowError, RecursionError):
        # Malformed flow data gets an ungrouped key; it must not abort its batch.
        return None
    return None


def _grouped(rows: Iterable[_Row], limit: int, keys: tuple[str, ...]) -> Iterator[_Row]:
    groups: OrderedDict[tuple | None, tuple[int, list[_Row]]] = OrderedDict()
    buffered = 0
    for row in rows:
        key = _group(row[1], keys)
        size, members = groups.pop(key, (0, []))
        members.append(row)
        size += len(row[1])
        # Charge overhead too, so many tiny, distinct groups can't exhaust memory.
        buffered += len(row[1]) + 512
        if size >= limit:
            buffered -= size + 512 * len(members)
            yield from members
        else:
            groups[key] = size, members
        while buffered > _BUFFER_BYTES:
            _, (size, members) = groups.popitem(last=False)
            buffered -= size + 512 * len(members)
            yield from members
    while groups:
        _, (_, members) = groups.popitem(last=False)
        yield from members


def _compress(
    members: list[_Row], window_log: int, level: int
) -> Iterator[tuple[bytes | None, list[_Row]]]:
    if len(members) == 1:
        yield None, members
        return
    frame = zstd.compress(
        b"".join(data for _, data in members),
        options={
            zstd.CompressionParameter.compression_level: level,
            zstd.CompressionParameter.checksum_flag: 1,
            zstd.CompressionParameter.window_log: window_log,
        },
    )
    if len(frame) > _MAX_BLOB:
        del frame
        for row in members:
            yield None, [row]
        return
    # Verify against the original rows without retaining a second joined block.
    with memoryview(zstd.decompress(frame, options=BLOCK_DECODE_OPTIONS)) as decoded:
        offset = 0
        for _, data in members:
            end = offset + len(data)
            if decoded[offset:end] != data:
                raise ValueError("zstd block roundtrip failed")
            offset = end
        if offset != len(decoded):
            raise ValueError("zstd block roundtrip failed")
    yield frame, members


def pack(
    rows: Iterable[_Row],
    block_mib: int,
    keys: Iterable[str] = DEFAULT_KEYS,
    *,
    level: int = 3,
) -> Iterator[tuple[bytes | None, list[_Row]]]:
    """Pack validated flow tnetstrings up to 16 MiB each. Oversize frames fall back to unframed singletons."""
    if type(block_mib) is not int or block_mib not in BLOCK_SIZES:
        raise ValueError(f"block_mib must be one of {BLOCK_SIZES}")
    if type(level) is not int or not 1 <= level <= 19:
        raise ValueError("level must be an integer from 1 to 19")
    limit = block_mib * _MIB
    window_log = limit.bit_length() - 1
    members: list[_Row] = []
    size = 0
    # Share a partial block across group boundaries, including LRU evictions.
    for row in _grouped(rows, limit, validate_keys(keys)):
        if size + len(row[1]) > limit:
            yield from _compress(members, window_log, level)
            members = []
            size = 0
        members.append(row)
        size += len(row[1])
        if size == limit:
            yield from _compress(members, window_log, level)
            members = []
            size = 0
    if members:
        yield from _compress(members, window_log, level)


def store_block(
    db: sqlite3.Connection, compressed: bytes, members: list[_Row]
) -> dict[int, bytes]:
    """Insert one packed frame in the caller's transaction and return its references."""
    block_id = db.execute(
        "INSERT INTO flow_payload_blocks (raw_length, payload) VALUES (?, ?)",
        (sum(len(raw) for _, raw in members), compressed),
    ).lastrowid
    refs = {}
    offset = 0
    for sequence, raw in members:
        refs[sequence] = struct.pack(
            ">QQ32s", block_id, offset, hashlib.sha256(raw).digest()
        )
        offset += len(raw)
    return refs
