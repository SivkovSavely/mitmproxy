"""Read a bounded sample of a trusted SQLite store; benchmark private scratch files.

Run with uv run python -m scripts.benchmark_flows SOURCE [--start SEQUENCE].
Samples consecutive flows (newest first by default), stopping at either cap.
Only aggregate JSON goes to stdout; scratch contains sensitive decoded traffic.
Decoder-cold reads clear decoded blocks only, not SQLite or filesystem caches.
Savings compare scratch payload databases against the first block level, not
the original file. Chunked flows are re-encoded as 1 MiB chunks for comparison.
"""

import argparse
import json
import random
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import perf_counter

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_blocks
from mitmproxy.io import sqlite_repack
from scripts.flow_packs import Reader
from scripts.flow_packs import Writer
from scripts.flow_parts import inspect_flow
from scripts.flow_parts import parts
from scripts.flow_profile import Profile

MIB = 1024**2
MODES = ("body", "cdc8", "cdc16", "cdc32", "cdc64", "json", "sse", "combined")


def sample(path, out, start, limit, budget):
    out.execute(
        "CREATE TABLE sample(sequence INTEGER PRIMARY KEY, version, raw BLOB, digest BLOB, host, path, block, stored)"
    )
    with closing(
        sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
    ) as db:
        db.execute("BEGIN")
        sqlite._validate(db)
        if start is None:
            rows = db.execute(
                "SELECT sequence,raw_length FROM flows ORDER BY sequence DESC LIMIT ?",
                (limit,),
            )
        else:
            rows = db.execute(
                "SELECT sequence,raw_length FROM flows WHERE sequence>=? ORDER BY sequence LIMIT ?",
                (start, limit),
            )
        ids = set()
        for seq, size in rows:
            if size > budget:
                break
            ids.add(seq)
            budget -= size
        rows.close()
        if not ids:
            raise ValueError("Empty sample: check --start or increase --mib")
        # Decode each referenced block just once, including interleaved sessions.
        for row, raw in sqlite_repack._flows(db, ids):
            block = None
            stored = len(row[-1])
            if raw is None:
                data = bytearray()
                for _, _, n, frame in sqlite_repack._chunks(db, row):
                    stored += len(frame)
                    data.extend(sqlite._decode_frame(frame, n))
                raw = bytes(data)
                del data
            elif row[10] == 3:
                block = sqlite._BLOCK_REF.unpack(row[-1])[0]
                n, compressed = db.execute(
                    "SELECT raw_length,length(payload) FROM flow_payload_blocks WHERE block_id=?",
                    (block,),
                ).fetchone()
                stored += round(compressed * len(raw) / n)
            out.execute(
                "INSERT INTO sample VALUES(?,?,?,?,?,?,?,?)",
                (
                    row[0],
                    row[10],
                    raw,
                    sha256(raw).digest(),
                    row[5],
                    row[6],
                    block,
                    stored,
                ),
            )
            ids.remove(row[0])
        if ids:
            raise ValueError("Incomplete sample")
    out.commit()
    profile = Profile()
    for raw, host, endpoint, version, block, stored in out.execute(
        "SELECT raw,host,path,version,block,stored FROM sample ORDER BY sequence"
    ):
        profile.add(raw, inspect_flow(raw), host, endpoint, version, block, stored)
    return profile.report()


def baseline(src, db, size, level):
    # Same sequence lookup and payload-only accounting as the experimental packs.
    db.execute(
        "CREATE TABLE flows(sequence INTEGER PRIMARY KEY,size INTEGER,version INTEGER,data BLOB)"
    )
    db.execute(sqlite._BLOCKS)
    db.execute(sqlite._CHUNKS)
    options = {
        sqlite.zstd.CompressionParameter.compression_level: level,
        sqlite.zstd.CompressionParameter.checksum_flag: 1,
    }

    blocked = set()

    def eligible():
        for seq, version, raw, digest in src.execute(
            "SELECT sequence,version,raw,digest FROM sample ORDER BY sequence"
        ):
            if version == 2:
                db.execute("INSERT INTO flows VALUES(?,?,2,?)", (seq, len(raw), digest))
                for index, pos in enumerate(range(0, len(raw), MIB)):
                    part = raw[pos : pos + MIB]
                    db.execute(
                        "INSERT INTO flow_payload_chunks VALUES(?,?,?,?)",
                        (
                            seq,
                            index,
                            len(part),
                            sqlite.zstd.compress(part, options=options),
                        ),
                    )
            elif len(raw) > sqlite_repack._MAX_MEMBER:
                db.execute(
                    "INSERT INTO flows VALUES(?,?,1,?)",
                    (seq, len(raw), sqlite.zstd.compress(raw, options=options)),
                )
            else:
                if version == 3:
                    blocked.add(seq)
                yield seq, raw

    for frame, members in sqlite_blocks.pack(eligible(), size, level=level):
        inline = {}
        if frame and not any(seq in blocked for seq, _ in members):
            # Stop pricing the same-level fallback as soon as the block wins.
            remaining = len(frame) + sqlite._BLOCK_REF.size * len(members)
            for seq, raw in members:
                inline[seq] = sqlite.zstd.compress(raw, options=options)
                remaining -= len(inline[seq])
                if remaining < 0:
                    inline.clear()
                    break
        if frame and not inline:
            payloads = sqlite_blocks.store_block(db, frame, members)
        else:
            payloads = {}
        db.executemany(
            "INSERT INTO flows VALUES(?,?,?,?)",
            (
                (
                    seq,
                    len(raw),
                    3 if payloads else 1,
                    payloads[seq]
                    if payloads
                    else inline.get(seq) or sqlite.zstd.compress(raw, options=options),
                )
                for seq, raw in members
            ),
        )


def read_baseline(db, seq):
    size, version, data = db.execute(
        "SELECT size,version,data FROM flows WHERE sequence=?", (seq,)
    ).fetchone()
    if version == 3:
        return sqlite.read_block_flow(db, data, size)
    if version == 2:
        return b"".join(
            sqlite._decode_frame(frame, n)
            for n, frame in db.execute(
                "SELECT raw_length,payload FROM flow_payload_chunks WHERE sequence=? ORDER BY ordinal",
                (seq,),
            )
        )
    return sqlite._decode_frame(data, size)


def peak_rss_mib():
    if sys.platform == "win32":
        return None
    import resource

    # Linux ru_maxrss may retain the parent's pre-exec peak.
    if sys.platform == "linux":
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        MIB if sys.platform == "darwin" else 1024
    )


def worker(directory, mode, level, block, pack, reads):
    path = Path(directory) / "result.db"
    with (
        closing(
            sqlite3.connect(
                (Path(directory) / "sample.db").as_uri() + "?mode=ro", uri=True
            )
        ) as src,
        closing(sqlite3.connect(path)) as db,
    ):
        expected = dict(
            src.execute("SELECT sequence,digest FROM sample ORDER BY sequence")
        )
        size = src.execute("SELECT sum(length(raw)) FROM sample").fetchone()[0]
        start = perf_counter()
        db.execute("BEGIN")
        if mode == "blocks":
            baseline(src, db, block, level)
        else:
            writer = Writer(db, pack * MIB, level)
            for seq, raw in src.execute(
                "SELECT sequence,raw FROM sample ORDER BY sequence"
            ):
                writer.add(seq, parts(raw, inspect_flow(raw), mode))
            writer.finish()
        db.commit()
        elapsed = perf_counter() - start

        def reader():
            if mode == "blocks":
                sqlite._cached_block = None
                return lambda seq: read_baseline(db, seq)
            return Reader(db, block * MIB).read

        cold, repeat = [], []
        for seq in random.Random(0).sample(list(expected), min(reads, len(expected))):
            read = reader()
            for times in (cold, repeat):
                start = perf_counter()
                raw = read(seq)
                times.append((perf_counter() - start) * 1000)
                if sha256(raw).digest() != expected[seq]:
                    raise ValueError(f"Random read mismatch at {seq}")
        # Verify in physical order to avoid decoding each large frame per member.
        if mode == "blocks":
            order = db.execute(
                "SELECT sequence FROM flows ORDER BY CASE WHEN version=3 THEN substr(data,1,8) END"
            )
        else:
            order = db.execute("SELECT sequence FROM flows ORDER BY sequence")
        read = reader()
        verified = len(expected)
        for (seq,) in order:
            if sha256(read(seq)).digest() != expected.pop(seq):
                raise ValueError(f"Reconstruction mismatch at {seq}")
        if expected:
            raise ValueError("Missing flows")
    stored = path.stat().st_size
    path.unlink()
    peak = peak_rss_mib()
    return dict(
        mode=mode,
        level=level,
        bytes=stored,
        verified=verified,
        encode_mib_s=round(size / MIB / elapsed, 3),
        decoder_cold_ms=median(cold),
        repeat_ms=median(repeat),
        peak_rss_mib=round(peak, 2) if peak is not None else None,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--start", type=int)
    parser.add_argument("--limit", type=int, default=2048)
    parser.add_argument("--mib", type=int, default=256)
    parser.add_argument("--reads", type=int, default=11)
    parser.add_argument(
        "--block-mib", type=int, choices=sqlite_blocks.BLOCK_SIZES, default=128
    )
    parser.add_argument("--pack-mib", type=int, default=4)
    parser.add_argument(
        "--levels", type=int, nargs="+", choices=range(1, 20), default=[3, 6, 9]
    )
    parser.add_argument("--modes", nargs="*", choices=MODES, default=MODES)
    args = parser.parse_args()
    if min(args.limit, args.mib, args.reads, args.pack_mib) <= 0:
        parser.error("Limits must be positive")
    with tempfile.TemporaryDirectory(prefix="flow-bench-") as directory:
        with closing(sqlite3.connect(Path(directory) / "sample.db")) as db:
            profile = sample(
                args.source.expanduser(), db, args.start, args.limit, args.mib * MIB
            )
            bounds = db.execute(
                "SELECT min(sequence),max(sequence) FROM sample"
            ).fetchone()
        results = []
        for mode, level in [("blocks", n) for n in args.levels] + [
            (m, args.levels[0]) for m in args.modes
        ]:
            print(f"Benchmarking {mode} level {level}", file=sys.stderr, flush=True)
            params = [directory, mode, level, args.block_mib, args.pack_mib, args.reads]
            output = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    "from scripts.benchmark_flows import worker; import sys,json; print(json.dumps(worker(*json.loads(sys.argv[1]))))",
                    json.dumps(params),
                ]
            )
            row = json.loads(output)
            results.append(row)
            row["saved_percent"] = round(
                100 * (1 - row["bytes"] / results[0]["bytes"]), 2
            )
            print(row, file=sys.stderr, flush=True)
        print(
            json.dumps(
                dict(
                    sequence_range=bounds,
                    block_mib=args.block_mib,
                    pack_mib=args.pack_mib,
                    profile=profile,
                    results=results,
                ),
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
