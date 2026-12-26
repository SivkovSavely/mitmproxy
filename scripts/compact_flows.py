"""Convert a trusted flow store to a new file. Never swaps files.

For live WAL sources repeat --incremental, then stop all writers and use
--incremental --finalize. Otherwise keep writers stopped throughout.
Use --repack for an already block-enabled source. Only use private paths.
Add --cdc to store every flow as lossless CDC8 fragments in 4 MiB packs.
"""

import argparse
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_blocks
from mitmproxy.io import sqlite_fragments
from mitmproxy.io import sqlite_repack
from mitmproxy.io.sqlite_progress import Progress

_STAGING = 0x53544731
_SIDECARS = ("-wal", "-shm", "-journal")


def schema(db):
    return {
        name.lower() if name.lower() == "flow_payload_blocks" else name: (kind, sql)
        for name, kind, sql in db.execute(
            "SELECT name,type,sql FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY rowid"
        )
    }


def convert(dst, args, existing, settings, progress):
    live = args.incremental and not args.finalize
    dst.execute("PRAGMA foreign_keys=OFF")
    dst.execute("PRAGMA synchronous=FULL")
    base = None
    if existing and dst.execute("PRAGMA application_id").fetchone() == (
        sqlite_repack.BUILDING,
    ):
        base = sqlite_repack.sync(args.source, dst, settings, progress)
        if live:
            print("Reconciled through revision", base[1], flush=True)
            return
    elif live:
        raise ValueError(
            "Not a resumable checkpoint. Use a new destination or finalize an older completed stage offline."
        )
    with closing(sqlite3.connect(args.source.as_uri() + "?mode=ro", uri=True)) as src:
        finalize(src, dst, args, existing, settings, progress, base)


def finalize(src, dst, args, existing, settings, progress, base):
    progress.reset("reconcile")
    version = src.execute("PRAGMA data_version").fetchone()
    src.execute("BEGIN")
    sqlite._validate(src)
    revision = sqlite._read_revision(src)
    if args.incremental and not revision:
        raise ValueError("Incremental mode requires flow revisions")
    objects = schema(src)
    if sqlite_repack.has_fragments(src) and not args.cdc:
        raise ValueError("A fragment store requires --cdc")
    if args.cdc:
        objects.setdefault("flow_fragment_packs", ("table", sqlite_fragments.SCHEMA))
    if ("flow_payload_blocks" in objects) != args.repack:
        raise ValueError("Use --repack exactly when the source is block-enabled")
    objects.setdefault("flow_payload_blocks", ("table", sqlite._BLOCKS))
    objects.setdefault(
        "flows_block_ref",
        (
            "index",
            sqlite_repack.REF_INDEX,
        ),
    )
    dst.execute("BEGIN EXCLUSIVE")
    selection = None
    if base:
        if (
            revision[1]
            < dst.execute("SELECT seen FROM compact_checkpoint").fetchone()[0]
        ):
            raise ValueError("Rewound source")
        selection = sqlite_repack.changes(src, dst, base, progress=progress)
        dst.execute("DROP TABLE compact_checkpoint")
        dst.execute(f"PRAGMA application_id={sqlite._APP_ID}")
    elif existing:
        if dst.execute("PRAGMA application_id").fetchone() != (
            _STAGING,
        ) or dst.execute("SELECT * FROM compact_stage").fetchall() != [settings]:
            raise ValueError("Stage does not match source and packing options")
        dst.execute("DROP TABLE compact_stage")
        progress.resumable = True
        dst.execute(f"PRAGMA application_id={sqlite._APP_ID}")
        sqlite._validate(dst)
        selection = sqlite_repack.changes(src, dst, progress=progress)
        print(f"{len(selection):,} affected sequences", flush=True)
        if "flow_changes" in objects and "flow_changes" not in schema(dst):
            sqlite._ensure_revision(dst)
        for name, (kind, sql) in schema(dst).items():
            if name != "flow_payload_blocks" and objects.get(name) != (kind, sql):
                raise ValueError(f"Schema changed: {name}; start a new destination")
            if kind == "trigger":
                dst.execute('DROP TRIGGER "' + name.replace('"', '""') + '"')
    else:
        dst.execute(f"PRAGMA application_id={sqlite._APP_ID}")
        dst.execute("PRAGMA user_version=1")
    tables = []
    present = schema(dst)
    for name, (kind, sql) in objects.items():
        if kind != "table":
            continue
        if name not in present:
            dst.execute(sql)
        if name not in (
            "flows",
            "flow_payload_blocks",
            "flow_payload_chunks",
            "flow_fragment_packs",
        ):
            table = '"' + name.replace('"', '""') + '"'
            tables.append(table)
            dst.execute(f"DELETE FROM {table}")
            rows = src.execute(f"SELECT * FROM {table} ORDER BY rowid")
            params = ",".join("?" for _ in rows.description)
            dst.executemany(f"INSERT INTO {table} VALUES ({params})", rows)
    if selection:
        sqlite_repack.remove(dst, selection)
    progress.phase = "copy-delta" if existing else "copy"
    sqlite_repack.copy_flows(
        src, dst, args.block_mib, args.keys, args.level, selection, progress=progress
    )
    dst.execute(
        "DELETE FROM sqlite_sequence WHERE lower(name) NOT IN ('flow_payload_blocks','flow_fragment_packs')"
    )
    dst.executemany(
        "INSERT INTO sqlite_sequence VALUES (?,?)",
        src.execute(
            "SELECT name,seq FROM sqlite_sequence WHERE lower(name) NOT IN ('flow_payload_blocks','flow_fragment_packs')"
        ),
    )
    for name, (kind, sql) in objects.items():
        if kind != "table" and name not in present:
            dst.execute(sql)
    sqlite._validate(dst)
    progress.phase = "verify-snapshot"
    print("Verifying snapshot", revision, flush=True)
    for db in (src, dst):
        if (
            db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone()
        ):
            raise ValueError("SQLite integrity check failed")
    sqlite_repack.verify_flows(src, dst, progress=progress)
    if args.cdc:
        progress.reset("verify-pack-references")
        sqlite_fragments.verify_refs(dst)
    if (
        args.cdc
        and dst.execute(
            "SELECT 1 FROM flows WHERE payload_version!=4 LIMIT 1"
        ).fetchone()
    ):
        raise ValueError("Incomplete fragment conversion")
    for table in tables:
        query = f"SELECT * FROM {table} ORDER BY rowid"
        if any(
            a != b for a, b in zip(src.execute(query), dst.execute(query), strict=True)
        ):
            raise ValueError(f"Changed rows in {table}")
    sqlite_repack.reset_conversion_journal(dst)
    sqlite._validate(dst)
    src.rollback()
    if src.execute("PRAGMA data_version").fetchone() != version:
        raise ValueError("Source changed during final verification")
    dst.commit()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--incremental", action="store_true")
    parser.add_argument("--finalize", action="store_true")
    parser.add_argument("--repack", action="store_true")
    parser.add_argument(
        "--cdc",
        action="store_true",
        help="Use byte-exact CDC8 and 4 MiB fragment packs (default level 9)",
    )
    parser.add_argument("--level", type=int, choices=range(1, 20))
    parser.add_argument("--block-mib", type=int, choices=sqlite_blocks.BLOCK_SIZES)
    parser.add_argument(
        "--group-by",
        help="Comma-separated keys: header:NAME, host, url, date. Empty for sequential.",
    )
    args = parser.parse_args()
    if args.cdc and (args.group_by is not None or args.block_mib is not None):
        parser.error("--cdc does not use --group-by or --block-mib")
    args.level = args.level or (9 if args.cdc else 3)
    args.block_mib = args.block_mib or (256 if args.cdc else 64)
    if args.group_by is None:
        args.group_by = "" if args.cdc else ",".join(sqlite_blocks.DEFAULT_KEYS)
    try:
        args.keys = sqlite_blocks.validate_keys(
            args.group_by.split(",") if args.group_by else ()
        )
    except ValueError as exc:
        parser.error(str(exc))
    source = args.source = args.source.expanduser().resolve(strict=True)
    if not source.is_file() or source.stat().st_nlink != 1:
        parser.error("Source must be a regular file without hard links")
    output = args.output.expanduser().absolute()
    sqlite._secure_directory(output)
    if output.parent.resolve() == source.parent and output.name in {
        source.name + s for s in _SIDECARS
    }:
        parser.error("Output cannot be a source sidecar")
    existing = os.path.lexists(output)
    if args.finalize and not (existing and args.incremental):
        parser.error("--finalize requires --incremental and an existing stage")
    if existing:
        if output.is_file() and output.stat().st_nlink != 1:
            parser.error(
                "Output has multiple hard links. If initial publication was interrupted, "
                "leave it untouched and retry with a new output path."
            )
        if (
            not args.incremental
            or output.is_symlink()
            or not output.is_file()
            or output.samefile(source)
        ):
            parser.error("Refusing existing output")
    elif any(os.path.lexists(str(output) + s) for s in _SIDECARS):
        parser.error("Output SQLite sidecars already exist")
    settings = (
        str(source),
        args.block_mib,
        args.level,
        sqlite_repack.CDC if args.cdc else ",".join(args.keys),
        args.repack,
    )
    with (
        Progress() as progress,
        tempfile.TemporaryDirectory(dir=output.parent) as work,
    ):
        path = output if existing else Path(work) / "building.sqlite3"
        if not existing:
            path.touch(mode=0o600)
            if args.incremental:
                with (
                    closing(
                        sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
                    ) as src,
                    closing(sqlite3.connect(path)) as dst,
                ):
                    sqlite_repack.initialize(src, dst, settings)
                os.link(path, output)
                path.unlink()
                path, existing = output, True
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as dst:
            # Keep ownership between batch commits, including during reconciliation.
            dst.execute("PRAGMA locking_mode=EXCLUSIVE")
            dst.execute("BEGIN EXCLUSIVE")
            dst.commit()
            convert(dst, args, existing, settings, progress)
        if not existing:
            os.link(path, output)
    if args.incremental and not args.finalize:
        print(
            "Staged snapshot only. Stop writers and repeat with --finalize before use."
        )
    else:
        print(f"Fully verified {output}. Source not replaced.")


if __name__ == "__main__":
    main()
