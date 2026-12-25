"""Search compressed SQLite flows with a mitmproxy filter, one flow at a time."""

import argparse
import base64
import json
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mitmproxy import flow
from mitmproxy import flowfilter
from mitmproxy import http
from mitmproxy.io import sqlite
from mitmproxy.io import tnetstring


def text(data):
    try:
        value = data.decode("utf8")
        if all(c.isprintable() or c in "\n\r\t" for c in value):
            return value, "text"
    except UnicodeDecodeError:
        pass
    return base64.b64encode(data).decode("ascii"), "base64"


def convert(value):
    if isinstance(value, bytes):
        data, encoding = text(value)
        return data if encoding == "text" else {"base64": data}
    if isinstance(value, dict):
        return {str(k): convert(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [convert(v) for v in value]
    return value


def record(f, sequence, timestamp, args):
    state = f.get_state()
    state.update(sequence=sequence, timestamp=timestamp)
    if isinstance(f, http.HTTPFlow):
        state["request"]["url"] = f.request.url
        current = state
        while current:
            for side in ("request", "response"):
                msg = current.get(side)
                if msg is not None:
                    raw = msg.pop("content")
                    msg["size"] = len(raw) if raw is not None else None
            current = current.get("backup")
    return convert(state)


def bodies(f, args):
    if not isinstance(f, http.HTTPFlow):
        return
    for side, alias in [("request", "q"), ("response", "s")]:
        msg = getattr(f, side)
        if msg is None or args.bodies not in (side, alias, "both"):
            continue
        data = msg.get_content(strict=False)
        if data is None:
            yield side, {"body": None}
        else:
            part = data[: args.max_body_size]
            value, encoding = text(part)
            yield (
                side,
                dict(
                    body=value,
                    body_encoding=encoding,
                    body_truncated=len(part) < len(data),
                ),
            )


def fields(state, prefix=""):
    for key, value in state.items():
        name = prefix + key
        if key in ("headers", "trailers") and isinstance(value, list):
            for header, item in value:
                yield f"{name}.{header}", str(item)
        elif isinstance(value, dict) and value:
            yield from fields(value, name + ".")
        else:
            yield name, str(value)


def table(data, args, first):
    req = data.get("request") or {}
    res = data.get("response") or {}
    stamp = datetime.fromtimestamp(data["timestamp"]).isoformat(" ", timespec="seconds")
    if args.format == "table-full":
        rows = [("Sequence", str(data.pop("sequence"))), ("Time", stamp), *fields(data)]
        rows = [(ascii(k)[1:-1], ascii(v)[1:-1]) for k, v in rows]
        left = max(len(k) for k, v in rows)
        right = max(len(v) for k, v in rows)
        border = "+-" + "-" * left + "-+-" + "-" * right + "-+"
        print(border)
        for k, v in rows:
            print(f"| {k:<{left}} | {v:<{right}} |")
        print(border)
    else:
        layout = "| {:>9} | {:19} | {:8} | {:>4} | {:>10} | {:>10} | {} |"
        if first:
            print(
                layout.format(
                    "Sequence",
                    "Time",
                    "Method",
                    "Code",
                    "Request B",
                    "Response B",
                    "URL",
                )
            )
        print(
            layout.format(
                data["sequence"],
                stamp,
                req.get("method", data["type"]),
                res.get("status_code", "-"),
                str(req.get("size", "-")),
                str(res.get("size", "-")),
                req.get("url", "-"),
            )
        )


def emit(f, seq, stamp, args, first):
    data = record(f, seq, stamp, args)
    if args.format == "json":
        for side, body in bodies(f, args):
            data[side].update(body)
        print(
            "" if first else ",", json.dumps(data, allow_nan=False), sep="", flush=True
        )
    else:
        table(data, args, first)
        for side, body in bodies(f, args):
            label = "truncated" if body.get("body_truncated") else "full"
            print(
                f"--- {side.title()} body [{seq}] ({body.get('body_encoding', 'missing')}, {label}) ---"
            )
            print(body["body"] if body["body"] is not None else "[missing]")
            print(f"--- End {side} body ---")


def scan(reader, args, flt):
    where = " FROM flows WHERE 1"
    params = []
    for op, bound in [(">=", args.since), ("<", args.until)]:
        if bound:
            where += f" AND timestamp {op} ?"
            params.append(bound.timestamp())
    direction = "DESC" if args.reverse else "ASC"
    order = f" ORDER BY timestamp {direction},sequence {direction}"
    db = reader.db
    if args.progress:
        total = db.execute("SELECT count(*)" + where, params).fetchone()[0]
    rows = db.execute(
        "SELECT sequence,timestamp,flow_id,payload_version,raw_length" + where + order,
        params,
    )
    start = last = time.monotonic()
    scanned = matches = 0
    for scanned, (seq, stamp, uid, version, length) in enumerate(rows, 1):
        if version == 2 or length > sqlite._MAX_FRAGMENT_MATERIALIZE:
            raw = bytearray()
            for chunk in reader.iter_raw(uid):
                raw.extend(chunk)
            state = sqlite.compat.migrate_flow(tnetstring.loads(bytes(raw)))
            f = flow.Flow.from_state(state)
            del raw, state
        else:
            f = reader.get_flow(uid)
        if f and flowfilter.match(flt, f):
            emit(f, seq, stamp, args, not matches)
            matches += 1
            if matches == args.limit:
                break
        if args.progress and (now := time.monotonic()) - last >= 0.25:
            speed = scanned / (now - start)
            print(
                f"{scanned}/{total} | {matches} matches | {speed:.1f} flows/s | ETA {(total - scanned) / speed:.0f}s",
                file=sys.stderr,
                end="\r" if sys.stderr.isatty() else "\n",
            )
            last = now
    if args.progress:
        elapsed = max(time.monotonic() - start, 1e-9)
        print(
            f"Done: {scanned}/{total} | {matches} matches | {scanned / elapsed:.1f} flows/s | {elapsed:.2f}s",
            file=sys.stderr,
        )
    if args.format != "json":
        print(f"{matches} matches")
    return 0 if matches else 1


def main(argv=None):
    reference = "\n".join(
        f"  {syntax:<20} {description}" for syntax, description in flowfilter.help
    )
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""Filter syntax:
  Pass the expression as one shell argument. Omit it to match all flows.
  Quote regexes containing spaces. Append c to a regex filter for a
  case-sensitive match (e.g. ~bsc). A bare regex matches the URL.

Examples:
  '~m POST & (~c 429 | ~c 503)'
  '~bs "rate limit" & !~d localhost'
  '~dt >= 2026-05-20'

Filters and operators:
{reference}""",
    )
    parser.add_argument("database")
    parser.add_argument("filter", nargs="?", default="~all")
    parser.add_argument(
        "-f",
        "--format",
        choices=["table-compact", "table-full", "json"],
        default="table-compact",
    )
    parser.add_argument(
        "-b",
        "--bodies",
        choices=["none", "request", "q", "response", "s", "both"],
        default="none",
    )
    parser.add_argument(
        "--max-body-size",
        type=int,
        help="Decoded bytes per displayed body (default: unlimited)",
    )
    parser.add_argument("-p", "--progress", action="store_true")
    parser.add_argument("-r", "--reverse", action="store_true")
    parser.add_argument("-n", "--limit", type=int)
    parser.add_argument(
        "--since", type=datetime.fromisoformat, help="Inclusive ISO datetime"
    )
    parser.add_argument(
        "--until", type=datetime.fromisoformat, help="Exclusive ISO datetime"
    )
    args = parser.parse_args(argv)
    if args.limit is not None and args.limit < 1:
        parser.error("limit must be positive")
    if args.max_body_size is not None and args.max_body_size < 0:
        parser.error("max-body-size cannot be negative")
    if args.format == "json":
        print("[")
    try:
        flt = flowfilter.parse(args.filter)
        with sqlite.SQLiteFlowReader(args.database) as reader:
            return scan(reader, args, flt)
    except (sqlite.StorageError, sqlite3.Error, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if args.format == "json":
            print("]")


if __name__ == "__main__":
    sys.exit(main())
