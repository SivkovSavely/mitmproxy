"""Estimate weekly Codex percentage points by OpenCode conversation, from one account."""

import argparse
import json
import sqlite3
import sys
from collections import Counter
from collections import defaultdict
from contextlib import closing
from datetime import datetime
from math import sumprod
from pathlib import Path
from statistics import mean

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

DEFAULT_WEIGHTS = (0.3806836836151334, 0.01733287713208036, 1.510881017418115)


def groups(parents, costs):
    trees = defaultdict(dict)
    for session, cost in costs.items():
        root = session
        seen = set()
        while root in parents and parents[root]:
            if root in seen:
                raise ValueError("cycle in OpenCode parent IDs")
            seen.add(root)
            root = parents[root]
        trees[root if root in parents else None][session] = cost
    return trees


def fit(samples):
    """Nonnegative least squares by coordinate descent: each sample costs one point."""
    columns = list(zip(*samples))
    gram = [[sumprod(x, y) for y in columns] for x in columns]
    target = list(map(sum, columns))
    weights = [0.0] * len(columns)
    for _ in range(1000):
        before = weights.copy()
        for i, row in enumerate(gram):
            if row[i]:
                weights[i] = max(
                    0.0, weights[i] + (target[i] - sumprod(row, weights)) / row[i]
                )
        if max(abs(x - y) for x, y in zip(before, weights)) < 1e-10:
            break
    return weights


def tokens(body):
    for line in (body or b"").splitlines():
        if line.startswith(b"data:") and b"response.completed" in line:
            event = json.loads(line[5:])
            if event.get("type") == "response.completed":
                usage = event["response"]["usage"]
                cached = usage["input_tokens_details"]["cached_tokens"]
                return usage["input_tokens"] - cached, cached, usage["output_tokens"]
    return None


def observations(reader, since, cache, refresh):
    cache.execute("""CREATE TABLE IF NOT EXISTS observations (
        uid TEXT PRIMARY KEY, size INTEGER, reset INTEGER, percent INTEGER,
        session TEXT, uncached INTEGER, cached INTEGER, output INTEGER)""")
    hits = extracted = 0
    rows = reader.db.execute(
        """SELECT flow_id,raw_length FROM flows WHERE timestamp>=?
        AND host='chatgpt.com' AND path='/backend-api/codex/responses'
        AND status_code=200 ORDER BY timestamp,sequence""",
        (since,),
    )
    for uid, size in rows:
        if not refresh:
            row = cache.execute(
                "SELECT reset,percent,session,uncached,cached,output FROM observations WHERE uid=? AND size=?",
                (uid, size),
            ).fetchone()
            if row:
                hits += 1
                yield row
                continue
        f = reader.get_flow(uid)
        if refresh:
            cache.execute("DELETE FROM observations WHERE uid=?", (uid,))
        h = f.response.headers
        if (
            h.get("x-codex-plan-type"),
            h.get("x-codex-active-limit"),
            h.get("x-codex-primary-window-minutes"),
        ) != ("pro", "premium", "10080"):
            continue
        end = int(h["x-codex-primary-reset-at"])
        p = int(h["x-codex-primary-used-percent"])
        usage = tokens(f.response.get_content(strict=False))
        session = (
            f.request.headers.get("session-id")
            or f.request.headers.get("x-session-id")
            or "unknown"
        )
        row = (end, p, session, *(usage or (None, None, None)))
        cache.execute(
            "INSERT OR REPLACE INTO observations VALUES (?,?,?,?,?,?,?,?)",
            (uid, size, *row),
        )
        extracted += 1
        if extracted % 500 == 0:
            cache.commit()
        yield row
    cache.commit()
    print(f"{hits} cached, {extracted} extracted", file=sys.stderr)


def scan(reader, since, cache, refresh):
    totals = defaultdict(lambda: [0, 0, 0])
    counts = Counter()
    windows = defaultdict(list)
    reset = level = None
    skipped = 0
    for end, p, session, *usage in observations(reader, since, cache, refresh):
        # Ignore reset timestamp jitter and stale readings from parallel requests.
        if reset is None or abs(end - reset) > 120:
            reset = end
            level = p
            bucket = None
        if p > level:
            # Drop partial first/last bins and gaps in meter observations.
            if bucket is not None and p == level + 1 and any(bucket):
                windows[reset].append(tuple(x / 1e6 for x in bucket))
            bucket = [0, 0, 0]
            level = p
        if usage[0] is None:
            skipped += 1
            continue
        counts[session] += 1
        for i, n in enumerate(usage):
            totals[session][i] += n
            if bucket is not None:
                bucket[i] += n
    print(
        f"{counts.total()} completions, {skipped} missing completions", file=sys.stderr
    )
    return [b for bins in windows.values() for b in bins], totals, counts


def model(bins, kind):
    if kind == "total":
        return fit([(sum(b),) for b in bins]) * 3
    if kind == "uncached+output":
        a, c = fit([(a, c) for a, b, c in bins])
        return [a, 0, c]
    return fit(bins)


def calibrate(bins):
    if len(bins) < 20:
        raise ValueError(
            "need at least 20 complete percentage intervals for calibration"
        )
    split = len(bins) * 3 // 4
    train, test = bins[:split], bins[split:]
    print(f"{split} training, {len(test)} held out intervals", file=sys.stderr)
    scores = {}
    for kind in ("total", "uncached+output", "separate"):
        weights = model(train, kind)
        errors = [sumprod(b, weights) - 1 for b in test]
        scores[kind] = mean(map(abs, errors))
        print(
            f"{kind}: MAE {scores[kind]:.4f} pp, cumulative error {sum(errors):+.3f} pp",
            file=sys.stderr,
        )
    best = min(scores, key=scores.get)
    weights = model(bins, best)
    print(
        f"{best} refit: pp per million uncached, cached, output: {weights}",
        file=sys.stderr,
    )
    return weights


def opencode_usage(db, since):
    totals = {}
    counts = Counter()
    # OpenCode splits reasoning out of output, and cached reads out of input.
    for sid, n, a, b, c in db.execute(
        """
        SELECT session_id,count(*),sum(data->>'$.tokens.input'),
            sum(coalesce(data->>'$.tokens.cache.read',0)),
            sum(coalesce(data->>'$.tokens.output',0)+coalesce(data->>'$.tokens.reasoning',0))
        FROM message WHERE time_created>=? AND data->>'$.providerID'='openai'
          AND data->>'$.tokens.input' IS NOT NULL AND coalesce(data->>'$.tokens.total',1)>0
        GROUP BY session_id""",
        (since * 1000,),
    ):
        totals[sid] = (a, b, c)
        counts[sid] = n
    return totals, counts


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Run calibrate DATABASE to fit and save weights. Without DATABASE, report OpenAI messages from OpenCode only. With DATABASE, report captured Codex completions without refitting.",
    )
    parser.add_argument("action", nargs="?", metavar="[calibrate] DATABASE")
    parser.add_argument("database", nargs="?", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path.home() / ".cache/mitmproxy/codex-usage.sqlite3",
        help="Statistics and weights SQLite file (use one per account)",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Re-extract statistics from the supplied flow database",
    )
    parser.add_argument(
        "--opencode",
        type=Path,
        default=Path.home() / ".local/share/opencode-fork/opencode.db",
    )
    parser.add_argument(
        "--since", type=datetime.fromisoformat, default="2026-12-23T11:48:00+05:00"
    )
    parser.add_argument(
        "--session", help="Only show the conversation containing this session ID"
    )
    args = parser.parse_args(argv)
    fitting = args.action == "calibrate"
    if fitting and (not args.database or args.session):
        parser.error("calibrate requires DATABASE and does not accept --session")
    if not fitting and args.database:
        parser.error("unexpected second database")
    database = args.database if fitting else args.action
    if args.refresh and not database:
        parser.error("--refresh requires a flow database")
    since = args.since.timestamp()
    args.cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    args.cache.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(args.cache)) as cache:
        cache.execute(
            "CREATE TABLE IF NOT EXISTS calibration (id INTEGER PRIMARY KEY, uncached REAL, cached REAL, output REAL)"
        )
        if database:
            from mitmproxy.io.sqlite import SQLiteFlowReader

            with SQLiteFlowReader(database) as reader:
                bins, totals, counts = scan(reader, since, cache, args.refresh)
            if fitting:
                try:
                    weights = calibrate(bins)
                except ValueError as exc:
                    parser.error(str(exc))
                cache.execute(
                    "INSERT OR REPLACE INTO calibration VALUES (1,?,?,?)", weights
                )
                cache.commit()
                print(f"Saved calibration to {args.cache}", file=sys.stderr)
                return
        weights = cache.execute(
            "SELECT uncached,cached,output FROM calibration WHERE id=1"
        ).fetchone()
        if weights is None:
            weights = DEFAULT_WEIGHTS
            print("Using built-in Pro weights", file=sys.stderr)
    with closing(
        sqlite3.connect(args.opencode.resolve().as_uri() + "?mode=ro", uri=True)
    ) as db:
        parents = dict(db.execute("SELECT id,parent_id FROM session"))
        if not database:
            totals, counts = opencode_usage(db, since)
    costs = {sid: sumprod(t, weights) / 1e6 for sid, t in totals.items()}
    trees = groups(parents, costs)
    print(
        f"{len(trees) - (None in trees)} conversations, {len(trees.get(None, {}))} unlinked sessions, {sum(costs.values()):.3f} pp estimated",
        file=sys.stderr,
    )
    print("weekly_pp\trequests\trole\tsession\tparent")
    for root, tree in sorted(trees.items(), key=lambda item: -sum(item[1].values())):
        if args.session and root != args.session and args.session not in tree:
            continue
        if root:
            print(
                f"{sum(tree.values()):.5f}\t{sum(counts[s] for s in tree)}\ttotal\t{root}\t-"
            )
            print(f"{tree.get(root, 0):.5f}\t{counts[root]}\troot-only\t{root}\t-")
        for sid in sorted(tree, key=tree.get, reverse=True):
            if sid != root and (root or not args.session or sid == args.session):
                role = "subagent" if root else "unlinked"
                print(
                    f"{tree[sid]:.5f}\t{counts[sid]}\t{role}\t{sid}\t{parents.get(sid) or '-'}"
                )


if __name__ == "__main__":
    main()
