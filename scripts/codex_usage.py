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

from mitmproxy.io.sqlite import SQLiteFlowReader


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


def scan(reader, since):
    totals = defaultdict(lambda: [0, 0, 0])
    counts = Counter()
    windows = defaultdict(list)
    reset = level = None
    skipped = 0
    rows = reader.db.execute(
        """SELECT flow_id FROM flows WHERE timestamp>=?
        AND host='chatgpt.com' AND path='/backend-api/codex/responses'
        AND status_code=200 ORDER BY timestamp,sequence""",
        (since,),
    )
    for (uid,) in rows:
        f = reader.get_flow(uid)
        h = f.response.headers
        if (
            h.get("x-codex-plan-type"),
            h.get("x-codex-active-limit"),
            h.get("x-codex-primary-window-minutes"),
        ) != ("pro", "premium", "10080"):
            continue
        end = int(h["x-codex-primary-reset-at"])
        p = int(h["x-codex-primary-used-percent"])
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
        usage = tokens(f.response.get_content(strict=False))
        if usage is None:
            skipped += 1
            continue
        session = (
            f.request.headers.get("session-id")
            or f.request.headers.get("x-session-id")
            or "unknown"
        )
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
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
    args = parser.parse_args()
    with closing(
        sqlite3.connect(args.opencode.resolve().as_uri() + "?mode=ro", uri=True)
    ) as db:
        parents = dict(db.execute("SELECT id,parent_id FROM session"))
    with SQLiteFlowReader(args.database) as reader:
        bins, totals, counts = scan(reader, args.since.timestamp())
    try:
        weights = calibrate(bins)
    except ValueError as exc:
        parser.error(str(exc))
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
