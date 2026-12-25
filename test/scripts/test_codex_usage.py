import json
import sqlite3

import pytest


def test_nested_conversations():
    from scripts.codex_usage import groups

    trees = groups(
        {"root": None, "a": "root", "b": "a"}, {"root": 1, "a": 2, "b": 3, "other": 4}
    )
    assert trees["root"] == {"root": 1, "a": 2, "b": 3}
    assert trees[None] == {"other": 4}


def test_meter():
    from scripts.codex_usage import fit

    samples = [(1, 0, 0), (0, 2, 0), (0, 0, 0.5)] * 10
    assert fit(samples) == pytest.approx([1, 0.5, 2])


def test_calibrate_and_query(tmp_path, capsys):
    from mitmproxy.io.sqlite import SQLiteFlowStore
    from mitmproxy.test import tflow
    from scripts.codex_usage import main

    flows = tmp_path / "flows.db"
    oc = tmp_path / "oc.db"
    args = ["--cache", str(tmp_path / "cache.db"), "--since", "1970-01-02"]
    with SQLiteFlowStore(flows) as store:
        for i in range(22):
            f = tflow.tflow(resp=True)
            f.request.url = "https://chatgpt.com/backend-api/codex/responses"
            f.request.headers["session-id"] = "child"
            for k, v in [
                ("plan-type", "pro"),
                ("active-limit", "premium"),
                ("primary-window-minutes", "10080"),
                ("primary-reset-at", "1000000000"),
                ("primary-used-percent", str(i)),
            ]:
                f.response.headers["x-codex-" + k] = v
            f.response.content = b'data: {"type":"response.completed","response":{"usage":{"input_tokens":1000000,"input_tokens_details":{"cached_tokens":0},"output_tokens":0}}}\n'
            store.write(f.get_state())
    main(["calibrate", str(flows), *args])
    assert not capsys.readouterr().out
    db = sqlite3.connect(oc)
    db.executescript(
        "CREATE TABLE session(id,parent_id);INSERT INTO session VALUES ('root',NULL),('child','root');CREATE TABLE message(session_id,time_created,data);"
    )
    for provider in ["openai", "other"]:
        db.execute(
            "INSERT INTO message VALUES (?,?,?)",
            (
                "child",
                946681200000,
                json.dumps(
                    {
                        "providerID": provider,
                        "tokens": {
                            "input": 500000,
                            "output": 1,
                            "reasoning": 2,
                            "cache": {"read": 3},
                        },
                    }
                ),
            ),
        )
    db.commit()
    db.close()
    query = [*args, "--opencode", str(oc), "--session", "child"]
    main([str(flows), *query])
    result = capsys.readouterr()
    assert "22 cached" in result.err
    assert "22.00000\t22\ttotal" in result.out
    main(query)
    result = capsys.readouterr()
    assert "0.50001\t1\ttotal" in result.out
    assert "training" not in result.err
