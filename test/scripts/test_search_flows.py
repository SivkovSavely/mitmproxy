import json

import pytest

from mitmproxy import flowfilter
from mitmproxy.io import sqlite
from mitmproxy.test import tflow


def test_filter_help(capsys):
    from scripts import search_flows

    with pytest.raises(SystemExit) as result:
        search_flows.main(["--help"])
    assert result.value.code == 0
    output = capsys.readouterr().out
    for syntax, description in flowfilter.help:
        assert any(
            syntax in line and description in line for line in output.splitlines()
        )


@pytest.fixture
def search(tmp_path, capsys):
    path = tmp_path / "flows.db"
    with sqlite.SQLiteFlowStore(path) as store:
        f = tflow.tflow(resp=True)
        f.response.headers.add("X-Test", "one")
        f.response.headers.add("X-Test", "two")
        f.response.content = b"abcdef"
        f.backup()
        f.request.content = b"private"
        store.write(f.get_state())
        store.write(tflow.tflow().get_state())

    def run(*args, code=0):
        from scripts import search_flows

        assert search_flows.main([str(path), *args]) == code
        return capsys.readouterr()

    return run


def test_json(search):
    result = search(
        "~bs def", "-f", "json", "--progress", "-b", "s", "--max-body-size", "3"
    )
    assert "flows/s" in result.err
    (flow,) = json.loads(result.out)
    assert flow["response"]["body"] == "abc"
    assert flow["response"]["body_truncated"]
    assert flow["response"]["headers"][-2:] == [["X-Test", "one"], ["X-Test", "two"]]
    assert flow["request"]["timestamp_start"] == 946681200
    assert "private" not in result.out
    assert "body" not in flow["backup"]["request"]
    assert len(json.loads(search("-f", "json").out)) == 2
    assert json.loads(search("~c 499", "-f", "json", code=1).out) == []


def test_tables(search):
    compact = search("--reverse", "-n", "1").out
    assert "Sequence" in compact and "X-Test" not in compact
    full = search("~s", "-f", "table-full", "-b", "both").out
    assert full.count("X-Test") >= 2 and "qvalue" in full
    assert full.index("private") > full.rindex("|")
    assert "abcdef" in full
    assert "private" not in search("-f", "table-full").out
