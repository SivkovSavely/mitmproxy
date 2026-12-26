import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from hashlib import sha256

import pytest

from mitmproxy.io import sqlite
from mitmproxy.io import sqlite_blocks
from mitmproxy.io import tnetstring
from scripts import benchmark_flows as bench


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "source #space.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute(sqlite._SCHEMA)
        db.execute(sqlite._CHUNKS)
        db.execute(sqlite._BLOCKS)
        db.execute(f"PRAGMA application_id={sqlite._APP_ID}")
        db.execute("PRAGMA user_version=1")
        raw = tnetstring.dumps(
            {
                "request": {
                    "path": b"/messages",
                    "content": b'{"messages":["secret"]}',
                },
                "response": {"content": b'data: {"id":"secret"}\n\n'},
            }
        )
        refs = sqlite_blocks.store_block(
            db, sqlite.zstd.compress(raw * 2), [(3, raw), (4, raw)]
        )
        for i, codec, payload in [
            (1, "zstd", sqlite.zstd.compress(raw)),
            (2, "zstd-chunks", sha256(raw).digest()),
            (3, "zstd-block", refs[3]),
            (4, "zstd-block", refs[4]),
        ]:
            db.execute(
                "INSERT INTO flows VALUES(?,?,0,'http','POST','secret','/secret',200,0,0,?,?,NULL,?,?)",
                (i, str(i), min(i, 3), codec, len(raw), payload),
            )
        db.execute(
            "INSERT INTO flow_payload_chunks VALUES(2,0,?,?)",
            (len(raw), sqlite.zstd.compress(raw)),
        )
        db.commit()
    return path


def test_cli(source):
    original = source.read_bytes()
    output = subprocess.check_output(
        [sys.executable, "-m", "scripts.benchmark_flows", str(source), "--reads", "2"]
    )
    assert source.read_bytes() == original
    assert b"secret" not in output
    result = json.loads(output)
    assert result["profile"]["by_version"]["3"]["count"] == 2
    assert result["profile"]["redundancy"]["exact_body"]["repeated"]["count"] == 6
    assert len(result["results"]) == 11
    for row in result["results"]:
        assert row["verified"] == 4
        assert row["bytes"] > 0
        if sys.platform == "win32":
            assert row["peak_rss_mib"] is None
        else:
            assert row["peak_rss_mib"] > 0
        assert row["decoder_cold_ms"] > 0 and row["repeat_ms"] > 0


def test_inline_selection_uses_benchmark_level(source):
    with closing(sqlite3.connect(":memory:")) as src:
        bench.sample(source, src, 3, 2, 1024)
        src.execute("UPDATE sample SET raw=?", (tnetstring.dumps({}),))
        for stored in (1, 100000):
            src.execute("UPDATE sample SET version=1, stored=?", (stored,))
            with closing(sqlite3.connect(":memory:")) as dst:
                bench.baseline(src, dst, 32, 9)
                assert dst.execute("SELECT version FROM flows").fetchall() == [
                    (1,),
                    (1,),
                ]


def test_block_baseline_uses_existing_reference(source):
    with (
        closing(sqlite3.connect(":memory:")) as src,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        bench.sample(source, src, 3, 2, 1024)
        bench.baseline(src, dst, 32, 3)
        assert dst.execute("SELECT version FROM flows").fetchall() == [(3,), (3,)]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux process high water mark")
def test_peak_memory(monkeypatch):
    import resource

    monkeypatch.setattr(resource, "getrusage", lambda _: None)
    assert bench.peak_rss_mib() > 0


def test_windows_memory_unavailable(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    assert bench.peak_rss_mib() is None


def test_sample_limits(source):
    with closing(sqlite3.connect(":memory:")) as db:
        result = bench.sample(source, db, 2, 2, 1024)
        assert result["total"]["count"] == 2
        assert db.execute(
            "select sequence from sample order by sequence"
        ).fetchall() == [(2,), (3,)]
    with (
        closing(sqlite3.connect(":memory:")) as db,
        pytest.raises(ValueError, match="sample"),
    ):
        bench.sample(source, db, None, 1, 1)


def test_bad_chunk(source):
    with closing(sqlite3.connect(source)) as db:
        db.execute("DELETE FROM flow_payload_chunks")
        db.commit()
    with (
        closing(sqlite3.connect(":memory:")) as db,
        pytest.raises(ValueError, match="chunk"),
    ):
        bench.sample(source, db, None, 10, 1024)
