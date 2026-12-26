import threading

import pytest

from mitmproxy.io import sqlite_progress


def test_heartbeat_during_blocking_call(monkeypatch, capsys):
    progress = sqlite_progress.Progress()
    ready = threading.Event()
    ticks = threading.Event()
    waits = []
    wait = progress._stop.wait

    def tick(timeout):
        waits.append(timeout)
        if len(waits) <= 2:
            return not ready.wait(2)
        ticks.set()
        return wait(2)

    monkeypatch.setattr(progress._stop, "wait", tick)
    with progress:
        progress.phase = "reading"
        progress.checkpoint(None, 0, 100, 0)
        ready.set()
        assert ticks.wait(2)
        lines = capsys.readouterr().err.splitlines()
    assert waits == [10, 10, 10]
    assert len(lines) == 2
    for line in lines:
        assert "phase=reading" in line and "count=0/100" in line
        assert "checkpoint=None" in line and "eta=?" in line
    assert not progress._thread.is_alive()


def test_resume_error(monkeypatch, capsys):
    class Full(Exception):
        sqlite_errorcode = 13
        sqlite_errorname = "SQLITE_FULL"

    now = 100
    monkeypatch.setattr(sqlite_progress, "monotonic", lambda: now)
    with pytest.raises(Full), sqlite_progress.Progress() as progress:
        progress.resumable = True
        progress.phase = "writing"
        progress.checkpoint(90, 40, 100, 80 << 20)
        progress.reset("verify-destination")
        progress.observe(100, 1 << 20)
        progress.phase = "writing"
        now += 10
        progress.checkpoint(110, 50, 100, 100 << 20)
        progress.read(120)
        progress.read(119)
        raise Full("disk full")
    line = capsys.readouterr().err
    assert "Full: disk full" in line and "code=13 name=SQLITE_FULL" in line
    assert "elapsed=10s phase=writing" in line
    assert "last_read=119 checkpoint=110 count=50/100" in line
    assert "2.00 MiB/s eta=50s" in line and "resumable=True" in line
    assert not progress._thread.is_alive()


def test_interrupt_before_checkpoint(capsys):
    with pytest.raises(KeyboardInterrupt), sqlite_progress.Progress() as progress:
        assert not progress.resumable
        raise KeyboardInterrupt
    line = capsys.readouterr().err
    assert "KeyboardInterrupt" in line and "resumable=False" in line
    assert "last_read=None checkpoint=None" in line


def test_reset_observed_work(monkeypatch, capsys):
    now = 0
    monkeypatch.setattr(sqlite_progress, "monotonic", lambda: now)
    with sqlite_progress.Progress() as progress:
        progress.checkpoint(90, 40, 100, 80 << 20)
        progress.read(91)
        now = 100
        progress.reset("copy")
        progress.observe(7, 4 << 20)
        now += 2
        progress._report()
        line = capsys.readouterr().err
        assert "elapsed=2s phase=copy last_read=7 checkpoint=90" in line
        assert "observed=1" in line and "2.00 MiB/s" in line
        progress.reset("verify-source")
        progress._report()
        line = capsys.readouterr().err
        assert "last_read=None checkpoint=90" in line
        assert "observed=0" in line and "0.00 MiB/s" in line
        progress.reset("delta")
        progress.checkpoint(None, 0, 10, 0)
        progress._report()
        assert "count=0/10" in capsys.readouterr().err
