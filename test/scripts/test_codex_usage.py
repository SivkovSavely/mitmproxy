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
