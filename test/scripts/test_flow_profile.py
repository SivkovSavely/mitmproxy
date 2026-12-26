import json
from dataclasses import dataclass

from scripts.flow_profile import Profile


@dataclass
class Body:
    start: int
    end: int
    side: str = "request"
    kind: str = "llm-json"
    session: bytes | None = None


def test_flow_groups_and_privacy():
    def sample():
        profile = Profile()
        profile.add(b"secret", [], "private.test", "/hidden?q=secret", 1, None, 4)
        profile.add(b"ab", [], "private.test", "/hidden", 2, None, 3)
        profile.add(b"", [], "other.test", "/hidden", 3, 0, 1)
        return profile.report()

    report = sample()
    assert report["total"] == {
        "count": 3,
        "logical_bytes": 8,
        "estimated_stored_bytes": 8,
    }
    assert report["by_version"]["2"]["estimated_stored_bytes"] == 3
    for key in ("by_host", "by_endpoint"):
        assert sorted(v["count"] for v in report[key].values()) == [1, 2]
        assert sorted(v["estimated_stored_bytes"] for v in report[key].values()) == [
            1,
            7,
        ]
        assert report[key].keys().isdisjoint(sample()[key])
    for secret in ("private", "hidden", "secret"):
        assert secret not in json.dumps(report)


def test_body_offsets_and_reuse():
    profile = Profile()
    for session, block in [(None, None), (b"a", 0), (b"a", 1), (b"b", 1)]:
        bodies = [
            Body(1, 3, kind="json", session=session),
            Body(4, 8, "response", "asset"),
        ]
        profile.add(
            b"_{}#data", bodies, None, None, 2 if block is None else 3, block, 4
        )
    report = profile.report()
    assert report["by_kind"]["request:json"] == {
        "count": 4,
        "logical_bytes": 8,
        "estimated_stored_bytes": 4,
    }
    assert report["by_kind"]["response:asset"]["estimated_stored_bytes"] == 8
    reuse = report["redundancy"]["exact_body"]
    assert reuse["repeated"] == {
        "count": 6,
        "logical_bytes": 18,
        "estimated_stored_bytes": 9,
    }
    assert reuse["cross_session"]["logical_bytes"] == 2
    assert reuse["cross_block"]["logical_bytes"] == 6


def test_llm_reuse_and_longest_prefix():
    profile = Profile()
    system = {"role": "system", "content": "secret prompt"}
    for i, messages in enumerate(
        [[system, "one"], [system, "two"], [system, "one", "three"]]
    ):
        raw = json.dumps(
            {"messages": messages, "tools": [{"name": "secret tool"}, {"id": i}]}
        ).encode()
        profile.add(
            raw,
            [Body(0, len(raw), session=f"secret{i}".encode())],
            None,
            None,
            3,
            i,
            len(raw),
        )
    report = profile.report()
    assert "secret" not in json.dumps(report)
    reuse = report["redundancy"]
    assert reuse["exact_body"]["repeated"]["count"] == 0
    assert reuse["system_prompt"]["cross_session"]["count"] == 2
    assert reuse["tool_definition"]["cross_block"]["count"] == 2
    prefix = reuse["conversation_prefix"]["repeated"]
    assert prefix["count"] == 2
    assert (
        prefix["logical_bytes"]
        == 2 * len(b'{"content":"secret prompt","role":"system"}') + 5
    )


def test_responses_input_prefix():
    profile = Profile()
    for tail in ("one", "two"):
        raw = json.dumps({"input": ["first", "second", tail]}).encode()
        profile.add(raw, [Body(0, len(raw))], None, "/v1/responses", 1, None, len(raw))
    prefix = profile.report()["redundancy"]["conversation_prefix"]["repeated"]
    assert prefix["count"] == 1
    assert prefix["logical_bytes"] == len(b'"first""second"')


def test_embedding_input_has_no_prefix():
    profile = Profile()
    for tokens in ([1, 2], [1, 3], [[1], [2]], [[1], [3]]):
        raw = json.dumps({"input": tokens}).encode()
        profile.add(raw, [Body(0, len(raw))], None, None, 1, None, len(raw))
    prefix = profile.report()["redundancy"]["conversation_prefix"]["repeated"]
    assert prefix["count"] == 0


def test_scalar_responses_input_prefix():
    profile = Profile()
    for value in ("first", ["first", "second"]):
        raw = json.dumps({"input": value}).encode()
        profile.add(raw, [Body(0, len(raw))], None, "/v1/responses", 1, None, len(raw))
    prefix = profile.report()["redundancy"]["conversation_prefix"]["repeated"]
    assert prefix["count"] == 1
    assert prefix["logical_bytes"] == len(b'"first"')


def test_empty_prompts_are_not_reused():
    profile = Profile()
    for role in ("system", "developer"):
        messages = [{"role": role}] + [
            {"role": role, "content": value} for value in (None, "", [])
        ]
        raw = json.dumps({"messages": messages}).encode()
        profile.add(raw, [Body(0, len(raw))], None, None, 1, None, len(raw))
    assert profile.report()["redundancy"]["system_prompt"]["repeated"]["count"] == 0


def test_instructions_and_developer_prompts():
    profile = Profile()
    developer = {"role": "developer", "content": "rules"}
    for key in ("messages", "input"):
        raw = json.dumps({"instructions": "init", key: [developer]}).encode()
        profile.add(raw, [Body(0, len(raw))], None, None, 1, None, len(raw))
    prompts = profile.report()["redundancy"]["system_prompt"]["repeated"]
    assert prompts["count"] == 2
    assert prompts["logical_bytes"] == len(b'"init""rules"')


def test_top_level_system_and_invalid_inputs():
    profile = Profile()
    for raw in [
        b"\xff",
        b"[]",
        b'{"system":"init","messages":null}',
        b'{"system":"init"}',
    ]:
        profile.add(raw, [Body(0, len(raw))], None, None, 1, None, 1)
    prompts = profile.report()["redundancy"]["system_prompt"]
    assert prompts["repeated"]["count"] == 1
    assert prompts["cross_session"]["count"] == prompts["cross_block"]["count"] == 0
