"""Aggregate a bounded flow sample without retaining payloads or reporting content."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from hashlib import blake2b
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scripts.flow_parts import Body


def _encode(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8", "surrogatepass")


def _stats():
    return {"count": 0, "logical_bytes": 0, "estimated_stored_bytes": 0}


def _add(stats, size, stored):
    stats["count"] += 1
    stats["logical_bytes"] += size
    stats["estimated_stored_bytes"] += stored


class Profile:
    """Stored estimates use the flow's stored/raw ratio, excluding framing from body sizes.

    Redundancy categories overlap. Cross-scope reuse counts the first copy in
    each additional known session or block. JSON sizes use compact, sorted UTF-8.
    """

    def __init__(self):
        self._key = os.urandom(32)
        self._total = _stats()
        self._groups = {
            name: {} for name in ("by_host", "by_endpoint", "by_version", "by_kind")
        }
        self._reuse = {
            name: {
                scope: _stats()
                for scope in ("repeated", "cross_session", "cross_block")
            }
            for name in (
                "exact_body",
                "system_prompt",
                "tool_definition",
                "conversation_prefix",
            )
        }
        self._seen = {name: {} for name in self._reuse}

    def _digest(self, data: bytes) -> bytes:
        return blake2b(data, key=self._key, digest_size=16).digest()

    def add(
        self,
        raw: bytes,
        bodies: list[Body],
        host: str | None,
        path: str | None,
        version: int,
        block: int | None,
        stored: int,
    ) -> None:
        _add(self._total, len(raw), stored)
        endpoint = (host, path.partition("?")[0] if path is not None else None)
        for group, label in (
            ("by_host", self._digest(_encode(host)).hex()),
            ("by_endpoint", self._digest(_encode(endpoint)).hex()),
            ("by_version", str(version)),
        ):
            _add(self._groups[group].setdefault(label, _stats()), len(raw), stored)

        ratio = stored / len(raw) if raw else 0
        for body in bodies:
            data = raw[body.start : body.end]
            kind = f"{body.side}:{body.kind}"
            _add(
                self._groups["by_kind"].setdefault(kind, _stats()),
                len(data),
                len(data) * ratio,
            )
            self._record(
                "exact_body",
                [(self._digest(data), len(data))],
                body.session,
                block,
                ratio,
            )
            if body.side == "request" and body.kind == "llm-json":
                self._llm(data, body.session, block, ratio)

    def _record(self, name, candidates, session, block, ratio):
        # Candidates are either one item or successively longer message prefixes.
        matches = {}
        seen = self._seen[name]
        for digest, size in candidates:
            if digest in seen:
                matches["repeated"] = size
            scopes = seen.setdefault(digest, {})
            for scope, value in (("cross_session", session), ("cross_block", block)):
                if value is None:
                    continue
                ids = scopes.setdefault(scope, set())
                if ids and value not in ids:
                    matches[scope] = size
                ids.add(value)
        for scope, size in matches.items():
            _add(self._reuse[name][scope], size, size * ratio)

    def _llm(self, data, session, block, ratio):
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            return
        if not isinstance(obj, dict):
            return

        def item(name, value):
            encoded = _encode(value)
            self._record(
                name, [(self._digest(encoded), len(encoded))], session, block, ratio
            )

        for key in ("system", "instructions"):
            if obj.get(key):
                item("system_prompt", obj[key])
        if isinstance(tools := obj.get("tools"), list):
            for tool in tools:
                item("tool_definition", tool)
        for key in ("messages", "input"):
            messages = obj.get(key)
            if key == "input" and isinstance(messages, str):
                messages = [messages]
            if not isinstance(messages, list) or not messages:
                continue
            if key == "input" and not isinstance(messages[0], (str, dict)):
                continue
            prefixes = []
            prefix = b""
            size = 0
            for message in messages:
                if isinstance(message, dict) and message.get("role") in (
                    "system",
                    "developer",
                ):
                    if content := message.get("content"):
                        item("system_prompt", content)
                encoded = _encode(message)
                prefix = self._digest(prefix + encoded)
                size += len(encoded)
                prefixes.append((prefix, size))
            self._record("conversation_prefix", prefixes, session, block, ratio)

    def report(self) -> dict:
        return deepcopy(
            {"total": self._total, **self._groups, "redundancy": self._reuse}
        )
