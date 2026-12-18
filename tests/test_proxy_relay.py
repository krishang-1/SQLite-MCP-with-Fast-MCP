"""Unit tests for the relay's helpers; the relay itself is tested end to end in test_proxy_e2e."""

from __future__ import annotations

import pytest

from sqlite_mcp_guard.proxy_relay import _audit_args, _key, _parse_args, _sniff_id


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (b'{"jsonrpc":"2.0","id":5,"result":{"content":[{"text":"xxxx', 5),
        (b'{"jsonrpc": "2.0", "id": "abc", "result": {', "abc"),
        (b'{"id" :  -3, "result"', -3),
        (b'{"result": {"content": [{"text": "xxxx', None),
        (b'{"id": true, "result"', None),
        (b'{"id": 1.5, "result"', None),
        (b'{"id": {"a": 1}, "result"', None),
        (b'{"id"', None),
    ],
)
def test_sniff_id_reads_only_plain_ids(head: bytes, expected: object) -> None:
    assert _sniff_id(head) == expected


def test_ids_one_and_string_one_are_different_keys() -> None:
    assert _key(1) != _key("1")


def test_audit_args_are_bounded() -> None:
    args = _audit_args("echo", {f"k{i}": "v" * 10_000 for i in range(50)})
    assert len(args) == 20
    assert all(len(v) < 600 for v in args.values())
    assert _audit_args(["x"], "text") == {"requested_tool": "['x']", "arguments": "text"}


def test_command_comes_after_the_double_dash() -> None:
    args, command = _parse_args(["--policy", "p.toml", "--", "uvx", "server", "--policy", "theirs"])
    assert str(args.policy) == "p.toml"
    assert command == ["uvx", "server", "--policy", "theirs"]
