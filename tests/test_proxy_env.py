"""The upstream's environment: a minimal base set plus the policy's ``[upstream] env`` names.

The end-to-end proof (a real upstream that reports what it sees) is in ``test_proxy_e2e.py``;
these tests pin the selection rules, including case on Windows, and the policy's validation.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sqlite_mcp_guard.proxy_env import BASE_VARIABLES, build_upstream_environment
from sqlite_mcp_guard.proxy_policy import MAX_ENV_NAMES, ProxyPolicyError, load_proxy_policy

PARENT = {
    "PATH": "/usr/bin",
    "SYSTEMROOT": "C:\\Windows",
    "HOME": "/home/op",
    "ANTHROPIC_API_KEY": "sk-ant-secret",
    "AWS_SECRET_ACCESS_KEY": "aws-secret",
    "DB_PASSWORD": "hunter2",
    "GITHUB_TOKEN": "ghp-secret",
    "SQLITE_MCP_DB_PATH": "incidents.db",
}
SECRETS = ("ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD", "GITHUB_TOKEN")


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
@pytest.mark.attack("proxy upstream environment")
def test_secrets_stay_out_by_default(windows: bool) -> None:
    env = build_upstream_environment(PARENT, [], windows=windows).variables
    assert env == {"PATH": "/usr/bin", "SYSTEMROOT": "C:\\Windows", "HOME": "/home/op"}
    for name in SECRETS:
        assert name not in env


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_policy_names_are_passed_on_purpose(windows: bool) -> None:
    env = build_upstream_environment(PARENT, ["ANTHROPIC_API_KEY", "SQLITE_MCP_DB_PATH"], windows=windows)
    assert env.variables["ANTHROPIC_API_KEY"] == "sk-ant-secret"
    assert env.variables["SQLITE_MCP_DB_PATH"] == "incidents.db"
    assert env.missing == ()
    for name in ("AWS_SECRET_ACCESS_KEY", "DB_PASSWORD", "GITHUB_TOKEN"):
        assert name not in env.variables


def test_windows_compares_names_without_case() -> None:
    parent = {"Path": "C:\\bin", "SystemRoot": "C:\\Windows", "Api_Key": "k"}
    env = build_upstream_environment(parent, ["API_KEY"], windows=True)
    # On Windows these are the same variables, so they pass, under the parent's own spelling.
    assert env.variables == {"Path": "C:\\bin", "SystemRoot": "C:\\Windows", "Api_Key": "k"}
    assert env.missing == ()


@pytest.mark.attack("proxy upstream environment")
def test_posix_names_are_exact() -> None:
    # On POSIX "path" and "PATH" are two variables: a base name does not let its twin through,
    # and a policy name does not reach a variable spelled differently.
    parent = {"PATH": "/bin", "path": "smuggled", "api_key": "secret"}
    env = build_upstream_environment(parent, ["API_KEY"], windows=False)
    assert env.variables == {"PATH": "/bin"}
    assert env.missing == ("API_KEY",)


def test_missing_names_are_reported_by_name() -> None:
    env = build_upstream_environment(PARENT, ["NOT_SET", "DB_PASSWORD"], windows=False)
    assert env.missing == ("NOT_SET",)


def test_base_set_holds_no_credential_names() -> None:
    from sqlite_mcp_guard.redaction import is_secret_name

    assert not [name for name in BASE_VARIABLES if is_secret_name(name)]
    assert "PATH" in BASE_VARIABLES and "SYSTEMROOT" in BASE_VARIABLES


def test_parent_mapping_is_not_changed() -> None:
    parent = dict(PARENT)
    build_upstream_environment(parent, ["DB_PASSWORD"], windows=False)
    assert parent == PARENT


# ---------------------------------------------------------------------- policy


def _load(tmp_path: Path, upstream: str) -> object:
    path = tmp_path / "proxy.toml"
    path.write_text(f"[upstream]\n{upstream}\n\n[tools.echo]\n", encoding="utf-8")
    return load_proxy_policy(path)


def test_policy_env_defaults_to_nothing(tmp_path: Path) -> None:
    path = tmp_path / "proxy.toml"
    path.write_text("[tools.echo]\n", encoding="utf-8")
    assert load_proxy_policy(path).upstream.env == []


def test_policy_env_accepts_plain_names(tmp_path: Path) -> None:
    policy = _load(tmp_path, 'env = ["ANTHROPIC_API_KEY", "_x1"]')
    assert policy.upstream.env == ["ANTHROPIC_API_KEY", "_x1"]  # type: ignore[attr-defined]


@pytest.mark.attack("proxy upstream environment")
@pytest.mark.parametrize(
    "upstream",
    [
        'env = ["*"]',
        'env = ["AWS_*"]',
        'env = ["=C:"]',
        'env = ["A=B"]',
        'env = [""]',
        'env = ["1ABC"]',
        'env = ["API KEY"]',
        'env = ["PATH\\u0000X"]',
        'env = ["API_KEY", "api_key"]',
        'env = ["API_KEY", "API_KEY"]',
        "env = [1]",
        'env = "API_KEY"',
        "env = true",
        "inherit_env = true",
        'pass_through = ["*"]',
        f"env = [{', '.join(f'{chr(34)}V{i}{chr(34)}' for i in range(MAX_ENV_NAMES + 1))}]",
        f'env = ["{"A" * 129}"]',
    ],
    ids=[
        "wildcard",
        "prefix-wildcard",
        "drive-variable",
        "assignment",
        "empty",
        "leading-digit",
        "space",
        "nul",
        "case-duplicate",
        "duplicate",
        "not-a-string",
        "not-a-list",
        "boolean",
        "inherit-everything",
        "unknown-key",
        "too-many",
        "too-long",
    ],
)
def test_policy_cannot_widen_the_environment_by_accident(tmp_path: Path, upstream: str) -> None:
    with pytest.raises(ProxyPolicyError, match="upstream"):
        _load(tmp_path, upstream)
