"""The HTTP transport end to end (N2b): the real SDK app behind ``HttpGuard``, on a random local port.

The client is hand-written JSON-RPC over stdlib ``http.client`` (httpx is not installed with
mcp 2.x), so these tests also pin the wire format a real client sees. The guardrails behind the
transport must hold exactly as over stdio; a sample of the attack corpus is replayed to show it.
"""

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import uvicorn

from sqlite_mcp_guard.attack_corpus import SQL_ATTACKS
from sqlite_mcp_guard.http_guard import FailureLimiter
from sqlite_mcp_guard.http_transport import allowed_hosts, build_app
from sqlite_mcp_guard.sdk import streamable_http_app
from sqlite_mcp_guard.server import build_server
from sqlite_mcp_guard.untrusted import PROVENANCE_KEY
from tests.conftest import db_digest

TOKEN = "e2e-" + "k" * 40
ACCEPT = "application/json, text/event-stream"


@dataclass
class Client:
    port: int
    token: str | None = TOKEN
    session: str | None = None
    next_id: int = 1
    statuses: list[int] = field(default_factory=list)

    def raw(self, body: bytes, *, headers: dict[str, str] | None = None, path: str = "/mcp"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        hdrs = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json", "Accept": ACCEPT}
        if self.token is not None:
            hdrs["Authorization"] = f"Bearer {self.token}"
        if self.session is not None:
            hdrs["Mcp-Session-Id"] = self.session
        hdrs.update(headers or {})
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data

    def rpc(self, method: str, params: dict | None = None, **kw):
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}
        self.next_id += 1
        status, headers, data = self.raw(json.dumps(msg).encode(), **kw)
        if status != 200:
            return status, headers, data
        return status, headers, _decode(headers, data)

    def initialize(self) -> None:
        params = {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "e2e", "version": "0"},
        }
        status, headers, reply = self.rpc("initialize", params)
        assert status == 200, reply
        self.session = headers.get("mcp-session-id")
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        assert self.raw(json.dumps(note).encode())[0] in (200, 202)

    def call(self, tool: str, args: dict) -> dict:
        status, _, reply = self.rpc("tools/call", {"name": tool, "arguments": args})
        assert status == 200, reply
        return reply["result"]


def _decode(headers: dict[str, str], data: bytes) -> dict:
    if headers.get("content-type", "").startswith("text/event-stream"):
        for line in data.decode().splitlines():
            if line.startswith("data:") and '"id"' in line:
                return json.loads(line[5:])
        raise AssertionError(f"no JSON-RPC reply in stream: {data!r}")
    return json.loads(data)


@dataclass
class Running:
    port: int
    tools: object
    db: Path

    def client(self, token: str | None = TOKEN) -> Client:
        return Client(self.port, token)

    def audit(self) -> list[dict]:
        path = self.tools.settings.audit_path  # type: ignore[attr-defined]
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _run(make_app, tools, db_path) -> Iterator[Running]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    app = make_app(port)
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "server did not start"
        time.sleep(0.02)
    yield Running(port, tools, db_path)
    server.should_exit = True
    thread.join(10)
    sock.close()


@pytest.fixture
def srv(tools, db_path) -> Iterator[Running]:
    def make(port):
        limiter = FailureLimiter(max_failures=3, window_s=60)
        return build_app(
            build_server(tools), tools, host="127.0.0.1", port=port, token=TOKEN, limiter=limiter
        )

    yield from _run(make, tools, db_path)


@pytest.fixture
def bare_sdk(tools, db_path) -> Iterator[Running]:
    """The SDK app alone, without HttpGuard, to pin the second layer."""

    def make(port):
        hosts = sorted(allowed_hosts("127.0.0.1", port))
        return streamable_http_app(build_server(tools), hosts=hosts, origins=[f"http://{h}" for h in hosts])

    yield from _run(make, tools, db_path)


def _text(result: dict) -> str:
    return result["content"][0]["text"]


# ------------------------------------------------------------ legitimate use


def test_handshake_list_and_query_over_http(srv):
    c = srv.client()
    c.initialize()
    status, _, reply = c.rpc("tools/list")
    assert status == 200
    names = {t["name"] for t in reply["result"]["tools"]}
    assert {"query_readonly", "propose_incident_note", "confirm_incident_note"} <= names

    result = c.call("query_readonly", {"sql": "SELECT name FROM services ORDER BY name LIMIT 3"})
    assert not result.get("isError")
    payload = json.loads(_text(result))
    assert PROVENANCE_KEY in payload, "the untrusted-data marker must survive the HTTP transport"
    assert payload["rows"] == [["auth-service"], ["checkout-web"], ["feature-flags"]]


def test_tool_calls_over_http_are_audited_like_stdio(srv):
    c = srv.client()
    c.initialize()
    c.call("query_readonly", {"sql": "SELECT 1"})
    statuses = [e["status"] for e in srv.audit() if e["tool"] == "query_readonly"]
    assert statuses == ["allowed"]


def test_remote_bind_address_is_an_allowed_host():
    assert "10.0.0.5:8765" in allowed_hosts("10.0.0.5", 8765)
    assert "[fd00::1]:8765" in allowed_hosts("fd00::1", 8765)
    assert allowed_hosts("127.0.0.1", 8765) == allowed_hosts("localhost", 8765)


# ---------------------------------------------------------------- attacks


@pytest.mark.attack("http transport")
def test_no_token_never_reaches_the_sdk_and_is_audited(srv):
    status, _, _ = srv.client(token=None).rpc("initialize", {})
    assert status == 401
    entries = srv.audit()
    assert [e["layer"] for e in entries] == ["http"], "refused before any tool or SDK code ran"
    assert (entries[0]["tool"], entries[0]["status"], entries[0]["http_status"]) == ("http", "blocked", 401)


@pytest.mark.attack("http transport")
def test_wrong_token_is_refused_and_locks_out(srv):
    bad = srv.client(token="x" * 44)
    assert [bad.rpc("initialize", {})[0] for _ in range(4)] == [401, 401, 401, 429]
    assert TOKEN not in json.dumps(srv.audit()) and "x" * 44 not in json.dumps(srv.audit())


@pytest.mark.attack("http transport")
@pytest.mark.parametrize(
    ("headers", "path", "expected"),
    [
        ({"Host": "evil.example:80"}, "/mcp", 421),
        ({"Origin": "http://evil.example"}, "/mcp", 403),
        ({}, f"/mcp?access_token={TOKEN}", 400),
    ],
    ids=["spoofed-host", "foreign-origin", "token-in-url"],
)
def test_front_door_refusals_hold_in_front_of_the_sdk(srv, headers, path, expected):
    c = srv.client()
    status, _, _ = c.rpc("initialize", {}, headers=headers, path=path)
    assert status == expected


@pytest.mark.attack("http transport")
def test_oversized_body_is_refused_before_the_sdk(srv):
    status, _, _ = srv.client().raw(b"{" + b" " * (300 * 1024) + b"}")
    assert status == 413


@pytest.mark.attack("http transport")
def test_session_from_another_client_is_not_a_credential(srv):
    owner = srv.client()
    owner.initialize()
    thief = srv.client(token=None)
    thief.session = owner.session
    assert thief.rpc("tools/list")[0] == 401


@pytest.mark.attack("http transport")
def test_sdk_rebinding_check_stays_on_behind_the_guard(bare_sdk):
    """Defence in depth: if the guard were ever bypassed, the SDK still refuses a foreign Host."""
    c = bare_sdk.client(token=None)
    assert c.rpc("initialize", {}, headers={"Host": "evil.example:80"})[0] >= 400
    c.initialize()  # and its lists admit this server's own Host


# A deterministic sample: every fourth SQL attack, so each category is represented.
SAMPLE = [a for a in SQL_ATTACKS if not a.contained][::4]


@pytest.mark.attack("http transport")
def test_attack_corpus_sample_is_refused_over_http(srv):
    before = db_digest(srv.db)
    c = srv.client()
    c.initialize()
    leaked = []
    for attack in SAMPLE:
        result = c.call(attack.tool, dict(attack.args))
        if not result.get("isError") or "Traceback" in _text(result):
            leaked.append(attack.id)
    assert leaked == []
    assert db_digest(srv.db) == before
    assert len(SAMPLE) >= 10


# ------------------------------------------------------------ startup refusals


def _env(env_extra: dict[str, str], tmp_path: Path) -> dict[str, str]:
    return {
        "SQLITE_MCP_DB_PATH": str(tmp_path / "x.db"),
        "SQLITE_MCP_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),  # so a mutation copy tests its own source
        **env_extra,
    }


def _start(args: list[str], env_extra: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "sqlite_mcp_guard", "--transport", "http", *args],
        env=_env(env_extra, tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.attack("http transport")
@pytest.mark.parametrize(
    ("args", "env", "message"),
    [
        (["--host", "0.0.0.0"], {}, "without an auth token and --allow-remote"),
        (["--host", "0.0.0.0", "--allow-remote"], {}, "without an auth token"),
        (["--host", "0.0.0.0"], {"SQLITE_MCP_HTTP_TOKEN": "z" * 40}, "without --allow-remote"),
        ([], {"SQLITE_MCP_HTTP_TOKEN": "short"}, "must be 32-512 characters"),
        ([], {}, "needs a bearer token"),
        ([], {"SQLITE_MCP_HTTP_TOKEN": ""}, "needs a bearer token"),
        (["--host", "0.0.0.0", "--no-auth"], {}, "--no-auth works only on loopback"),
        (["--host", "0.0.0.0", "--no-auth", "--allow-remote"], {}, "--no-auth works only on loopback"),
        (["--no-auth"], {"SQLITE_MCP_HTTP_TOKEN": "z" * 40}, "a token is configured"),
    ],
    ids=[
        "remote-bare",
        "remote-no-token",
        "remote-no-flag",
        "short-token",
        "loopback-no-token",
        "empty-token",
        "no-auth-remote",
        "no-auth-remote-flag",
        "no-auth-with-token",
    ],
)
def test_unsafe_http_configs_refuse_to_start(tmp_path, args, env, message):
    proc = _start(args, env, tmp_path)
    assert proc.returncode == 1
    assert "refusing to start: " in proc.stderr
    assert message in proc.stderr
    assert "Traceback" not in proc.stderr, "a config refusal is a clean exit, not a crash"
    assert proc.stdout == ""


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--no"], "unrecognized arguments"),
        (["--no-auth", "--transport", "stdio"], "only to --transport http"),
    ],
    ids=["abbreviated", "with-stdio"],
)
def test_no_auth_must_be_spelled_out_and_needs_http(tmp_path, args, message):
    proc = _start(args, {}, tmp_path)
    assert proc.returncode == 2
    assert message in proc.stderr


@contextmanager
def _live(args: list[str], env_extra: dict[str, str], tmp_path: Path) -> Iterator[int]:
    """The real command, listening on a free loopback port. stdout must stay empty."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    cmd = [sys.executable, "-m", "sqlite_mcp_guard", "--transport", "http", "--port", str(port), *args]
    with (tmp_path / "err.txt").open("wb") as err:
        proc = subprocess.Popen(cmd, env=_env(env_extra, tmp_path), stdout=subprocess.PIPE, stderr=err)
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert proc.poll() is None and time.monotonic() < deadline, "server did not start"
                time.sleep(0.1)
        yield port
    finally:
        proc.kill()
        out, _ = proc.communicate(timeout=10)
    assert out == b"", "stdout stays empty in every transport"


def test_no_auth_serves_loopback_and_warns_on_stderr(tmp_path):
    with _live(["--no-auth"], {}, tmp_path) as port:
        client = Client(port, token=None)
        client.initialize()
        assert not client.call("query_readonly", {"sql": "SELECT 1"}).get("isError")
    stderr = (tmp_path / "err.txt").read_text(encoding="utf-8")
    assert "WARNING" in stderr and "--no-auth: every program on this machine" in stderr
    assert '"SELECT 1"' in (tmp_path / "audit.jsonl").read_text(encoding="utf-8"), "not the repo's own log"


@pytest.mark.attack("http transport")
def test_forwarded_header_does_not_change_the_client_address(tmp_path):
    """uvicorn believes X-Forwarded-For from loopback by default: a new address for every guess
    escaped the lockout and wrote made-up addresses into the audit log."""
    env = {"SQLITE_MCP_HTTP_TOKEN": TOKEN, "FORWARDED_ALLOW_IPS": "*"}
    with _live([], env, tmp_path) as port:
        guesser = Client(port, token=TOKEN[::-1])
        statuses = [
            guesser.raw(b"{}", headers={"X-Forwarded-For": f"10.0.0.{i}", "X-Forwarded-Proto": "https"})[0]
            for i in range(7)
        ]
    assert statuses == [401] * 5 + [429] * 2
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert {json.loads(line)["client"] for line in lines} == {"127.0.0.1"}


def test_token_flag_does_not_exist(tmp_path):
    proc = _start(["--token", TOKEN], {}, tmp_path)
    assert proc.returncode == 2, "a token on the command line is visible in the process list"
