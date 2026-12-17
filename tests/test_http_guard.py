"""The HTTP front door (N2a), tested against a real uvicorn server on a random local port.

The app behind the guard is a stub that records what reached it, so each test can show both
that the request was refused and that nothing got through to the MCP layer.
"""

import http.client
import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
import uvicorn

from sqlite_mcp_guard.http_guard import (
    FailureLimiter,
    HttpConfigError,
    HttpGuard,
    HttpGuardConfig,
    check_bind,
    default_hosts,
    default_origins,
    is_loopback,
    load_token,
)

TOKEN = "t0k3n-" + "a" * 40


@dataclass
class Running:
    port: int
    reached: list[bytes] = field(default_factory=list)  # bodies the stub app received
    refusals: list[tuple[str, str, int]] = field(default_factory=list)

    def request(self, method="POST", path="/mcp", body=b"{}", headers=None, host=None, token=TOKEN):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if host is not None else f"127.0.0.1:{self.port}")
        if token is not None:
            conn.putheader("Authorization", f"Bearer {token}")
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        if body is not None and "Content-Length" not in (headers or {}):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data


def _serve(token: str | None, *, max_body: int = 1024, limiter: FailureLimiter | None = None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    running = Running(port)

    async def stub(scope, receive, send):
        assert scope["type"] == "http"
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        running.reached.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    config = HttpGuardConfig(
        token=token,
        allowed_hosts=default_hosts(port),
        allowed_origins=default_origins(port),
        max_body_bytes=max_body,
        limiter=limiter or FailureLimiter(max_failures=3, window_s=60),
    )
    app = HttpGuard(
        stub, config, lambda reason, client, status: running.refusals.append((reason, client, status))
    )
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "server did not start"
        time.sleep(0.02)
    return running, server, thread, sock


@pytest.fixture
def srv() -> Iterator[Running]:
    running, server, thread, sock = _serve(TOKEN)
    yield running
    server.should_exit = True
    thread.join(10)
    sock.close()


@pytest.fixture
def open_srv() -> Iterator[Running]:
    running, server, thread, sock = _serve(None)
    yield running
    server.should_exit = True
    thread.join(10)
    sock.close()


# ------------------------------------------------------------ legitimate use


def test_valid_token_reaches_the_app(srv):
    status, _, data = srv.request(body=b'{"jsonrpc": "2.0"}')
    assert (status, data) == (200, b"ok")
    assert srv.reached == [b'{"jsonrpc": "2.0"}']
    assert srv.refusals == []


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "LOCALHOST"])
def test_loopback_host_names_and_own_origin_are_allowed(srv, host):
    origin = f"http://{host.lower()}:{srv.port}"
    status, _, _ = srv.request(host=f"{host}:{srv.port}", headers={"Origin": origin})
    assert status == 200


def test_body_at_the_limit_is_accepted(srv):
    assert srv.request(body=b"x" * 1024)[0] == 200


def test_unrelated_query_parameters_are_fine(srv):
    assert srv.request(path="/mcp?session=1")[0] == 200


def test_without_a_token_configured_auth_is_not_required(open_srv):
    assert open_srv.request(token=None)[0] == 200


# ------------------------------------------------------------------- attacks


@pytest.mark.attack("http auth")
def test_missing_token_is_401_audited_and_never_reaches_the_app(srv):
    status, headers, _ = srv.request(token=None)
    assert status == 401
    assert headers["www-authenticate"].startswith("Bearer")
    assert srv.reached == []
    assert srv.refusals[0][1:] == ("127.0.0.1", 401)


@pytest.mark.attack("http auth")
@pytest.mark.parametrize(
    "token",
    [TOKEN[:-1] + "b", TOKEN[:-1], TOKEN + "a", TOKEN.upper(), "", "a" * len(TOKEN), TOKEN + "\u00e9"],
)
def test_wrong_token_is_401(srv, token):
    assert srv.request(token=token)[0] == 401
    assert srv.reached == []


@pytest.mark.attack("http auth")
@pytest.mark.parametrize("auth", [f"Basic {TOKEN}", f"Token {TOKEN}", TOKEN, f"Bearer  {TOKEN}"])
def test_other_schemes_and_malformed_headers_are_401(srv, auth):
    status, _, _ = srv.request(token=None, headers={"Authorization": auth})
    assert status == 401


@pytest.mark.attack("http auth")
def test_duplicate_authorization_headers_are_refused(srv):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    conn.putrequest("POST", "/mcp", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{srv.port}")
    conn.putheader("Authorization", "Bearer wrong")
    conn.putheader("Authorization", f"Bearer {TOKEN}")
    conn.putheader("Content-Length", "0")
    conn.endheaders()
    assert conn.getresponse().status == 400
    assert srv.reached == []


@pytest.mark.attack("http auth")
@pytest.mark.parametrize(
    "query",
    [f"token={TOKEN}", f"access_token={TOKEN}", "api_key=x", "Token=x", f"x={TOKEN}", "auth="],
)
def test_credentials_in_the_query_string_are_refused_even_when_correct(srv, query):
    status, _, _ = srv.request(path=f"/mcp?{query}")
    assert status == 400
    assert srv.reached == []


@pytest.mark.attack("http auth")
def test_token_in_the_url_is_refused_without_a_header_too(srv):
    assert srv.request(path=f"/mcp?access_token={TOKEN}", token=None)[0] == 400


@pytest.mark.attack("dns rebinding")
@pytest.mark.parametrize(
    "host", ["evil.example:{port}", "127.0.0.1:1", "127.0.0.1", "127.0.0.1.evil.example:{port}", ""]
)
def test_spoofed_or_foreign_host_is_refused(srv, host):
    status, _, _ = srv.request(host=host.format(port=srv.port))
    assert status in (400, 421)
    assert srv.reached == []


@pytest.mark.attack("dns rebinding")
@pytest.mark.parametrize(
    "origin", ["http://evil.example", "null", "http://127.0.0.1:1", "https://127.0.0.1:{port}"]
)
def test_foreign_origin_is_refused(srv, origin):
    status, _, _ = srv.request(headers={"Origin": origin.format(port=srv.port)})
    assert status == 403
    assert srv.reached == []


@pytest.mark.attack("http resource exhaustion")
def test_oversized_declared_body_is_413(srv):
    assert srv.request(body=b"x" * 1025)[0] == 413
    assert srv.reached == []


@pytest.mark.attack("http resource exhaustion")
def test_huge_declared_body_is_refused_before_it_is_sent(srv):
    """A client that declares 10 MB and trickles it must not hold a connection until it is done."""
    with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as conn:
        conn.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nAuthorization: Bearer {TOKEN}\r\n"
            "Content-Length: 10000000\r\n\r\n0123456789".encode()
        )
        assert conn.recv(64).startswith(b"HTTP/1.1 413")
    assert srv.reached == []


@pytest.mark.attack("http resource exhaustion")
def test_oversized_chunked_body_is_413(srv):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    headers = {"Host": f"127.0.0.1:{srv.port}", "Authorization": f"Bearer {TOKEN}"}
    conn.request("POST", "/mcp", body=iter([b"x" * 600, b"y" * 600]), headers=headers, encode_chunked=True)
    assert conn.getresponse().status == 413
    assert srv.reached == []


@pytest.mark.attack("http resource exhaustion")
def test_bogus_content_length_is_refused(srv):
    status, _, _ = srv.request(body=b"", headers={"Content-Length": "-1"})
    assert status in (400, 413)
    assert srv.reached == []


@pytest.mark.attack("http auth")
def test_flooding_bad_tokens_locks_the_client_out_even_for_the_right_token(srv):
    statuses = [srv.request(token="wrong-" + str(i))[0] for i in range(6)]
    assert statuses == [401, 401, 401, 429, 429, 429]
    assert srv.request()[0] == 429  # the right token gets no answer while locked out
    assert srv.reached == []
    # Audited: three 401s, the third naming the lockout; the 429s are not logged one by one.
    assert [s for _, _, s in srv.refusals] == [401, 401, 401]
    assert "locked out" in srv.refusals[-1][0]


# ------------------------------------------------------------------ unit level


def test_lockout_expires_and_the_table_is_bounded():
    now = [0.0]
    limiter = FailureLimiter(max_failures=2, window_s=10, max_clients=3, clock=lambda: now[0])
    limiter.record_failure("a")
    assert limiter.record_failure("a") is True
    assert limiter.locked_out("a")
    now[0] = 10.5
    assert not limiter.locked_out("a")
    for client in "bcde":
        limiter.record_failure(client)
    assert len(limiter._failures) == 3


@pytest.mark.parametrize("host", ["127.0.0.1", "127.5.5.5", "::1", "[::1]", "localhost"])
def test_loopback_binds_need_nothing(host):
    assert is_loopback(host)
    check_bind(host, token=None, allow_remote=False)


@pytest.mark.attack("http exposure")
@pytest.mark.parametrize(
    ("host", "token", "allow"),
    [
        ("0.0.0.0", None, False),
        ("0.0.0.0", TOKEN, False),
        ("0.0.0.0", None, True),
        ("::", TOKEN, False),
        ("192.168.1.5", None, True),
        ("myhost.local", TOKEN, False),
        ("localhost.evil.example", TOKEN, False),
    ],
)
def test_non_loopback_bind_needs_both_token_and_flag(host, token, allow):
    with pytest.raises(HttpConfigError, match="refusing to listen"):
        check_bind(host, token=token, allow_remote=allow)


def test_non_loopback_bind_with_token_and_flag_is_allowed():
    check_bind("0.0.0.0", token=TOKEN, allow_remote=True)


def test_token_from_env_and_file(tmp_path):
    assert load_token({}) is None
    assert load_token({"SQLITE_MCP_HTTP_TOKEN": f" {TOKEN}\n"}) == TOKEN
    path = tmp_path / "tok"
    path.write_text(TOKEN + "\n", encoding="utf-8")
    assert load_token({"SQLITE_MCP_HTTP_TOKEN_FILE": str(path)}) == TOKEN


@pytest.mark.attack("http auth")
@pytest.mark.parametrize("token", ["short", "x" * 31, "a b" * 20, "\u00e9" * 40, "x" * 600])
def test_weak_or_odd_tokens_are_refused_at_startup(token):
    with pytest.raises(HttpConfigError):
        load_token({"SQLITE_MCP_HTTP_TOKEN": token})


def test_token_sources_are_exclusive_and_missing_file_is_an_error(tmp_path):
    with pytest.raises(HttpConfigError, match="not both"):
        load_token({"SQLITE_MCP_HTTP_TOKEN": TOKEN, "SQLITE_MCP_HTTP_TOKEN_FILE": "x"})
    with pytest.raises(HttpConfigError, match="cannot read"):
        load_token({"SQLITE_MCP_HTTP_TOKEN_FILE": str(tmp_path / "missing")})


def test_refusals_go_to_the_hash_chained_audit_log_without_the_token(tmp_path):
    from sqlite_mcp_guard.audit import AuditLogger
    from sqlite_mcp_guard.audit_chain import verify
    from sqlite_mcp_guard.http_guard import audit_sink

    audit = AuditLogger(tmp_path / "audit.jsonl")
    audit_sink(audit)("missing or invalid bearer token", "10.0.0.7", 401)
    [entry] = audit.read_all()
    assert (entry["tool"], entry["status"], entry["layer"]) == ("http", "blocked", "http")
    assert (entry["client"], entry["http_status"]) == ("10.0.0.7", 401)
    assert TOKEN not in (tmp_path / "audit.jsonl").read_text()
    assert verify(tmp_path / "audit.jsonl").ok
