"""Probes that get no HTTP answer must report ERROR, never PASS."""

from __future__ import annotations

import socket
import threading
from typing import List, Tuple

from mcp_doorcheck import probes
from mcp_doorcheck.cli import main as cli_main
from mcp_doorcheck.engine import check_server
from mcp_doorcheck.http import Response, Target
from mcp_doorcheck.model import ERROR, FAIL, PASS, SKIP


class _StubClient:
    def __init__(self, responses):
        self.target = Target("http://127.0.0.1:1/mcp")
        self._responses = list(responses)
        self.calls: List[Tuple[str, str]] = []

    def request(self, method, path, headers=(), body=None):
        self.calls.append((method, path))
        return self._responses.pop(0)


def _err(text: str = "TimeoutError: timed out") -> Response:
    return Response(status=0, headers=[], body=b"", error=text)


def _http(status: int, body: bytes = b"{}", headers=None) -> Response:
    return Response(status=status, headers=list(headers or []), body=body, error=None)


def _ok_tools() -> Response:
    return _http(200, b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}')


def _serve_once_then_stall():
    """HTTP server that answers the first request with 401 and stalls after."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()
    count = 0

    def loop():
        nonlocal count
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            count += 1
            if count == 1:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                conn.sendall(
                    b"HTTP/1.1 401 Unauthorized\r\n"
                    b'WWW-Authenticate: Bearer realm="test"\r\n'
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                stop.wait(0.05)
                conn.close()
            else:
                # Hold the socket open without answering so the client times out.
                stop.wait(1.5)
                conn.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return f"http://127.0.0.1:{port}/mcp", stop, srv, t


def test_server_that_stalls_after_first_request_reports_error_and_nonzero_exit(capsys):
    url, stop, srv, thread = _serve_once_then_stall()
    try:
        report = check_server(url, "stall", token=None, delay=0.0, timeout=0.5, skip_discovery=True)
        by_id = {f.probe_id: f for f in report.findings}
        assert "AUTH-CHALLENGE" in by_id, report.findings
        assert by_id["AUTH-CHALLENGE"].result == PASS
        for pid in ("TOK-RANDOM", "TOK-FORGED", "TOK-ALG-NONE", "METHOD-BYPASS", "SESS-REPLAY"):
            assert by_id[pid].result == ERROR, pid
            assert by_id[pid].status is None, pid
        assert report.errored >= 1
    finally:
        stop.set()
        srv.close()
        thread.join(timeout=2.0)

    url2, stop2, srv2, thread2 = _serve_once_then_stall()
    try:
        code = cli_main([url2, "--timeout", "0.5", "--delay", "0", "--no-discovery"])
        assert code == 3
        capsys.readouterr()
    finally:
        stop2.set()
        srv2.close()
        thread2.join(timeout=2.0)


def test_single_request_probes_report_error_and_redact_query_token():
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIiwiZXhwIjoxfQ.sig"
    for finding in (
        probes.probe_random_token(_StubClient([_err()])),
        probes.probe_expired(_StubClient([_err()]), fake_jwt),
        probes.probe_wrong_audience(_StubClient([_err()]), fake_jwt),
        probes._path_trick(_StubClient([_err()]), "PATH-SLASH", "t", "/mcp/", "n"),
    ):
        assert finding.result == ERROR
        assert finding.status is None

    stem = "SUPER_SECRET_TOKEN_123"
    secret = stem + "\n"
    err_path = f"/mcp?access_token={secret}"
    err = _err(f"InvalidURL: URL can't contain control characters. {err_path!r} (found at least '\\n')")
    q = probes.probe_query_token(_StubClient([err]), secret)
    assert q.result == ERROR
    assert q.status is None
    assert stem not in q.request
    assert stem not in q.detail
    assert "access_token=..." in q.request

    err2 = _err(f"RuntimeError: failed sending {err_path!r}")
    q2 = probes.probe_query_token(_StubClient([err2]), secret)
    assert q2.result == ERROR
    assert stem not in q2.detail


def test_list_tools_propagates_initialize_and_notification_errors():
    client = _StubClient([_http(400), _err("ConnectionResetError")])
    resp = probes._list_tools(client, "/mcp", probes.JSON_HEADERS)
    assert resp.error == "ConnectionResetError"

    init_ok = _http(200, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}')
    notif_client = _StubClient([_http(400), init_ok, _err("TimeoutError: notif"), _http(400)])
    notif_resp = probes._list_tools(notif_client, "/mcp", probes.JSON_HEADERS)
    assert notif_resp.error == "TimeoutError: notif"
    assert len(notif_client.calls) == 3


def test_multi_request_probes_prefer_fail_over_error_and_error_over_pass():
    # METHOD-BYPASS: GET times out, PUT leaks 200 -> FAIL beats ERROR.
    c_fail = _StubClient([_err(), _ok_tools(), _http(401), _http(401)])
    assert probes.probe_methods(c_fail).result == FAIL
    assert len(c_fail.calls) == 4

    # METHOD-BYPASS: GET times out, others 401 -> ERROR beats PASS.
    c_err = _StubClient([_err(), _http(401), _http(401), _http(401)])
    f_err = probes.probe_methods(c_err)
    assert f_err.result == ERROR
    assert f_err.status is None
    assert "GET" in f_err.detail
    assert len(c_err.calls) == 4

    # TOK-ALG-CONF: first secret errors, second leaks -> FAIL beats ERROR.
    jwks = [{"kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB"}]
    from mcp_doorcheck import jwt

    n_secrets = len(jwt.confusion_secrets(jwks[0]))
    assert n_secrets >= 2
    c_conf_fail = _StubClient([_err(), _ok_tools()] + [_http(401)] * (n_secrets - 2))
    assert probes.probe_alg_confusion(c_conf_fail, jwks).result == FAIL
    c_conf_err = _StubClient([_err()] + [_http(401)] * (n_secrets - 1))
    f_conf_err = probes.probe_alg_confusion(c_conf_err, jwks)
    assert f_conf_err.result == ERROR
    assert f_conf_err.status is None
    assert len(c_conf_err.calls) == n_secrets


def test_session_replay_reports_error_on_init_or_replay_failure():
    f_init = probes.probe_session_replay(_StubClient([_err()]))
    assert f_init.result == ERROR
    assert f_init.status is None

    init_ok = _http(200, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}',
                    headers=[("mcp-session-id", "s1")])
    f_replay = probes.probe_session_replay(_StubClient([init_ok, _err()]))
    assert f_replay.result == ERROR
    assert f_replay.status is None

    f_skip = probes.probe_session_replay(_StubClient([_http(401)]))
    assert f_skip.result == SKIP
