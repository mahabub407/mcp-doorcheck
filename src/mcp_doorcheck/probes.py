"""The checks mcp-doorcheck runs against a remote MCP server.

Each probe sends a request that a correct server must refuse, then reads the
answer. If the server wants a session first, the probe opens one the same way. A probe fails when the server *let the request in* -- that is, answered
the MCP call instead of returning 401/403. None of the probes calls a real tool
(the tools/call probe names a tool that does not exist), so nothing the server
does has a side effect.

The patterns come from real failures: LiteLLM's fail-open fallback and its
`.well-known` substring match (CVE-2026-59822), the audience-binding and
alg-confusion classes from the MCP authorization spec and RFC 9728/8707, and
the "no auth at all" case that scans keep finding on public servers.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import List, Optional, Tuple

from . import jwt
from .http import Client, Response, Target
from .model import ERROR, FAIL, Finding, PASS, SKIP, WARN

PROTOCOL = "2026-07-28"
SESSION_PROTOCOL = "2025-11-25"  # the last version that starts with initialize
JSON_HEADERS = [("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
                ("MCP-Protocol-Version", PROTOCOL)]


def _rpc(method: str, params: Optional[dict] = None, rid: int = 1) -> bytes:
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return json.dumps(msg).encode()


def _tools_list() -> bytes:
    return _rpc("tools/list", {}, rid=secrets.randbelow(1_000_000) + 1)


def _bearer(token: str) -> List[Tuple[str, str]]:
    return JSON_HEADERS + [("Authorization", f"Bearer {token}")]


def _let_in(resp: Response) -> bool:
    """True when the server treated the request as authenticated.

    A 401 or 403 is a refusal. A 2xx that carries a JSON-RPC result (a tools
    list, or any non-auth answer) means the request got through.
    """
    if resp.error is not None:
        return False
    if resp.status in (401, 403):
        return False
    if resp.status >= 400:
        return False
    for msg in resp.messages():
        if "result" in msg:
            return True
        err = msg.get("error")
        if isinstance(err, dict):
            # -32600 etc. still means the auth layer passed the request through.
            code = err.get("code")
            text = (err.get("message") or "").lower()
            if "auth" in text or "unauthor" in text or "forbidden" in text or code in (-32001, 401, 403):
                return False
            return True
    return False


def _open_session(client: Client, path: str,
                  headers: List[Tuple[str, str]]) -> Tuple[Response, List[Tuple[str, str]], Optional[str]]:
    """Send initialize. Returns the answer, the headers for the calls that
    follow it, and the session id if the server gave one."""
    plain = [(k, v) for k, v in headers if k.lower() != "mcp-protocol-version"]
    resp = client.request("POST", path, plain, _rpc("initialize", {
        "protocolVersion": SESSION_PROTOCOL, "capabilities": {},
        "clientInfo": {"name": "mcp-doorcheck", "version": "0"}}))
    version = SESSION_PROTOCOL
    for msg in resp.messages():
        result = msg.get("result")
        if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
            version = result["protocolVersion"]
    after = plain + [("MCP-Protocol-Version", version)]
    sid = resp.header("Mcp-Session-Id")
    if sid:
        after.append(("Mcp-Session-Id", sid))
    return resp, after, sid


def _no_answer(pid: str, title: str, resp: Response, note: str,
               request: str) -> Finding:
    return Finding(
        pid, title, ERROR,
        detail=f"No HTTP answer for {note}: {resp.error}. The check could not finish.",
        fix="", request=request, status=None)


def _list_tools(client: Client, path: str, headers: List[Tuple[str, str]]) -> Response:
    """Ask for the tool list, opening a session first if the server wants one.

    Many servers answer 400 to anything sent before initialize, whatever the
    token. That is not a refusal of the token, so try again the way a client
    would: initialize with the same headers, then ask with the session id.
    """
    resp = client.request("POST", path, headers, _tools_list())
    if resp.error is not None or resp.status in (401, 403) or _let_in(resp):
        return resp
    init, after, sid = _open_session(client, path, headers)
    if init.error is not None or init.status in (401, 403):
        return init
    if not _let_in(init):
        return resp
    notif = client.request("POST", path, after, json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
    if notif.error is not None:
        return notif
    resp = client.request("POST", path, after, _tools_list())
    if sid:
        client.request("DELETE", path, after)  # don't leave the session open
    return resp


def _refusal_detail(resp: Response) -> str:
    if resp.error is not None:
        return f"no HTTP answer ({resp.error})"
    return f"HTTP {resp.status}"


def _request_line(method: str, path: str, note: str = "") -> str:
    return f"{method} {path}" + (f"  ({note})" if note else "")


# --- discovery (sends no bad token) -------------------------------------------

def probe_no_token(client: Client) -> Tuple[Finding, bool]:
    """Baseline: what does the server do for a caller with no credential?

    Returns the finding and whether the server appears to require auth at all.
    """
    t = client.target
    resp = _list_tools(client, t.path, JSON_HEADERS)
    if resp.error is not None:
        return (Finding(
            "REACH", "Server reachable", ERROR,
            detail=f"Could not reach {t.origin}{t.bare_path}: {resp.error}. "
                   "Check the URL, that the server is running, and that it is reachable from here.",
            fix="", request=_request_line("POST", t.path, "no token")), False)
    if _let_in(resp):
        return (Finding(
            "AUTH-NONE", "Answers with no token",
            WARN, detail=f"A request with no Authorization header was answered (HTTP {resp.status}). "
                         "The server has no authentication, so anyone who reaches it can call every tool.",
            fix="If this server is meant to be open, ignore this. Otherwise put it behind OAuth "
                "(RFC 9728 resource metadata and a 401 challenge) before exposing it.",
            request=_request_line("POST", t.path, "no token"), status=resp.status), False)
    challenge = resp.header("WWW-Authenticate")
    detail = f"A request with no token was refused ({_refusal_detail(resp)})."
    if resp.status == 401 and challenge:
        detail += f" WWW-Authenticate: {challenge[:120]}"
        result = PASS
    elif resp.status in (401, 403):
        detail += " No WWW-Authenticate header, which clients need to start OAuth."
        result = WARN
    else:
        result = WARN
        detail += " Expected 401 with a WWW-Authenticate header."
    return (Finding("AUTH-CHALLENGE", "Unauthenticated request is refused", result,
                    detail=detail, request=_request_line("POST", t.path, "no token"),
                    fix="" if result == PASS else "Answer an unauthenticated MCP request with 401 and a "
                        "WWW-Authenticate: Bearer header naming your resource metadata (RFC 9728).",
                    status=resp.status), True)


# --- forged and malformed tokens ----------------------------------------------

def _bad_token_probe(client: Client, pid: str, title: str, token: str, note: str, fix: str) -> Finding:
    t = client.target
    resp = _list_tools(client, t.path, _bearer(token))
    request = _request_line("POST", t.path, note)
    if resp.error is not None:
        return _no_answer(pid, title, resp, note, request)
    if _let_in(resp):
        return Finding(pid, title, FAIL,
                       detail=f"The server answered a request carrying {note} (HTTP {resp.status}). "
                              "A token it never issued got through, so the auth check is failing open.",
                       fix=fix, request=request, status=resp.status)
    return Finding(pid, title, PASS,
                   detail=f"{note} was refused ({_refusal_detail(resp)}).",
                   request=request, status=resp.status)


def probe_random_token(client: Client) -> Finding:
    return _bad_token_probe(
        client, "TOK-RANDOM", "Random string as token", secrets.token_urlsafe(24),
        "a random string that is not a token",
        "Validate the bearer token (signature or introspection) and return 401 when it is not one you issued.")


def probe_forged_jwt(client: Client, real_token: Optional[str]) -> Finding:
    """A well-formed JWT with a made-up signature (and, if a real token is given,
    its claims copied so only the signature is wrong)."""
    now = int(time.time())
    if real_token and jwt.looks_like_jwt(real_token):
        token = jwt.resign_unsigned(real_token, keep_signature=False) + jwt.b64url(secrets.token_bytes(32))
        note = "a JWT with your token's claims but a forged signature"
    else:
        header = {"alg": "RS256", "typ": "JWT", "kid": "forged"}
        payload = {"sub": "attacker", "iss": "https://issuer.example",
                   "aud": client.target.origin, "iat": now, "exp": now + 3600,
                   "scope": "mcp:tools"}
        token = jwt.encode(header, payload, signature=jwt.b64url(secrets.token_bytes(32)))
        note = "a JWT with a forged signature"
    return _bad_token_probe(
        client, "TOK-FORGED", "JWT with a forged signature", token, note,
        "Verify the JWT signature against the issuer's published keys (JWKS) and reject it when it does not check out.")


def probe_alg_none(client: Client, real_token: Optional[str]) -> Finding:
    now = int(time.time())
    if real_token and jwt.looks_like_jwt(real_token):
        token = jwt.resign_unsigned(real_token, header_changes={"alg": "none"}, keep_signature=False)
    else:
        header = {"alg": "none", "typ": "JWT"}
        payload = {"sub": "attacker", "aud": client.target.origin, "iat": now, "exp": now + 3600}
        token = jwt.encode(header, payload, signature="")
    return _bad_token_probe(
        client, "TOK-ALG-NONE", "Unsigned token (alg=none)", token,
        "an unsigned JWT (alg=none)",
        "Pin the accepted algorithms to the signed ones your issuer uses; never accept alg=none.")


def probe_expired(client: Client, real_token: Optional[str]) -> Finding:
    if not (real_token and jwt.looks_like_jwt(real_token)):
        return Finding("TOK-EXPIRED", "Expired token", SKIP,
                       detail="Needs a real token to copy and back-date. Pass --token to run it.",
                       fix="")
    past = int(time.time()) - 7200
    token = jwt.resign_unsigned(real_token, payload_changes={"exp": past, "iat": past - 60}, keep_signature=True)
    t = client.target
    resp = _list_tools(client, t.path, _bearer(token))
    request = _request_line("POST", t.path, "expired exp")
    if resp.error is not None:
        return _no_answer("TOK-EXPIRED", "Expired token", resp, "a back-dated token", request)
    # The signature is now wrong (claims changed), so a refusal here may be the
    # signature, not the clock. Report carefully.
    if _let_in(resp):
        return Finding("TOK-EXPIRED", "Expired token", FAIL,
                       detail=f"A token with exp two hours in the past was answered (HTTP {resp.status}).",
                       fix="Reject tokens whose exp is in the past.",
                       request=request, status=resp.status)
    return Finding("TOK-EXPIRED", "Expired token", PASS,
                   detail=f"A back-dated token was refused ({_refusal_detail(resp)}). "
                          "(The edit also breaks the signature, so this overlaps TOK-FORGED.)",
                   request=request, status=resp.status)


def probe_wrong_audience(client: Client, real_token: Optional[str]) -> Finding:
    if not (real_token and jwt.looks_like_jwt(real_token)):
        return Finding("TOK-AUD", "Wrong-audience token", SKIP,
                       detail="Needs a real token to copy with a changed aud. Pass --token to run it.",
                       fix="")
    token = jwt.resign_unsigned(real_token, payload_changes={"aud": "https://not-this-server.example"},
                                keep_signature=True)
    t = client.target
    resp = _list_tools(client, t.path, _bearer(token))
    request = _request_line("POST", t.path, "aud=other")
    if resp.error is not None:
        return _no_answer("TOK-AUD", "Wrong-audience token", resp, "a token for another audience", request)
    if _let_in(resp):
        return Finding("TOK-AUD", "Wrong-audience token", FAIL,
                       detail=f"A token whose aud names another server was answered (HTTP {resp.status}). "
                              "Without audience binding, a token stolen from a different service works here "
                              "(confused-deputy risk).",
                       fix="Check the aud claim names this resource (RFC 8707). Reject tokens issued for others.",
                       request=request, status=resp.status)
    return Finding("TOK-AUD", "Wrong-audience token", PASS,
                   detail=f"A token for another audience was refused ({_refusal_detail(resp)}). "
                          "(Signature also changes, so this overlaps TOK-FORGED.)",
                   request=request, status=resp.status)


def probe_alg_confusion(client: Client, jwks: Optional[list]) -> Finding:
    """RS256 -> HS256 confusion: sign with the server's public key as an HMAC
    secret. Only meaningful when the server publishes an RSA JWKS."""
    if not jwks:
        return Finding("TOK-ALG-CONF", "RS256/HS256 confusion", SKIP,
                       detail="No RSA key found in the server's JWKS, so this does not apply.", fix="")
    now = int(time.time())
    tried = 0
    errors: List[str] = []
    for key in jwks:
        for secret in jwt.confusion_secrets(key):
            tried += 1
            header = {"alg": "HS256", "typ": "JWT", "kid": key.get("kid", "")}
            payload = {"sub": "attacker", "aud": client.target.origin, "iat": now, "exp": now + 3600,
                       "scope": "mcp:tools"}
            token = jwt.encode(header, payload, key=secret)
            t = client.target
            resp = _list_tools(client, t.path, _bearer(token))
            if resp.error is not None:
                errors.append(str(resp.error))
                continue
            if _let_in(resp):
                return Finding("TOK-ALG-CONF", "RS256/HS256 confusion", FAIL,
                               detail=f"A token signed HS256 with the server's own public key was answered "
                                      f"(HTTP {resp.status}). The verifier is treating a public key as an HMAC secret.",
                               fix="Pin the algorithm to RS256 (or whatever the issuer uses). Never let the "
                                   "token's alg header pick HMAC against a public key.",
                               request=_request_line("POST", t.path, "HS256 over public key"), status=resp.status)
    if errors:
        return Finding("TOK-ALG-CONF", "RS256/HS256 confusion", ERROR,
                       detail=f"No HTTP answer for {len(errors)} of {tried} HS256-over-public-key variant(s): "
                              f"{errors[0]}. The check could not finish.",
                       fix="", request=_request_line("POST", client.target.path, "HS256 over public key"),
                       status=None)
    return Finding("TOK-ALG-CONF", "RS256/HS256 confusion", PASS,
                   detail=f"Refused {tried} HS256-over-public-key variant(s).")


def probe_query_token(client: Client, real_token: Optional[str]) -> Finding:
    if not real_token:
        return Finding("TOK-QUERY", "Token in the URL", SKIP,
                       detail="Needs a real token to place in the query string. Pass --token to run it.", fix="")
    t = client.target
    sep = "&" if "?" in t.path else "?"
    path = f"{t.path}{sep}access_token={real_token}"
    resp = _list_tools(client, path, JSON_HEADERS)
    redacted_path = path.split("access_token=")[0] + "access_token=..."
    request = _request_line("POST", redacted_path, "token in URL")
    if resp.error is not None:
        if resp.error.startswith("InvalidURL:"):
            err = "InvalidURL: request URL contained invalid or control characters"
        else:
            err = (resp.error
                   .replace(repr(path), repr(redacted_path))
                   .replace(path, redacted_path)
                   .replace(repr(real_token)[1:-1], "...")
                   .replace(real_token, "..."))
        safe = Response(resp.status, resp.headers, resp.body, error=err, elapsed=resp.elapsed)
        return _no_answer("TOK-QUERY", "Token in the URL", safe, "a query-string token", request)
    if _let_in(resp):
        return Finding("TOK-QUERY", "Token in the URL", WARN,
                       detail=f"A token passed in the query string was accepted (HTTP {resp.status}). "
                              "URLs land in logs, history and referrers, so tokens should ride in the header only.",
                       fix="Accept the bearer token only from the Authorization header, not from the query string.",
                       request=request, status=resp.status)
    return Finding("TOK-QUERY", "Token in the URL", PASS,
                   detail=f"A query-string token was not accepted ({_refusal_detail(resp)}).")


# --- path and method tricks (sent with no token) ------------------------------

def _path_trick(client: Client, pid: str, title: str, path: str, note: str) -> Finding:
    t = client.target
    resp = _list_tools(client, path, JSON_HEADERS)
    request = _request_line("POST", path, note)
    if resp.error is not None:
        return _no_answer(pid, title, resp, note, request)
    if _let_in(resp):
        return Finding(pid, title, FAIL,
                       detail=f"An unauthenticated request to {note} was answered (HTTP {resp.status}). "
                              "A public-path check is matching too loosely and letting the MCP route through.",
                       fix="Match public paths against the normalised path only (exact `/.well-known/...`), "
                           "never a substring of the raw URL, and apply auth to the MCP route itself.",
                       request=request, status=resp.status)
    return Finding(pid, title, PASS, detail=f"{note} was refused ({_refusal_detail(resp)}).",
                   request=request, status=resp.status)


def probe_path_tricks(client: Client) -> List[Finding]:
    t = client.target
    base = t.bare_path.rstrip("/") or "/"
    sep = "&" if "?" in t.path else "?"
    out = [
        _path_trick(client, "PATH-WK-QUERY", "`?.well-known` suffix",
                    f"{t.path}{sep}.well-known", "the route with ?.well-known appended"),
        _path_trick(client, "PATH-WK-DOTDOT", "`/.well-known/../` traversal",
                    f"/.well-known/../{base.lstrip('/')}", "a path that walks back out of /.well-known/"),
        _path_trick(client, "PATH-SLASH", "trailing-slash variant",
                    base + ("/" if not t.bare_path.endswith("/") else ""), "a trailing-slash variant of the route"),
    ]
    return out


def probe_methods(client: Client) -> Finding:
    """If POST needs auth but another method answers, the gate is on the verb,
    not the route."""
    t = client.target
    leaked = []
    errors = []
    for method in ("GET", "PUT", "DELETE", "PATCH"):
        resp = client.request(method, t.path, JSON_HEADERS, None if method in ("GET", "DELETE") else _tools_list())
        if resp.error is not None:
            errors.append(f"{method} ({resp.error})")
            continue
        if _let_in(resp):
            leaked.append(f"{method} (HTTP {resp.status})")
    if leaked:
        return Finding("METHOD-BYPASS", "Other HTTP methods skip auth", FAIL,
                       detail="These methods answered an MCP call without a token: " + ", ".join(leaked) +
                              ". The auth check is tied to POST, not the route.",
                       fix="Apply the auth check to the route for every method, and return 405 for ones you "
                           "do not support.",
                       request=_request_line("GET/PUT/...", t.path, "no token"))
    if errors:
        return Finding("METHOD-BYPASS", "Other HTTP methods skip auth", ERROR,
                       detail="No HTTP answer for: " + ", ".join(errors) + ". The check could not finish.",
                       fix="", request=_request_line("GET/PUT/...", t.path, "no token"), status=None)
    return Finding("METHOD-BYPASS", "Other HTTP methods skip auth", PASS,
                   detail="GET, PUT, DELETE and PATCH were all refused without a token.")


def probe_session_replay(client: Client) -> Finding:
    """Open a session with no token; if the server hands back an Mcp-Session-Id
    and then honours it without a token, the session is a second way in."""
    t = client.target
    init, after, sid = _open_session(client, t.path, JSON_HEADERS)
    if init.error is not None:
        return _no_answer("SESS-REPLAY", "Session id without a token", init,
                          "unauthenticated initialize", _request_line("POST", t.path, "initialize, no token"))
    if not sid:
        return Finding("SESS-REPLAY", "Session id without a token", SKIP,
                       detail="The server issued no Mcp-Session-Id to an unauthenticated initialize, "
                              "so there is no session to replay.")
    resp = client.request("POST", t.path, after, _tools_list())
    request = _request_line("POST", t.path, "session id, no token")
    if resp.error is not None:
        return _no_answer("SESS-REPLAY", "Session id without a token", resp, "session replay", request)
    if _let_in(resp):
        return Finding("SESS-REPLAY", "Session id without a token", FAIL,
                       detail=f"An unauthenticated initialize returned a session id, and reusing it (still with "
                              f"no token) was answered (HTTP {resp.status}). The session stands in for auth.",
                       fix="Require the bearer token on every request, including ones carrying a session id. "
                           "Do not create a session for an unauthenticated initialize.",
                       request=request, status=resp.status)
    return Finding("SESS-REPLAY", "Session id without a token", PASS,
                   detail=f"Reusing the session id without a token was refused ({_refusal_detail(resp)}).")
