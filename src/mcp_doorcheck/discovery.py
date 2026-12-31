"""Read the server's own OAuth metadata, so probes can be accurate.

This fetches public, standard documents only: the RFC 9728 protected-resource
metadata, the authorization-server metadata it points to, and the JWKS. It
sends no tokens. Anything it cannot find simply turns the dependent probe into
a skip.
"""

from __future__ import annotations

import json
import re
from typing import List, Optional
from urllib.parse import urlsplit

from .http import Client, Response, Target


def _json_body(resp: Response) -> Optional[dict]:
    if resp.error is not None or resp.status != 200:
        return None
    try:
        obj = json.loads(resp.body.decode("utf-8", "replace"))
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _get(client: Client, url: str) -> Response:
    try:
        target = Target(url)
    except ValueError:
        return Response(0, [], b"", error="bad url")
    return client.request("GET", target.path, [("Accept", "application/json")], target=target)


_CHALLENGE_PARAM = re.compile(
    r"(?P<name>[A-Za-z0-9_!#$%&'*+\-.^`|~]+)"
    r'(?:\s*=\s*(?:"(?P<quoted>(?:\\.|[^"\\])*)"|(?P<token>[^\s,]+)))?'
    r'|"(?:\\.|[^"\\])*"'
)

class Discovery:
    def __init__(self) -> None:
        self.resource_metadata: Optional[dict] = None
        self.auth_server_metadata: Optional[dict] = None
        self.jwks: List[dict] = []
        self.notes: List[str] = []

    def challenge_resource(self, resp: Response) -> Optional[str]:
        """The resource-metadata URL named in a 401's WWW-Authenticate header."""
        header = resp.header("WWW-Authenticate") or ""
        for match in _CHALLENGE_PARAM.finditer(header):
            name = match.group("name")
            if name is None or name.lower() != "resource_metadata":
                continue
            if match.start() > 0 and header[match.start() - 1] not in " \t,":
                continue
            quoted = match.group("quoted")
            token = match.group("token")
            if quoted is not None:
                value = re.sub(r"\\(.)", r"\1", quoted).strip()
            elif token is not None:
                value = token.strip()
            else:
                continue
            if value:
                return value
        return None


def run_discovery(client: Client, challenge_resp: Optional[Response] = None) -> Discovery:
    d = Discovery()
    t = client.target
    candidates: List[str] = []
    if challenge_resp is not None:
        url = d.challenge_resource(challenge_resp)
        if url:
            candidates.append(url)
    candidates.append(f"{t.origin}/.well-known/oauth-protected-resource")
    candidates.append(f"{t.origin}/.well-known/oauth-protected-resource{t.bare_path.rstrip('/')}")

    for url in candidates:
        meta = _json_body(_get(client, url))
        if meta:
            d.resource_metadata = meta
            d.notes.append(f"resource metadata at {url}")
            break

    as_urls: List[str] = []
    if d.resource_metadata:
        for a in d.resource_metadata.get("authorization_servers", []) or []:
            if isinstance(a, str):
                as_urls.append(a)
    if not as_urls:
        as_urls.append(t.origin)

    for issuer in as_urls:
        base = issuer.rstrip("/")
        for suffix in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
            meta = _json_body(_get(client, base + suffix))
            if meta:
                d.auth_server_metadata = meta
                d.notes.append(f"authorization-server metadata at {base + suffix}")
                break
        if d.auth_server_metadata:
            break

    jwks_uri = None
    if d.auth_server_metadata:
        jwks_uri = d.auth_server_metadata.get("jwks_uri")
    if jwks_uri:
        jwks = _json_body(_get(client, jwks_uri))
        if jwks and isinstance(jwks.get("keys"), list):
            d.jwks = [k for k in jwks["keys"] if isinstance(k, dict) and k.get("kty") == "RSA"]
            if d.jwks:
                d.notes.append(f"{len(d.jwks)} RSA key(s) in JWKS")
    return d
