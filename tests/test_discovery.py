from mcp_doorcheck.discovery import Discovery
from mcp_doorcheck.http import Response


def _resp(header: str) -> Response:
    return Response(401, [("WWW-Authenticate", header)], b"")


def test_challenge_resource_after_realm():
    header = "Bearer realm=\"x\", resource_metadata=\"https://a.example/meta\""
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/meta"


def test_challenge_resource_first_after_bearer():
    header = "Bearer resource_metadata=\"https://a.example/meta\""
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/meta"


def test_challenge_resource_unquoted_and_case_insensitive():
    header = "Bearer RESOURCE_METADATA=https://a.example/meta?v=1, scope=\"read\""
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/meta?v=1"


def test_challenge_resource_quoted_commas_and_prefix_collision():
    header = (
        "Bearer realm=\"a, b\", "
        "fake_resource_metadata=\"https://evil.example/meta\", "
        "error_description=\"see resource_metadata=\\\"https://evil.example/bad\\\"\", "
        "resource_metadata=\"https://a.example/meta\""
    )
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/meta"


def test_challenge_resource_missing_or_empty():
    assert Discovery().challenge_resource(Response(401, [], b"")) is None
    assert Discovery().challenge_resource(_resp("Bearer")) is None
    assert Discovery().challenge_resource(_resp("Bearer resource_metadata=\"\"")) is None
    assert Discovery().challenge_resource(_resp("Bearer fake_resource_metadata=\"https://evil.example/meta\"")) is None
    assert Discovery().challenge_resource(_resp("Bearer error_description=\"resource_metadata=\\\"https://evil.example\\\"\"")) is None
    assert Discovery().challenge_resource(_resp("Bearer resource_metadata=, scope=\"read\"")) is None


def test_challenge_resource_multiple_schemes_in_header():
    header = "Basic realm=\"x\", Bearer resource_metadata=\"https://a.example/meta\""
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/meta"


def test_challenge_resource_comma_in_quoted_url():
    header = "Bearer resource_metadata=\"https://a.example/a,b/meta\""
    assert Discovery().challenge_resource(_resp(header)) == "https://a.example/a,b/meta"


def test_challenge_resource_tab_and_jammed_token():
    assert Discovery().challenge_resource(_resp("Bearer\tresource_metadata=\"https://a.example/meta\"")) == "https://a.example/meta"
    assert Discovery().challenge_resource(_resp("Bearer realm=\"x\"resource_metadata=\"https://evil.example/meta\"")) is None


def test_run_discovery_uses_leading_resource_metadata():
    import json
    from mcp_doorcheck.discovery import run_discovery
    from mcp_doorcheck.http import Target

    seen = []

    class FakeClient:
        target = Target("https://srv.example/mcp")

        def request(self, method, path, headers=(), target=None):
            url = f"{target.origin}{path}"
            seen.append(url)
            if url == "https://meta.example/custom":
                body = json.dumps({"authorization_servers": ["https://auth.example"]}).encode("utf-8")
                return Response(200, [("Content-Type", "application/json")], body)
            if url == "https://auth.example/.well-known/oauth-authorization-server":
                body = json.dumps({"jwks_uri": "https://auth.example/jwks"}).encode("utf-8")
                return Response(200, [("Content-Type", "application/json")], body)
            if url == "https://auth.example/jwks":
                body = json.dumps({"keys": [{"kty": "RSA", "n": "AQAB", "e": "AQAB"}]}).encode("utf-8")
                return Response(200, [("Content-Type", "application/json")], body)
            return Response(404, [], b"")

    d = run_discovery(FakeClient(), _resp("Bearer resource_metadata=\"https://meta.example/custom\""))
    assert seen[0] == "https://meta.example/custom"
    assert d.resource_metadata == {"authorization_servers": ["https://auth.example"]}
    assert len(d.jwks) == 1
