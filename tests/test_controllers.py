"""Controller tests for JWT authentication and authorization decisions."""

import base64
import json
import time
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from unittest.mock import ANY

import httpx
import prometheus_client
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jose import jwt

from identity_bridge.config.database import ApiKey
from identity_bridge.config.settings import AuthInfo, Settings
from identity_bridge.controllers.api_keys import CurrentUser, get_current_user
from identity_bridge.lib.keycloak import (
    KeycloakClient,
    KeycloakUnavailableError,
    PrincipalEntitlements,
)
from identity_bridge.main import create_app

_KEYCLOAK_URL = "https://keycloak.example"
_ISSUER = f"{_KEYCLOAK_URL}/realms/test"
_BRIDGE_AUDIENCE = "keycloak-api-key-bridge"


def _int_to_b64url(value: int) -> str:
    """Encode an RSA integer as an unpadded base64url value."""
    raw = value.to_bytes((value.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _rsa_private_jwk(key: rsa.RSAPrivateKey) -> dict[str, str]:
    """Convert a generated RSA test key to the JWK form python-jose accepts."""
    private = key.private_numbers()
    public = private.public_numbers
    return {
        "kty": "RSA",
        "n": _int_to_b64url(public.n),
        "e": _int_to_b64url(public.e),
        "d": _int_to_b64url(private.d),
        "p": _int_to_b64url(private.p),
        "q": _int_to_b64url(private.q),
        "dp": _int_to_b64url(private.dmp1),
        "dq": _int_to_b64url(private.dmq1),
        "qi": _int_to_b64url(private.iqmp),
    }


_SIGNING_KEY = _rsa_private_jwk(rsa.generate_private_key(public_exponent=65537, key_size=2048))


def _jwks() -> dict[str, list[dict[str, str]]]:
    """Return the public half of the signing key as a Keycloak-like JWKS."""
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": "test-kid",
                "alg": "RS256",
                "use": "sig",
                "n": _SIGNING_KEY["n"],
                "e": _SIGNING_KEY["e"],
            }
        ]
    }


def _management_token(
    *,
    user_id: str = "user-a",
    audience: str | list[str] | None = _BRIDGE_AUDIENCE,
    issuer: str = _ISSUER,
    roles: list[str] | None = None,
    azp: str | None = None,
    include_exp: bool = True,
    include_iat: bool = True,
    expires_in_seconds: int = 300,
    signing_key: dict[str, str] | None = None,
) -> str:
    """Create a signed management token with selectively controlled claims."""
    now = int(time.time())
    claims: dict[str, object] = {"sub": user_id, "iss": issuer}
    if audience is not None:
        claims["aud"] = audience
    if include_iat:
        claims["iat"] = now
    if include_exp:
        claims["exp"] = now + expires_in_seconds
    if roles is not None:
        claims["realm_access"] = {"roles": roles}
    if azp is not None:
        claims["azp"] = azp
    return jwt.encode(
        claims,
        signing_key or _SIGNING_KEY,
        algorithm="RS256",
        headers={"kid": "test-kid"},
    )


def _authorization_header(token: str) -> dict[str, str]:
    """Return the HTTP header used by bridge management endpoints."""
    return {"Authorization": f"Bearer {token}"}


def test_usage_metadata_matches_owned_keys_and_returns_only_display_fields(jwt_client):
    with jwt_client.app.state.db_factory() as session:
        own, _ = ApiKey.create_key(session, "my-key", "user-a", ["llm:invoke"], 30)
        foreign, _ = ApiKey.create_key(session, "private-name", "user-b", ["llm:invoke"], 30)
    references = [
        {"id": own, "user_id": "user-a", "kind": "personal"},
        {"id": foreign, "user_id": "user-a", "kind": "personal"},
        {"id": "missing", "user_id": "user-a", "kind": "personal"},
    ]
    response = jwt_client.post(
        "/usage/key-metadata",
        json={"keys": references},
        headers=_authorization_header(_management_token()),
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == [{**references[0], "name": "my-key"}]
    assert "private-name" not in response.text
    admin = _authorization_header(_management_token(roles=["langfuse-admin"]))
    response = jwt_client.post(
        "/usage/key-metadata",
        headers=admin,
        json={"keys": [references[1], {**references[1], "user_id": "user-b"}]},
    )
    assert response.json() == [{**references[1], "user_id": "user-b", "name": "private-name"}]


@pytest.mark.parametrize("roles", [[], ["api-key-admin"]])
@pytest.mark.parametrize(
    "reference",
    [
        {"id": "key", "user_id": "user-b", "kind": "personal"},
        {"id": "key", "user_id": "user-a", "kind": "managed"},
    ],
)
def test_usage_metadata_does_not_grant_cross_owner_or_managed_access(jwt_client, roles, reference):
    response = jwt_client.post(
        "/usage/key-metadata",
        json={"keys": [reference]},
        headers=_authorization_header(_management_token(roles=roles)),
    )
    assert response.status_code == 403


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer invalid"},
        _authorization_header(_management_token(audience="wrong")),
        _authorization_header(_management_token(expires_in_seconds=-60)),
    ],
)
def test_usage_metadata_requires_valid_jwt_even_for_empty_lookup(jwt_client, headers):
    assert (
        jwt_client.post("/usage/key-metadata", json={"keys": []}, headers=headers).status_code
        == 401
    )


@pytest.mark.parametrize("size,status", [(500, 200), (501, 422)])
def test_usage_metadata_bounds_batch_size(jwt_client, size, status):
    references = [
        {"id": str(index), "user_id": "user-a", "kind": "personal"} for index in range(size)
    ]
    response = jwt_client.post(
        "/usage/key-metadata",
        json={"keys": references},
        headers=_authorization_header(_management_token()),
    )
    assert response.status_code == status
    if status == 200:
        assert response.json() == []


def test_github_is_unreachable_on_management_listener(client: TestClient) -> None:
    for method in ("GET", "POST"):
        assert client.request(method, "/validate/github").status_code == 404


def _dedicated_header(mode: str, key: str, username: str = "user-b") -> tuple[str, str]:
    """Build a selected identity header with a deliberately mixed-case scheme."""
    if mode == "neurwerk":
        return "Authorization", f"bEaReR  {key}"
    token = base64.b64encode(f"{username}:{key}".encode()).decode()
    return "Proxy-Authorization", f"bAsIc  {token}"


@pytest.mark.parametrize("mode", ["neurwerk", "proxy"])
def test_websocket_rechecks_personal_admission(client, mode, caplog):
    grant = ["llm:invoke", "mcp:brave:invoke"]
    state = client.app.state
    expires = datetime.now(UTC) + timedelta(minutes=5)
    with state.db_factory() as session:
        key_id, value = ApiKey.create_key(session, "test", "user-a", grant, 1)
        key = session.get(ApiKey, key_id)
        key.expires_at = expires
        session.commit()

    url = f"/validate/{mode}"
    headers = [_dedicated_header(mode, value), ("x-request-id", "admission-1")]
    marker = ("x-neurwerk-ws-check", "1")
    plain = client.get(url, headers=headers)
    admission = client.get(url, headers=[*headers, marker])
    assert admission.status_code == 200
    assert admission.json() == plain.json()
    context = admission.headers["x-agentgateway-auth-context"]
    assert context == plain.headers["x-agentgateway-auth-context"]
    for response in (
        plain,
        client.get(url, headers=[*headers, marker, marker]),
        client.get(url, headers=[*headers, ("x-neurwerk-ws-check", "true")]),
        client.post(url, headers=[*headers, marker]),
        client.delete(url, headers=[*headers, marker]),
    ):
        assert "x-neurwerk-ws-proof" not in response.headers

    proof = admission.headers["x-neurwerk-ws-proof"]
    assert int(proof.split(".")[0]) == int(expires.timestamp())
    assert proof not in context and proof not in admission.text
    body = {
        "request_id": "admission-1",
        "principal_id": "user-a",
        "credential_id": key_id,
        "credential_kind": "personal",
        "permissions": grant[::-1],
        "proof": proof,
    }
    path = "/validate/websocket"
    success = client.post(path, json=body)
    assert (success.status_code, success.content) == (204, b"")
    assert "x-agentgateway-auth-context" not in success.headers
    caplog.clear()
    for change in (
        {"request_id": "admission-2"},
        {"principal_id": "user-b"},
        {"credential_id": str(uuid.uuid4())},
        {"credential_kind": "managed"},
        {"permissions": grant[:1]},
        {"permissions": grant * 2},
        {"proof": str(int(expires.timestamp()) + 1) + "." + proof.split(".")[1]},
        {"proof": None},
        {"extra": proof},
    ):
        response = client.post(path, json={**body, **change}, headers=headers)
        assert 400 <= response.status_code < 500
        assert all(item not in response.text for item in (proof, key_id, "user-a"))
    raw = json.dumps(body)
    for content, status in (
        (raw[:-1], 400),
        ('{"request_id":"other",' + raw[1:], 400),
        (raw.ljust(65537), 413),
    ):
        result = client.post(path, content=content, headers={"content-type": "application/json"})
        assert result.status_code == status
        assert proof not in result.text
    assert all(item not in caplog.text for item in (proof, key_id, value, "user-a"))

    state.jwks_cache.available = False
    assert client.post(path, json=body).status_code == 503
    state.jwks_cache.available = True
    original = state.kc_client.entitlements["user-a"]
    state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset(grant[:1]), frozenset()
    )
    assert client.post(path, json=body).status_code == 403
    assert client.post(path, json={**body, "permissions": grant[:1]}).status_code == 403
    state.kc_client.entitlements["user-a"] = original
    with state.db_factory() as session:
        key = session.get(ApiKey, key_id)
        key.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
        assert client.post(path, json=body).status_code == 403
        key.expires_at = expires
        session.commit()
        assert client.post(path, json=body).status_code == 204
        assert ApiKey.revoke_key(session, key_id, "user-a")
    assert client.post(path, json=body).status_code == 403


class FakeKeycloakClient:
    """Configurable current-entitlement provider for controller tests."""

    def __init__(self) -> None:
        self.entitlements: dict[str, PrincipalEntitlements | None] = {
            "user-a": PrincipalEntitlements(
                frozenset({"llm:invoke", "mcp:brave:invoke"}), frozenset({"/team"})
            ),
            "user-b": PrincipalEntitlements(frozenset({"llm:invoke"}), frozenset()),
        }
        self.failure = False
        self.unavailable_calls = 0

    def get_principal_entitlements(self, principal_id: str) -> PrincipalEntitlements | None:
        if self.failure:
            raise KeycloakUnavailableError("test outage")
        return self.entitlements.get(principal_id)

    def close(self) -> None:
        pass

    def mark_unavailable(self) -> None:
        self.unavailable_calls += 1


class AvailableJWKSCache:
    """Minimal ready Keycloak state for API-key controller tests."""

    def __init__(self) -> None:
        self.available = True

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def is_available(self) -> bool:
        return self.available

    def invalidate(self) -> None:
        self.available = False


class StaticJWKSCache:
    """Minimal cache that supplies a fixed signing key to authentication tests."""

    def __init__(self, keys: dict[str, dict[str, str]]) -> None:
        self._keys = keys

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def is_available(self) -> bool:
        return True

    def get_key(self, kid: str) -> dict[str, str] | None:
        return self._keys.get(kid)

    def refresh(self) -> bool:
        return False


@pytest.fixture(autouse=True)
def clear_prometheus_registry() -> Generator[None, None, None]:
    collectors = list(prometheus_client.REGISTRY._collector_to_names)
    for collector in collectors:
        prometheus_client.REGISTRY.unregister(collector)
    yield


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    app = create_app(database_url="sqlite://")
    app.state.auth_info = AuthInfo("", "", "", "")
    app.state.kc_client = FakeKeycloakClient()
    app.state.keycloak_configured = True
    app.state.jwks_cache = AvailableJWKSCache()
    app.dependency_overrides[get_current_user] = lambda: CurrentUser("user-a", frozenset())
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def jwt_client() -> Generator[TestClient, None, None]:
    """Return a bridge client that verifies signed tokens through the real dependency."""
    app = create_app(
        database_url="sqlite://",
        settings=Settings(
            gateway_caller_oidc_clients_by_binding={
                "binding-a": ["external-a"],
                "binding-b": ["external-b"],
                "first-party-only": [],
            }
        ),
    )
    app.state.auth_info = AuthInfo(
        _KEYCLOAK_URL,
        "test",
        _BRIDGE_AUDIENCE,
        "test-secret",
        _ISSUER,
    )
    app.state.keycloak_configured = True
    app.state.jwks_cache = StaticJWKSCache({"test-kid": _jwks()["keys"][0]})
    app.state.kc_client = FakeKeycloakClient()
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.mark.parametrize(
    "audience",
    [pytest.param(None, id="missing"), pytest.param("another-service", id="wrong")],
)
def test_management_jwt_rejects_missing_or_wrong_audience(
    jwt_client: TestClient, audience: str | None
) -> None:
    response = jwt_client.get(
        "/me", headers=_authorization_header(_management_token(audience=audience))
    )
    assert response.status_code == 401


def _gateway_token(azp: str, audience: str | list[str] | None = "agentgateway") -> str:
    claims = jwt.get_unverified_claims(_management_token(audience=audience, azp=azp))
    claims["typ"] = "Bearer"
    claims["resource_access"] = {
        "agentgateway": {"roles": ["model:example:invoke", "llm:invoke", "invalid"]}
    }
    return jwt.encode(claims, _SIGNING_KEY, algorithm="RS256", headers={"kid": "test-kid"})


def test_discovery_oidc_client_is_binding_scoped(jwt_client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {_gateway_token('external-a')}"}
    allowed = jwt_client.post(
        "/gateway/caller-permissions", json={"binding_id": "binding-a"}, headers=headers
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json() == {"permissions": ["llm:invoke", "model:example:invoke"]}
    for binding in ("binding-b", "first-party-only", "unknown", "disabled"):
        denied = jwt_client.post(
            "/gateway/caller-permissions", json={"binding_id": binding}, headers=headers
        )
        assert denied.status_code == 403


def test_discovery_preserves_first_party_and_gateway_audience(jwt_client: TestClient) -> None:
    for binding in ("binding-a", "binding-b", "first-party-only"):
        response = jwt_client.post(
            "/gateway/caller-permissions",
            json={"binding_id": binding},
            headers=_authorization_header(_gateway_token("agentgateway")),
        )
        assert response.status_code == 200
    for audience in (None, _BRIDGE_AUDIENCE):
        response = jwt_client.post(
            "/gateway/caller-permissions",
            json={"binding_id": "binding-a"},
            headers=_authorization_header(_gateway_token("external-a", audience)),
        )
        assert response.status_code == 401


@pytest.mark.parametrize("token_type", ["ID", None])
def test_discovery_rejects_signed_non_access_tokens(jwt_client: TestClient, token_type) -> None:
    claims = jwt.get_unverified_claims(_gateway_token("external-a"))
    if token_type is None:
        claims.pop("typ")
    else:
        claims["typ"] = token_type
    token = jwt.encode(claims, _SIGNING_KEY, algorithm="RS256", headers={"kid": "test-kid"})
    response = jwt_client.post(
        "/gateway/caller-permissions",
        json={"binding_id": "binding-a"},
        headers=_authorization_header(token),
    )
    assert response.status_code == 401


@pytest.mark.parametrize("combined", [False, True])
@pytest.mark.parametrize(
    "header", ["Authorization", "X-Neurwerk-Authorization", "X-Neurwerk-Credential-Mode"]
)
def test_discovery_discards_ambiguous_header_without_identity_fallback(
    jwt_client: TestClient, caplog: pytest.LogCaptureFixture, combined: bool, header: str
) -> None:
    token = _gateway_token("external-a")
    value = f"Bearer {token}"
    headers = (
        [(header, f"{value}, {value}")] if combined else [(header, value), (header.lower(), value)]
    )
    if header != "Authorization":
        headers.append(("Authorization", value))
    else:
        headers.append(("X-Neurwerk-Authorization", value))
    response = jwt_client.post(
        "/gateway/caller-permissions", json={"binding_id": "binding-a"}, headers=headers
    )
    assert response.status_code == (401 if header == "Authorization" else 200)
    assert header.lower() in caplog.text
    assert token not in caplog.text + response.text


@pytest.mark.parametrize(
    "body",
    [
        None,
        {},
        {"binding_id": 1},
        {"binding_id": ""},
        {"binding_id": "binding-b", "client_id": "external-b"},
        {"binding_id": "binding-a", "extra": True},
    ],
)
def test_discovery_requires_strict_binding_body(jwt_client: TestClient, body: object) -> None:
    response = jwt_client.post(
        "/gateway/caller-permissions",
        json=body,
        headers=_authorization_header(_gateway_token("external-a")),
    )
    assert response.status_code == 422


def test_discovery_requires_json_content_type_and_ignores_client_spoofing(
    jwt_client: TestClient,
) -> None:
    headers = _authorization_header(_gateway_token("external-a"))
    response = jwt_client.post(
        "/gateway/caller-permissions",
        content='{"binding_id":"binding-a"}',
        headers=headers,
    )
    assert response.status_code == 422
    response = jwt_client.post(
        "/gateway/caller-permissions",
        content='{"binding_id":"binding-a"}',
        headers={**headers, "Content-Type": "application/problem+json"},
    )
    assert response.status_code == 415
    denied = jwt_client.post(
        "/gateway/caller-permissions?client_id=external-b&azp=external-b",
        json={"binding_id": "binding-b"},
        headers={**headers, "x-client-id": "external-b", "x-azp": "external-b"},
    )
    assert denied.status_code == 403


def test_discovery_key_keeps_grant_intersection_and_revocation(client: TestClient) -> None:
    client.app.state.gateway_caller_oidc_clients_by_binding = {"binding-a": frozenset()}
    created = client.post(
        "/api_keys",
        json={"name": "discovery", "permissions": ["llm:invoke"], "expires_in_days": 1},
    )
    assert created.status_code == 200
    headers = {"Authorization": f"Bearer {created.json()['api_key']}"}

    def discover() -> httpx.Response:
        return client.post(
            "/gateway/caller-permissions", json={"binding_id": "binding-a"}, headers=headers
        )

    allowed = discover()
    assert allowed.status_code == 200
    assert allowed.json() == {"permissions": ["llm:invoke"]}
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset(), frozenset()
    )
    assert discover().json() == {"permissions": []}
    assert client.post(f"/api_keys/{created.json()['id']}/revoke").status_code == 200
    assert discover().status_code == 401


@pytest.mark.parametrize(
    ("audience", "azp"),
    [
        pytest.param(_BRIDGE_AUDIENCE, None, id="single-audience"),
        pytest.param(
            ["realm-management", "agentgateway", _BRIDGE_AUDIENCE],
            "studio",
            id="studio-audiences",
        ),
    ],
)
def test_management_jwt_accepts_configured_string_or_studio_audience_list(
    jwt_client: TestClient, audience: str | list[str], azp: str | None
) -> None:
    response = jwt_client.get(
        "/me", headers=_authorization_header(_management_token(audience=audience, azp=azp))
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"user_id": "user-a", "realm": "test"}


def test_management_jwt_retains_issuer_expiry_issued_at_and_signature_validation(
    jwt_client: TestClient,
) -> None:
    untrusted_key = _rsa_private_jwk(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    rejected_tokens = [
        _management_token(issuer=f"{_KEYCLOAK_URL}/realms/another"),
        _management_token(include_exp=False),
        _management_token(include_iat=False),
        _management_token(expires_in_seconds=-1),
        _management_token(signing_key=untrusted_key),
    ]

    for token in rejected_tokens:
        response = jwt_client.get("/me", headers=_authorization_header(token))
        assert response.status_code == 401


def test_user_key_validation_returns_grant_entitlement_intersection(client: TestClient) -> None:
    created = client.post(
        "/api_keys",
        json={
            "name": "cli",
            "permissions": ["llm:invoke", "mcp:brave:invoke"],
            "expires_in_days": 30,
        },
    )
    assert created.status_code == 200, created.text
    assert "x-agentgateway-auth-context" not in created.headers
    key = created.json()["api_key"]

    validated = client.get(
        "/validate/neurwerk",
        headers={
            "x-api-key": "unrelated-key",
            "X-Neurwerk-Authorization": "Bearer unrelated-key",
            "Authorization": f"Bearer {key}",
            "Proxy-Authorization": "malformed",
            "X-Request-ID": "gateway_request-1",
        },
    )
    assert validated.status_code == 200, validated.text
    assert validated.headers["x-request-id"] == "gateway_request-1"
    assert validated.json() == {
        "contract_version": 1,
        "credential": {
            "id": created.json()["id"],
            "kind": "user_api_key",
            "name": "cli",
            "expires_at": ANY,
        },
        "principal": {"kind": "user", "id": "user-a"},
        "account_email": None,
        "permissions": ["llm:invoke", "mcp:brave:invoke"],
        "groups": ["/team"],
    }
    assert str(uuid.UUID(created.json()["id"])) == created.json()["id"]
    assert key not in validated.headers["x-agentgateway-auth-context"]

    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset({"llm:invoke"}), frozenset()
    )
    restricted = client.get("/validate/neurwerk", headers={"Authorization": f"Bearer {key}"})
    assert restricted.status_code == 200
    assert restricted.json()["permissions"] == ["llm:invoke"]

    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset(), frozenset()
    )
    empty = client.post("/validate/neurwerk", headers={"Authorization": f"Bearer {key}"})
    assert empty.status_code == 200
    assert empty.json()["permissions"] == []
    for response in (validated, restricted, empty):
        body = response.json()
        assert response.content == json.dumps(
            body, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        assert response.headers["x-agentgateway-auth-context"] == json.dumps(
            {
                "contract_version": 2,
                "identity_source": "neurwerk-api-key",
                "identity_assurance": "authenticated",
                "identity_mode": None,
                "client_user_id": None,
                "principal_id": body["principal"]["id"],
                "account_email": body["account_email"],
                "permissions": body["permissions"],
                "groups": body["groups"],
                "credential_id": body["credential"]["id"],
                "credential_kind": "personal",
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )

    # Exercise the actual serialized-byte boundary, including escaped identity text.
    principal_prefix = 'user-\u00e9\U0001f600\r\n"\\'
    overhead = len(
        json.dumps(
            {
                "contract_version": 2,
                "identity_source": "neurwerk-api-key",
                "identity_assurance": "authenticated",
                "identity_mode": None,
                "client_user_id": None,
                "principal_id": principal_prefix,
                "account_email": None,
                "permissions": ["llm:invoke"],
                "groups": [],
                "credential_id": str(uuid.UUID(int=0)),
                "credential_kind": "personal",
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )
    )
    for size in (65535, 65536, 65537):
        principal_id = principal_prefix + "a" * (size - overhead)
        client.app.state.kc_client.entitlements[principal_id] = PrincipalEntitlements(
            frozenset({"llm:invoke"}), frozenset()
        )
        with client.app.state.db_factory() as session:
            _, boundary_key = ApiKey.create_key(
                session,
                name="boundary",
                user_id=principal_id,
                permissions=["llm:invoke"],
                validity_days=1,
            )
        response = client.get(
            "/validate/neurwerk", headers={"Authorization": f"Bearer {boundary_key}"}
        )
        if size > 65536:
            assert response.status_code == 503
            assert response.json() == {
                "detail": "Authorization context unavailable",
                "error": {
                    "message": "Authorization context unavailable",
                    "code": "authentication_unavailable",
                    "request_id": response.headers["x-request-id"],
                },
            }
            assert "x-agentgateway-auth-context" not in response.headers
        else:
            assert response.status_code == 200
            header = response.headers["x-agentgateway-auth-context"]
            assert len(header.encode("ascii")) == size
            assert all(32 <= ord(char) < 127 for char in header)
            assert json.loads(header) == {
                "contract_version": 2,
                "identity_source": "neurwerk-api-key",
                "identity_assurance": "authenticated",
                "identity_mode": None,
                "client_user_id": None,
                "principal_id": principal_id,
                "account_email": None,
                "permissions": response.json()["permissions"],
                "groups": [],
                "credential_id": response.json()["credential"]["id"],
                "credential_kind": "personal",
            }
            assert response.json()["principal"]["id"] == principal_id


@pytest.mark.parametrize("email", ["owner@example.com", None, "", " ", 42])
def test_validate_returns_current_groups_and_trusted_owner_email(
    client: TestClient, email: str | int | None
) -> None:
    groups = [{"path": f"/teams/team-{index}"} for index in range(101)]
    pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": _management_token()})
        if request.url.path.endswith("/users/user-a"):
            return httpx.Response(200, json={"enabled": True, "email": email})
        if request.url.path.endswith("/clients"):
            return httpx.Response(200, json=[{"id": "agentgateway-id"}])
        if request.url.path.endswith("/composite"):
            return httpx.Response(200, json=[{"name": "llm:invoke"}])
        if request.url.path.endswith("/users/user-a/groups"):
            first = int(request.url.params["first"])
            pages.append(first)
            return httpx.Response(200, json=groups[first : first + int(request.url.params["max"])])
        raise AssertionError(request.url)

    with client.app.state.db_factory() as session:
        _, key = ApiKey.create_key(
            session,
            name="groups",
            user_id="user-a",
            permissions=["llm:invoke"],
            validity_days=1,
            created_by_user_id="user-b",
        )
    client.app.state.kc_client = KeycloakClient(
        AuthInfo(_KEYCLOAK_URL, "test", "bridge", "test-secret"),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    for method in ("GET", "POST", "DELETE"):
        response = client.request(
            method,
            "/validate/neurwerk?account_email=caller@example.com&user_id=user-b",
            headers={
                "Authorization": f"Bearer {key}",
                "x-account-email": "caller@example.com",
                "x-agentgateway-auth-context": '{"account_email":"caller@example.com"}',
            },
            json={"account_email": "caller@example.com"},
        )
        assert response.status_code == 200, response.text
        expected_email = email if isinstance(email, str) and email.strip() else None
        assert response.json()["account_email"] == expected_email
        context = json.loads(response.headers["x-agentgateway-auth-context"])
        assert context["account_email"] == expected_email
        assert context["principal_id"] == "user-a"
    assert pages == [0, 100]
    assert response.json()["groups"] == sorted(group["path"] for group in groups)
    context = json.loads(response.headers["x-agentgateway-auth-context"])
    assert context["groups"] == response.json()["groups"]
    assert context["principal_id"] == "user-a"
    assert context["permissions"] == ["llm:invoke"]


@pytest.mark.parametrize("mode", ["neurwerk", "proxy"])
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_explicit_validation_preserves_owner_grants_and_revocation(
    client: TestClient, caplog: pytest.LogCaptureFixture, mode: str, method: str
) -> None:
    grant = [
        "llm:invoke",
        "mcp:brave:invoke",
        "application:assistant/v1.0:invoke",
        "provider:example:global-use",
    ]
    rights = frozenset([*grant, "model:other:invoke"])
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        rights, frozenset({"/team"}), "owner@example.com"
    )
    created = client.post(
        "/api_keys", json={"name": "explicit", "permissions": grant, "expires_in_days": 30}
    )
    assert created.status_code == 200
    key = created.json()["api_key"]
    with client.app.state.db_factory() as session:
        _, other_key = ApiKey.create_key(
            session, name="other", user_id="user-b", permissions=["llm:invoke"], validity_days=30
        )
    other_mode = "proxy" if mode == "neurwerk" else "neurwerk"
    headers = {
        **dict([_dedicated_header(mode, key), _dedicated_header(other_mode, other_key)]),
        "X-Neurwerk-Authorization": "Bearer provider-private-token",
        "x-api-key": other_key,
        "x-auth-user": "user-b",
        "x-agentgateway-auth-context": '{"principal_id":"user-b"}',
    }
    baseline = client.get("/validate/neurwerk", headers={"Authorization": f"Bearer {key}"})
    assert client.get("/validate", headers={"x-api-key": key}).status_code == 404
    response = client.request(method, f"/validate/{mode}", headers=headers)
    assert response.status_code == 200
    assert response.json() == baseline.json()
    assert (
        response.headers["x-agentgateway-auth-context"]
        == baseline.headers["x-agentgateway-auth-context"]
    )
    assert response.json()["principal"] == {"kind": "user", "id": "user-a"}
    assert response.json()["permissions"] == sorted(grant)
    for secret in (key, other_key, "provider-private-token"):
        assert secret not in response.text + str(response.headers) + caplog.text

    # New user rights cannot expand the stored grant; removed rights take effect.
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        rights | {"provider:added-later:global-use"}, frozenset()
    )
    assert client.request(method, f"/validate/{mode}", headers=headers).json()[
        "permissions"
    ] == sorted(grant)
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        rights - {"provider:example:global-use"}, frozenset()
    )
    assert client.request(method, f"/validate/{mode}", headers=headers).json()[
        "permissions"
    ] == sorted(grant[:-1])
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset(), frozenset()
    )
    denied = client.request(method, f"/validate/{mode}", headers=headers)
    assert denied.status_code == 200
    assert denied.json()["permissions"] == []
    assert json.loads(denied.headers["x-agentgateway-auth-context"])["permissions"] == []
    assert client.post(f"/api_keys/{created.json()['id']}/revoke").status_code == 200
    revoked = client.request(method, f"/validate/{mode}", headers=headers)
    assert revoked.status_code == 401
    assert "x-agentgateway-auth-context" not in revoked.headers

    with client.app.state.db_factory() as session:
        _, expired_key = ApiKey.create_key(
            session, name="expired", user_id="user-a", permissions=grant, validity_days=-1
        )
    expired = client.request(
        method, f"/validate/{mode}", headers=dict([_dedicated_header(mode, expired_key)])
    )
    assert expired.status_code == 401
    assert expired.json()["detail"] == "Invalid or expired key"
    assert "x-agentgateway-auth-context" not in expired.headers


def test_persisted_legacy_grants_never_authorize_global_use(client: TestClient) -> None:
    legacy = "provider:example:company-use"
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset({"llm:invoke", legacy, "provider:example:global-use"}), frozenset()
    )
    rejected = client.post("/api_keys", json={"name": "old", "permissions": [legacy]})
    assert rejected.status_code == 422
    with client.app.state.db_factory() as session:
        _, key = ApiKey.create_key(
            session,
            name="historical",
            user_id="user-a",
            permissions=["llm:invoke", legacy],
            validity_days=30,
        )
    response = client.get("/validate/neurwerk", headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 200
    assert response.json()["permissions"] == ["llm:invoke"]


@pytest.mark.parametrize("mode", ["neurwerk", "proxy"])
@pytest.mark.parametrize("method", ["PUT", "PATCH", "OPTIONS", "HEAD"])
def test_explicit_validation_rejects_unsupported_methods(
    client: TestClient, mode: str, method: str
) -> None:
    created = client.post(
        "/api_keys", json={"name": "method", "permissions": ["llm:invoke"], "expires_in_days": 1}
    )
    assert created.status_code == 200
    response = client.request(
        method,
        f"/validate/{mode}",
        headers=dict([_dedicated_header(mode, created.json()["api_key"])]),
    )
    assert response.status_code == 405
    assert "x-agentgateway-auth-context" not in response.headers


@pytest.mark.parametrize("mode", ["neurwerk", "proxy"])
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_explicit_validation_rejects_ambiguous_input_without_fallback(
    client: TestClient, caplog: pytest.LogCaptureFixture, mode: str, method: str
) -> None:
    created = client.post(
        "/api_keys", json={"name": "fallback", "permissions": ["llm:invoke"], "expires_in_days": 1}
    )
    key = created.json()["api_key"]
    header, valid = _dedicated_header(mode, key)
    other_mode = "proxy" if mode == "neurwerk" else "neurwerk"
    fallback_headers = [
        ("X-Neurwerk-Authorization", f"Bearer {key}"),
        ("x-api-key", key),
        _dedicated_header(other_mode, key),
    ]
    malformed = [
        [],
        [(header, "")],
        [(header, valid.split()[0])],
        [(header, valid.replace("  ", "\t"))],
        [(header, f"{valid}, {valid}")],
        [(header, f"{valid},")],
        [(header, "Bearer " + "x" * 8192)],
        [(header, _dedicated_header(other_mode, key)[1])],
        [(header, valid), (header.lower(), valid)],
        [(header, valid), (header.lower(), "")],
        [(header, ""), (header.lower(), valid)],
    ]
    if mode == "proxy":
        malformed.extend(
            [(header, f"Basic {token}")]
            for token in (
                "not_base64",
                "dTpr===",  # Superfluous padding after a complete base64 quantum.
                "dTprZf==",  # Nonzero padding bits (noncanonical encoding of u:ke).
                "dTprZQ",  # Missing required padding.
                base64.b64encode(b"username-without-colon").decode(),
                base64.b64encode(f":{key}".encode()).decode(),
                base64.b64encode(b"username:").decode(),
                base64.b64encode(f"username\x00:{key}".encode()).decode(),
                base64.b64encode(f"username:{key}\r\n".encode()).decode(),
                base64.b64encode(b"\xff:" + key.encode()).decode(),
            )
        )
    for selected_headers in malformed:
        response = client.request(
            method, f"/validate/{mode}", headers=fallback_headers + selected_headers
        )
        assert response.status_code == 401
        assert response.json() == {
            "detail": "Invalid authentication credentials",
            "error": {
                "message": "Invalid authentication credentials",
                "code": "authentication_failed",
                "request_id": response.headers["x-request-id"],
            },
        }
        assert "x-agentgateway-auth-context" not in response.headers
    # A syntactically valid unknown key or signed OIDC token is not an identity.
    for unknown in ("unrecognized-access-key", _management_token()):
        response = client.request(
            method,
            f"/validate/{mode}",
            headers=fallback_headers + [_dedicated_header(mode, unknown)],
        )
        assert response.status_code == 401
        assert response.json() == {
            "detail": "Invalid or expired key",
            "error": {
                "message": "Invalid or expired key",
                "code": "authentication_failed",
                "request_id": response.headers["x-request-id"],
            },
        }
        assert unknown not in response.text + caplog.text
    assert key not in caplog.text


def test_proxy_validation_bounds_encoded_input_before_decoding(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    created = client.post(
        "/api_keys", json={"name": "bounded", "permissions": ["llm:invoke"], "expires_in_days": 1}
    )
    key = created.json()["api_key"]
    header, value = _dedicated_header("proxy", key, username="u" * (6138 - len(key) - 1))
    # The longest canonical base64 token within the limit remains usable.
    assert len(value) == 8191
    assert client.get("/validate/proxy", headers={header: value}).status_code == 200

    def unexpected_decode(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("Oversized authentication input reached base64 decoding")

    monkeypatch.setattr("identity_bridge.controllers.api_keys.base64.b64decode", unexpected_decode)
    oversized = value + "AAAA"
    response = client.get("/validate/proxy", headers={header: oversized})
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid authentication credentials"


@pytest.mark.parametrize(
    "permission",
    ["model:restricted:invoke", "application:restricted:invoke", "provider:restricted:global-use"],
)
def test_create_rejects_permissions_not_in_live_entitlements(
    client: TestClient, permission: str
) -> None:
    response = client.post(
        "/api_keys",
        json={"name": "cli", "permissions": [permission], "expires_in_days": 30},
    )
    assert response.status_code == 403


def test_validate_uses_401_for_disabled_principal_and_503_for_keycloak_outage(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    created = client.post(
        "/api_keys", json={"name": "cli", "permissions": ["llm:invoke"], "expires_in_days": 30}
    )
    key = created.json()["api_key"]
    for method, headers, detail in (
        ("GET", {"x-request-id": "invalid id"}, "Invalid authentication credentials"),
        (
            "POST",
            {"Authorization": "Bearer unknown-key", "x-request-id": "gateway_request-1"},
            "Invalid or expired key",
        ),
    ):
        response = client.request(method, "/validate/neurwerk", headers=headers)
        assert response.status_code == 401
        request_id = response.headers["x-request-id"]
        if method == "POST":
            assert request_id == "gateway_request-1"
        else:
            assert uuid.UUID(request_id).hex == request_id
        assert response.json() == {
            "detail": detail,
            "error": {
                "message": detail,
                "code": "authentication_failed",
                "request_id": request_id,
            },
        }
        assert f"request_id={request_id} code=authentication_failed status=401" in caplog.text
        assert "x-agentgateway-auth-context" not in response.headers
    client.app.state.kc_client.entitlements["user-a"] = None
    response = client.get(
        "/validate/neurwerk",
        headers=[
            ("Authorization", f"Bearer {key}"),
            ("x-request-id", "first"),
            ("x-request-id", "second"),
        ],
    )
    assert response.status_code == 401
    assert response.json() == {
        "detail": "Keycloak principal is unavailable",
        "error": {
            "message": "Keycloak principal is unavailable",
            "code": "authentication_failed",
            "request_id": response.headers["x-request-id"],
        },
    }
    assert uuid.UUID(response.headers["x-request-id"]).hex == response.headers["x-request-id"]
    assert "x-agentgateway-auth-context" not in response.headers

    client.app.state.kc_client.failure = True
    response = client.get(
        "/validate/neurwerk",
        headers={"Authorization": f"Bearer {key}", "x-request-id": "x" * 65},
    )
    assert response.status_code == 503
    assert response.json() == {
        "detail": "Keycloak authorization unavailable",
        "error": {
            "message": "Keycloak authorization unavailable",
            "code": "authentication_unavailable",
            "request_id": response.headers["x-request-id"],
        },
    }
    request_id = response.headers["x-request-id"]
    assert uuid.UUID(request_id).hex == request_id
    assert f"request_id={request_id} code=authentication_unavailable status=503" in caplog.text
    assert key not in caplog.text
    assert "x-agentgateway-auth-context" not in response.headers


def test_studio_administrator_token_can_manage_a_target_users_subset(
    jwt_client: TestClient,
) -> None:
    admin_headers = _authorization_header(
        _management_token(
            user_id="admin",
            audience=["realm-management", "agentgateway", _BRIDGE_AUDIENCE],
            azp="studio",
            roles=["api-key-admin"],
        )
    )
    response = jwt_client.post(
        "/api_keys",
        json={
            "name": "target",
            "target_user_id": "user-b",
            "permissions": ["llm:invoke"],
            "expires_in_days": 30,
        },
        headers=admin_headers,
    )
    assert response.status_code == 200, response.text
    assert jwt_client.get("/api_keys?user_id=user-b", headers=admin_headers).status_code == 200

    denied = jwt_client.post(
        "/api_keys",
        json={
            "name": "target-denied",
            "target_user_id": "user-b",
            "permissions": ["mcp:brave:invoke"],
            "expires_in_days": 30,
        },
        headers=admin_headers,
    )
    assert denied.status_code == 403


def test_renew_endpoint_is_absent(client: TestClient) -> None:
    assert client.post("/api_keys/id/renew").status_code == 404


def test_create_requires_bounded_expiry(client: TestClient) -> None:
    missing = client.post("/api_keys", json={"name": "cli", "permissions": ["llm:invoke"]})
    assert missing.status_code == 422

    for expires_in_days in (0, 366):
        response = client.post(
            "/api_keys",
            json={"name": "cli", "permissions": ["llm:invoke"], "expires_in_days": expires_in_days},
        )
        assert response.status_code == 422


@pytest.mark.parametrize(
    "permissions",
    [
        pytest.param([], id="empty"),
        pytest.param(["invalid:permission"], id="invalid-namespace"),
        pytest.param(["llm:invoke", "llm:invoke"], id="duplicate"),
        pytest.param(["application:*:invoke"], id="application-wildcard"),
        pytest.param(["provider:*:global-use"], id="provider-wildcard"),
        pytest.param(["application:example:global-use"], id="wrong-application-operation"),
        pytest.param(["provider:example:invoke"], id="wrong-provider-operation"),
        pytest.param(["application::invoke"], id="empty-application"),
        pytest.param(["provider:/example:global-use"], id="invalid-provider-start"),
        pytest.param([f"application:{'a' * 129}:invoke"], id="oversized-application"),
        pytest.param([f"provider:{'a' * 129}:global-use"], id="oversized-provider"),
    ],
)
def test_create_requires_an_explicit_valid_non_empty_grant(
    client: TestClient, permissions: list[str]
) -> None:
    response = client.post(
        "/api_keys",
        json={"name": "cli", "permissions": permissions, "expires_in_days": 30},
    )
    assert response.status_code == 422


def test_api_key_quota_rejects_creation_until_a_key_is_revoked(client: TestClient) -> None:
    client.app.state.max_keys_per_user = 2
    created = [
        client.post(
            "/api_keys",
            json={"name": name, "permissions": ["llm:invoke"], "expires_in_days": 30},
        )
        for name in ("first", "second")
    ]
    assert all(response.status_code == 200 for response in created)

    limited = client.post(
        "/api_keys", json={"name": "third", "permissions": ["llm:invoke"], "expires_in_days": 30}
    )
    assert limited.status_code == 409
    assert limited.json() == {
        "detail": "API key limit reached; revoke an existing key before creating another"
    }

    revoked = client.post(f"/api_keys/{created[0].json()['id']}/revoke")
    assert revoked.status_code == 200
    replacement = client.post(
        "/api_keys",
        json={"name": "replacement", "permissions": ["llm:invoke"], "expires_in_days": 30},
    )
    assert replacement.status_code == 200


def test_list_api_keys_is_bounded_by_the_configured_quota(client: TestClient) -> None:
    with client.app.state.db_factory() as session:
        for index in range(25):
            ApiKey.create_key(
                session,
                name=f"cli-{index}",
                user_id="user-a",
                permissions=["llm:invoke"],
                validity_days=30,
                max_keys_per_user=100,
            )
        expected_ids = [key["id"] for key in ApiKey.list_keys(session, "user-a", limit=20)]

    listed = client.get("/api_keys")
    assert listed.status_code == 200
    assert [key["id"] for key in listed.json()] == expected_ids
    assert len(listed.json()) == 20
    assert all(key["permissions"] == ["llm:invoke"] for key in listed.json())
    assert all(key["expires_at"] for key in listed.json())


def test_permissions_returns_only_sorted_current_agentgateway_permissions(
    client: TestClient,
) -> None:
    permissions = [
        "llm:invoke",
        "mcp:brave:invoke",
        f"application:{'a' * 128}:invoke",
        f"provider:{'b' * 128}:global-use",
    ]
    client.app.state.kc_client.entitlements["user-a"] = PrincipalEntitlements(
        frozenset([*permissions, "not-a-permission"]), frozenset()
    )

    response = client.get("/permissions")

    assert response.status_code == 200
    assert response.json() == {"permissions": sorted(permissions)}


def test_permissions_allows_only_api_key_admin_to_target_another_user(
    jwt_client: TestClient,
) -> None:
    self_headers = _authorization_header(_management_token(user_id="user-a"))
    assert jwt_client.get("/permissions?user_id=user-b", headers=self_headers).status_code == 403

    admin_headers = _authorization_header(
        _management_token(user_id="admin", roles=["api-key-admin"])
    )
    response = jwt_client.get("/permissions?user_id=user-b", headers=admin_headers)
    assert response.status_code == 200
    assert response.json() == {"permissions": ["llm:invoke"]}


def test_validate_401_is_recorded_in_aggregate_metrics(client: TestClient) -> None:
    assert (
        client.get(
            "/validate/neurwerk", headers={"Authorization": "Bearer not-a-valid-key"}
        ).status_code
        == 401
    )

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert (
        'http_requests_total{handler="/validate/neurwerk",method="GET",status="401"} 1.0'
        in metrics.text
    )
