"""Synthetic verification, attribution and credential-bound operation checks."""

import asyncio
import json
import logging
from unittest.mock import Mock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from identity_bridge.config.settings import AuthInfo
from identity_bridge.controllers.github import create_github_app
from identity_bridge.lib.github import AttributionError, GithubPolicy, GithubVerifier
from identity_bridge.lib.keycloak import (
    KeycloakClient,
    KeycloakUnavailableError,
    PrincipalEntitlements,
)

_DESTINATION = "remote/github/copilot/subscription"
_GRANT = ("llm:invoke", f"model:{_DESTINATION}:invoke")
_POLICY = GithubPolicy(mode="linked", revision="a" * 64, permissions=_GRANT)
_SECRET = b"x" * 32
_HEADERS = {
    "x-request-id": "gateway-1",
    "x-neurwerk-policy-revision": "b" * 64,
    "x-neurwerk-attribution-revision": _POLICY.revision,
    "x-neurwerk-operation": "inference",
    "authorization": "Bearer synthetic-private",
}


def _account(request: httpx.Request) -> httpx.Response:
    assert str(request.url) == "https://api.github.com/user"
    assert request.method == "GET" and not request.content
    assert "cookie" not in request.headers and "proxy-authorization" not in request.headers
    assert request.headers["authorization"].startswith("Bearer synthetic-")
    return httpx.Response(200, json={"type": "User", "id": 99887766, "login": "private-profile"})


def _directory() -> Mock:
    kc = Mock(spec=KeycloakClient)
    kc.github_link.return_value = "platform-user"
    kc.get_principal_entitlements.return_value = PrincipalEntitlements(
        frozenset((*_GRANT, "mcp:other:invoke")), frozenset(), "private@example.test"
    )
    return kc


def _verifier(handler=_account) -> GithubVerifier:
    return GithubVerifier(30, httpx.MockTransport(handler))


def test_ambiguous_evidence_cannot_reach_provider() -> None:
    lookup = Mock(side_effect=_account)
    with TestClient(
        create_github_app(_POLICY, _SECRET, _directory(), verifier=_verifier(lookup))
    ) as client:
        for extra in (
            {"authorization": "Basic not-allowed"},
            {"authorization": "Bearer first,second"},
            {"authorization": "Bearer " + "x" * 8193},
            {"proxy-authorization": "Basic conflict"},
            {"x-neurwerk-operation": "websocket"},
            {"x-neurwerk-attribution-revision": "c" * 64},
            {"x-neurwerk-operation": "models"},
        ):
            result = client.post("/validate/github", headers=_HEADERS | extra)
            assert (
                result.status_code in {401, 403}
                and "x-agentgateway-auth-context" not in result.headers
            )
        assert (
            client.post(
                "/validate/github", headers=[*_HEADERS.items(), ("authorization", "Bearer second")]
            ).status_code
            == 401
        )
        assert (
            client.post("/validate/github", headers=_HEADERS, content=b"no-body").status_code == 403
        )
        assert client.post("/validate/neurwerk", headers=_HEADERS).status_code == 404
    lookup.assert_not_called()


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (401, b"private-error", 401),
        (403, b"", 503),
        (429, b"", 503),
        (302, b"", 503),
        (200, b'{"id":true,"type":"User"}', 503),
        (200, b'{"id":"123","type":"User"}', 503),
        (200, b'{"id":3.0,"type":"User"}', 503),
        (200, b'{"id":1,"id":2,"type":"User"}', 503),
        (200, b'{"id":0,"type":"User"}', 503),
        (200, b'{"id":4,"type":"Bot"}', 403),
        (200, b'{"type":"User","id":1}' + b" " * 65536, 503),
    ],
)
def test_lookup_fails_closed(status: int, payload: bytes, expected: int, caplog) -> None:
    def handler(request):
        return httpx.Response(
            status,
            content=payload,
            headers={
                "content-type": "application/json",
                "location": "https://unexpected.invalid",
                "retry-after": "1",
            },
        )

    kc = _directory()
    with TestClient(create_github_app(_POLICY, _SECRET, kc, verifier=_verifier(handler))) as client:
        result = client.post("/validate/github", headers=_HEADERS)
    assert result.status_code == expected and not result.content
    assert "x-agentgateway-auth-context" not in result.headers
    assert "private-error" not in caplog.text
    kc.github_link.assert_not_called()


def test_link_and_grants_are_fresh_even_on_provider_cache_hit(caplog) -> None:
    caplog.set_level(logging.INFO)
    lookup = Mock(side_effect=_account)
    kc = _directory()
    with TestClient(create_github_app(_POLICY, _SECRET, kc, verifier=_verifier(lookup))) as client:
        first = client.post("/validate/github", headers=_HEADERS)
        context = json.loads(first.headers["x-agentgateway-auth-context"])
        assert context["permissions"] == list(_GRANT)
        assert context["principal_id"] == "platform-user"
        assert context["identity_mode"] == "linked"
        assert context["identity_assurance"] == "provider-attributed"
        assert context["credential_kind"] is None and context["credential_id"] is None
        assert context["account_email"] is None
        kc.github_link.return_value = None
        assert client.post("/validate/github", headers=_HEADERS).status_code == 403
        kc.github_link.return_value = "platform-user"
        kc.get_principal_entitlements.return_value = PrincipalEntitlements(
            frozenset({"llm:invoke"}), frozenset()
        )
        assert client.post("/validate/github", headers=_HEADERS).status_code == 403
        kc.github_link.side_effect = KeycloakUnavailableError("private-error")
        assert client.post("/validate/github", headers=_HEADERS).status_code == 503
        kc.mark_unavailable.assert_called_once()
    lookup.assert_called_once()
    assert any(
        '"principal_id":"platform-user"' in record.message and "grant_denied" in record.message
        for record in caplog.records
    )
    for marker in (
        "99887766",
        "private-profile",
        "synthetic-private",
        "private@example.test",
        "private-error",
    ):
        assert marker not in str(first.headers) + caplog.text


def test_provider_is_explicit_and_cannot_reuse_a_different_installation() -> None:
    with TestClient(
        create_github_app(_POLICY, _SECRET, _directory(), verifier=_verifier())
    ) as client:
        account = json.loads(
            client.post("/validate/github", headers=_HEADERS).headers["x-agentgateway-auth-context"]
        )["client_user_id"]
    for invalid in [(), ("*",)]:
        with pytest.raises(ValidationError):
            GithubPolicy(
                mode="provider",
                revision=_POLICY.revision,
                permissions=_GRANT,
                eligible_accounts=invalid,
            )
    policy = GithubPolicy(
        mode="provider", revision=_POLICY.revision, permissions=_GRANT, eligible_accounts=(account,)
    )
    for secret in (_SECRET, b"z" * 32):
        with TestClient(create_github_app(policy, secret, None, verifier=_verifier())) as client:
            response = client.get(
                "/validate/github",
                headers=_HEADERS
                | {
                    "authorization": "Bearer synthetic-1=opaque;v:2",
                    "x-neurwerk-operation": "models",
                },
            )
            if secret != _SECRET:
                assert response.status_code == 403
            else:
                context = json.loads(response.headers["x-agentgateway-auth-context"])
                assert context["principal_id"] == account and context["identity_mode"] == "provider"


def test_verification_coalesces_misses_expires_and_never_uses_stale_success() -> None:
    async def exercise():
        calls = 0

        async def handler(request):
            nonlocal calls
            calls += 1
            await asyncio.sleep(0)
            if calls == 2:
                raise httpx.ConnectError("private-error")
            return _account(request)

        verifier = _verifier(handler)

        async def verify():
            return await verifier.verify(_HEADERS["authorization"])

        results = await asyncio.gather(*(verify() for _ in range(17)), return_exceptions=True)
        first = results[0]
        assert not isinstance(first, BaseException)
        assert first.account == 99887766 and results.count(first) == 16 and calls == 1
        assert isinstance(results[-1], AttributionError)
        assert await verify() == first and calls == 1
        with patch("identity_bridge.lib.github.time") as clock:
            clock.monotonic.return_value = first.deadline
            with pytest.raises(AttributionError):
                await verify()
            assert (await verify()).account == 99887766 and calls == 3

    asyncio.run(exercise())


def test_slow_authorization_cannot_extend_cached_verification() -> None:
    app = create_github_app(_POLICY, _SECRET, _directory(), verifier=_verifier())
    with TestClient(app) as client, patch("identity_bridge.controllers.github.time") as clock:
        clock.monotonic.return_value = float("inf")
        response = client.post("/validate/github", headers=_HEADERS)
    assert response.status_code == 503 and "x-agentgateway-auth-context" not in response.headers


def test_websocket_proof_rechecks_link_ceiling_connection_and_credential() -> None:
    kc = _directory()
    app = create_github_app(_POLICY, _SECRET, kc, verifier=_verifier(), socket_key=b"s" * 32)
    upgrade = _HEADERS | {
        "x-neurwerk-operation": "websocket",
        "x-neurwerk-binding": "copilot",
        "x-neurwerk-authority": "api.githubcopilot.com",
    }
    with TestClient(app) as client:
        proof = client.get("/validate/github", headers=upgrade).headers["x-neurwerk-ws-proof"]
        refresh = upgrade | {"x-neurwerk-ws-proof": proof, "x-neurwerk-destination": _DESTINATION}

        def verify(**changes):
            return client.post("/validate/websocket", headers=refresh | changes)

        success = verify()
        assert success.status_code == 200 and "x-neurwerk-ws-proof" not in success.headers
        for key, value in [
            ("authorization", "Bearer synthetic-rotated"),
            ("x-request-id", "gateway-2"),
            ("x-neurwerk-policy-revision", "c" * 64),
            ("x-neurwerk-binding", "other"),
            ("x-neurwerk-destination", "remote/github/copilot/other"),
            ("x-neurwerk-authority", "api.business.githubcopilot.com"),
        ]:
            assert verify(**{key: value}).status_code == 403
        with patch(
            "identity_bridge.lib.websocket_proof.time.time", return_value=int(proof.split(".")[2])
        ):
            assert verify().status_code == 403
        kc.github_link.return_value = "another-user"
        assert verify().status_code == 403


def test_keycloak_search_confirms_one_exact_enabled_link() -> None:
    user = {"id": "user-1", "enabled": True}
    users = [user]
    link = {"identityProvider": "github", "userId": "987"}

    def handler(request):
        if request.url.path.endswith("/users"):
            assert dict(request.url.params) == {
                "idpAlias": "github",
                "idpUserId": "987",
                "max": "2",
                "briefRepresentation": "true",
            }
            return httpx.Response(200, json=users)
        assert request.url.path.endswith("/users/user-1/federated-identity")
        return httpx.Response(200, json=[link])

    auth = AuthInfo("https://directory.example", "realm", "test", "test")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        kc = KeycloakClient(auth, client=client)
        with patch.object(kc, "_headers", return_value={}):
            assert kc.github_link(987) == "user-1"
            users.append(user)
            assert kc.github_link(987) is None
            users.pop()
            link["userId"] = "654"
            assert kc.github_link(987) is None
            link["userId"] = "987"
            user["enabled"] = False
            assert kc.github_link(987) is None
