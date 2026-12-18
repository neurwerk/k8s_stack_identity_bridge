"""Controller tests for managed machine-principal authorization decisions."""

import base64
import hashlib
import json
import time
import uuid
from collections.abc import Generator
from pathlib import Path

import prometheus_client
import pytest
from fastapi.testclient import TestClient

from identity_bridge.config.settings import AuthInfo, ManagedRegistration, Settings
from identity_bridge.controllers.api_keys import CurrentUser, get_current_user
from identity_bridge.lib.keycloak import PrincipalEntitlements
from identity_bridge.main import create_app

_GRANT = ["application:assistant:invoke", "llm:invoke", "provider:example:global-use"]


@pytest.fixture(autouse=True)
def clear_prometheus_registry() -> Generator[None, None, None]:
    collectors = list(prometheus_client.REGISTRY._collector_to_names)
    for collector in collectors:
        prometheus_client.REGISTRY.unregister(collector)
    yield


class FakeKeycloakClient:
    def close(self) -> None:
        pass

    def get_service_account_user_id(self, client_id: str) -> str | None:
        return "service-account" if client_id == "service-agentgateway" else None

    def get_principal_entitlements(self, principal_id: str) -> PrincipalEntitlements | None:
        if principal_id != "service-account":
            return None
        return PrincipalEntitlements(
            frozenset(_GRANT), frozenset(), account_email="service@example.com"
        )


class AvailableJWKSCache:
    """Minimal ready Keycloak state for managed-key controller tests."""

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def is_available(self) -> bool:
        return True


def write_grant(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "id": "service-primary",
                "name": "service-agentgateway",
                "principal": {"kind": "service_account", "client_id": "service-agentgateway"},
                "permissions": _GRANT,
            }
        ),
        encoding="utf-8",
    )


def test_usage_names_follow_gateway_identity_owner_and_current_descriptor(tmp_path, monkeypatch):
    grant = tmp_path / "grant.json"
    verifier = tmp_path / "verifier.sha256"
    write_grant(grant)
    digest = hashlib.sha256(b"managed-secret").hexdigest()
    verifier.write_text(digest)
    app = create_app(
        database_url="sqlite://",
        settings=Settings(
            managed_registrations=[
                ManagedRegistration(grant_file=str(grant), verifier_file=str(verifier)),
            ]
        ),
    )
    app.state.auth_info = AuthInfo("", "", "", "")
    app.state.kc_client = FakeKeycloakClient()
    app.state.keycloak_configured = True
    app.state.jwks_cache = AvailableJWKSCache()
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(
        "reviewer", frozenset({"langfuse-admin"})
    )
    with TestClient(app) as client:
        decision = client.get(
            "/validate/neurwerk",
            headers={
                "Authorization": "Bearer managed-secret",
            },
        )
        assert decision.status_code == 200
        context = json.loads(decision.headers["x-agentgateway-auth-context"])
        reference = {
            "id": context["credential_id"],
            "user_id": context["principal_id"],
            "kind": "managed",
        }
        raw_reference = {**reference, "id": decision.json()["credential"]["id"]}
        response = client.post(
            "/usage/key-metadata",
            json={
                "keys": [
                    reference,
                    {**reference, "user_id": "wrong-owner"},
                    raw_reference,
                ]
            },
        )
        assert response.status_code == 200
        assert response.json() == [{**reference, "name": "service-agentgateway"}]
        verifier.write_text("")
        assert client.post("/usage/key-metadata", json={"keys": [reference]}).json() == []
        verifier.write_text(digest)
        replacement = json.loads(grant.read_text())
        replacement["principal"]["client_id"] = "replacement-client"
        replacement["name"] = "replacement-key"
        grant.write_text(json.dumps(replacement))
        monkeypatch.setattr(
            app.state.kc_client, "get_service_account_user_id", lambda _: "replacement-owner"
        )
        monkeypatch.setattr(
            app.state.kc_client,
            "get_principal_entitlements",
            lambda _: PrincipalEntitlements(frozenset(_GRANT), frozenset()),
        )
        decision = client.get(
            "/validate/neurwerk",
            headers={
                "Authorization": "Bearer managed-secret",
            },
        )
        assert decision.status_code == 200
        context = json.loads(decision.headers["x-agentgateway-auth-context"])
        new_reference = {
            "id": context["credential_id"],
            "user_id": context["principal_id"],
            "kind": "managed",
        }
        assert new_reference["id"] != reference["id"]
        response = client.post(
            "/usage/key-metadata",
            json={
                "keys": [
                    reference,
                    {**reference, "user_id": "replacement-owner"},
                    {**new_reference, "user_id": reference["user_id"]},
                    new_reference,
                ]
            },
        )
        assert response.json() == [{**new_reference, "name": "replacement-key"}]


def test_websocket_proof_tracks_exact_managed_slot_during_overlap(tmp_path, monkeypatch):
    grant = tmp_path / "grant.json"
    write_grant(grant)
    old, new = tmp_path / "old", tmp_path / "new"
    old.write_text(hashlib.sha256(b"old").hexdigest())
    new.write_text("")
    app = create_app(
        database_url="sqlite://",
        settings=Settings(
            managed_registrations=[
                ManagedRegistration(grant_file=str(grant), verifier_file=str(path))
                for path in (old, new)
            ]
        ),
    )
    app.state.auth_info = AuthInfo("", "", "", "")
    app.state.kc_client = FakeKeycloakClient()
    app.state.keycloak_configured = True
    app.state.jwks_cache = AvailableJWKSCache()
    path = "/validate/websocket"
    with TestClient(app) as client:

        def admit(value):
            decision = client.get(
                "/validate/neurwerk",
                headers={"Authorization": f"Bearer {value}", "x-neurwerk-ws-check": "1"},
            )
            context = json.loads(decision.headers["x-agentgateway-auth-context"])
            return {
                "request_id": decision.headers["x-request-id"],
                "proof": decision.headers["x-neurwerk-ws-proof"],
                **{
                    k: context[k]
                    for k in ("credential_id", "credential_kind", "principal_id", "permissions")
                },
            }

        before = int(time.time())
        first = admit("old")
        expiry = int(first["proof"].partition(".")[0])
        assert before + 3600 <= expiry <= int(time.time()) + 3600
        new.write_text(old.read_text())
        assert client.post(path, json=first).status_code == 503
        new.write_text(hashlib.sha256(b"new").hexdigest())
        second = admit("new")
        assert first["credential_id"] == second["credential_id"]
        assert client.post(path, json=first).status_code == 204
        assert client.post(path, json=second).status_code == 204
        old.write_text("")
        assert client.post(path, json=first).status_code == 403
        assert client.post(path, json=second).status_code == 204
        monkeypatch.setattr(time, "time", lambda: int(second["proof"].partition(".")[0]))
        assert client.post(path, json=second).status_code == 403


def test_managed_key_uses_its_dedicated_machine_principal(tmp_path: Path) -> None:
    grant = tmp_path / "primary.json"
    verifier = tmp_path / "primary.sha256"
    write_grant(grant)
    verifier.write_text(hashlib.sha256(b"managed-secret").hexdigest(), encoding="utf-8")
    app = create_app(
        database_url="sqlite://",
        settings=Settings(
            managed_registrations=[
                ManagedRegistration(grant_file=str(grant), verifier_file=str(verifier))
            ],
        ),
    )
    app.state.auth_info = AuthInfo("", "", "", "")
    app.state.kc_client = FakeKeycloakClient()
    app.state.keycloak_configured = True
    app.state.jwks_cache = AvailableJWKSCache()
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get(
            "/validate/neurwerk",
            headers={
                "Authorization": "Bearer managed-secret",
                "x-account-email": "creator@example.com",
            },
        )
        repeated = client.post(
            "/validate/neurwerk", headers={"Authorization": "Bearer managed-secret"}
        )
        for method in ("GET", "POST", "DELETE"):
            for mode, header, value in (
                ("neurwerk", "Authorization", "Bearer managed-secret"),
                (
                    "proxy",
                    "Proxy-Authorization",
                    "Basic " + base64.b64encode(b"ignored:managed-secret").decode(),
                ),
            ):
                explicit = client.request(method, f"/validate/{mode}", headers={header: value})
                assert explicit.status_code == 200
                assert explicit.json() == response.json()
                assert (
                    explicit.headers["x-agentgateway-auth-context"]
                    == response.headers["x-agentgateway-auth-context"]
                )

    assert response.status_code == 200
    assert response.json() == {
        "contract_version": 1,
        "credential": {
            "id": "service-primary",
            "kind": "managed_api_key",
            "name": "service-agentgateway",
            "expires_at": None,
        },
        "principal": {"kind": "service_account", "id": "service-account"},
        "account_email": "service@example.com",
        "permissions": _GRANT,
        "groups": [],
    }
    expected_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            "keycloak-api-key-bridge/managed/service-agentgateway/service-primary",
        )
    )
    assert json.loads(response.headers["x-agentgateway-auth-context"]) == {
        "contract_version": 2,
        "identity_source": "neurwerk-api-key",
        "identity_assurance": "authenticated",
        "identity_mode": None,
        "client_user_id": None,
        "principal_id": response.json()["principal"]["id"],
        "account_email": "service@example.com",
        "permissions": response.json()["permissions"],
        "groups": [],
        "credential_id": expected_id,
        "credential_kind": "managed",
    }
    assert repeated.status_code == 200
    assert (
        repeated.headers["x-agentgateway-auth-context"]
        == response.headers["x-agentgateway-auth-context"]
    )
    assert "managed-secret" not in response.headers["x-agentgateway-auth-context"]


def test_invalid_managed_verifier_returns_generic_unavailable_error(tmp_path: Path) -> None:
    grant = tmp_path / "primary.json"
    verifier = tmp_path / "primary.sha256"
    write_grant(grant)
    verifier.write_text("invalid", encoding="utf-8")
    app = create_app(
        database_url="sqlite://",
        settings=Settings(
            managed_registrations=[
                ManagedRegistration(grant_file=str(grant), verifier_file=str(verifier))
            ],
        ),
    )
    app.state.auth_info = AuthInfo("", "", "", "")
    app.state.kc_client = FakeKeycloakClient()
    app.state.keycloak_configured = True
    app.state.jwks_cache = AvailableJWKSCache()
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get(
            "/validate/neurwerk", headers={"Authorization": "Bearer managed-secret"}
        )

    assert response.status_code == 503
    assert "x-agentgateway-auth-context" not in response.headers
    assert response.json() == {
        "detail": "Managed credential configuration unavailable",
        "error": {
            "message": "Managed credential configuration unavailable",
            "code": "authentication_unavailable",
            "request_id": response.headers["x-request-id"],
        },
    }
