"""Gateway-only HTTP and WebSocket identity decisions on a separate mTLS listener."""

import asyncio
import json
import logging
import re
import ssl
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from uvicorn.protocols.http.h11_impl import H11Protocol

from identity_bridge.config.settings import Settings, build_auth_info
from identity_bridge.lib.github import AttributionError, GithubPolicy, GithubVerifier, authorize
from identity_bridge.lib.keycloak import KeycloakClient, KeycloakUnavailableError
from identity_bridge.lib.websocket_proof import GithubSocket

logger = logging.getLogger(__name__)
_ROOT = Path("/var/run/identity-bridge")
_OPERATIONS = {"meta": "GET", "models": "GET", "inference": "POST", "websocket": "GET"}
_CONFLICTS = {
    "proxy-authorization",
    "authorization-neurwerk",
    "x-neurwerk-authorization",
    "x-neurwerk-credential-mode",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "x-agentgateway-auth-context",
    "x-neurwerk-ws-context",
    "x-neurwerk-ws-check",
}


class GatewayProtocol(H11Protocol):
    """The cluster issuer also signs unrelated clients. Require this workload's exact name."""

    def connection_made(self, transport: asyncio.Transport) -> None:
        super().connection_made(transport)
        cert = transport.get_extra_info("peercert") or {}
        if cert.get("subject") != ((("commonName", "infra-agentgateway-identity"),),):
            transport.abort()


def _header(request: Request, name: str, pattern: str) -> str:
    values = request.headers.getlist(name)
    if len(values) != 1 or not re.fullmatch(pattern, values[0], re.ASCII):
        raise AttributionError(
            401, "invalid_credential" if name == "authorization" else "invalid_scope"
        )
    return values[0]


def create_github_app(
    policy: GithubPolicy,
    secret: bytes,
    keycloak: KeycloakClient | None,
    *,
    verifier: GithubVerifier | None = None,
    socket_key: bytes | None = None,
) -> FastAPI:
    if len(secret) != 32 or (
        socket_key is not None and (len(socket_key) != 32 or secret == socket_key)
    ):
        raise ValueError("Invalid identity key configuration")
    provider = verifier or GithubVerifier(policy.ttl_seconds)
    capacity = asyncio.Semaphore(16)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if keycloak is not None:
                keycloak.close()

    app = FastAPI(
        openapi_url=None, docs_url=None, redoc_url=None, lifespan=lifespan, redirect_slashes=False
    )

    @app.get("/validate/github")
    @app.post("/validate/github")
    @app.post("/validate/websocket")
    async def validate(request: Request) -> Response:
        request_id = uuid4().hex
        operation = "unknown"
        outcome = "unavailable"
        revision = None
        principal = None
        try:
            request_id = _header(request, "x-request-id", r"[A-Za-z0-9_-]{1,64}")
            revision = _header(request, "x-neurwerk-policy-revision", r"[0-9a-f]{64}")
            attribution = _header(request, "x-neurwerk-attribution-revision", r"[0-9a-f]{64}")
            operation = _header(request, "x-neurwerk-operation", r"meta|models|inference|websocket")
            check = request.scope["path"] == "/validate/websocket"
            socket = operation == "websocket"
            if (
                attribution != policy.revision
                or (check and not socket)
                or (socket and socket_key is None)
                or request.method != ("POST" if check else _OPERATIONS[operation])
                or request.scope["query_string"]
                or _CONFLICTS.intersection(request.headers)
                or "transfer-encoding" in request.headers
                or request.headers.getlist("content-length") not in ([], ["0"])
                or ("x-neurwerk-ws-proof" in request.headers) != check
                or ("x-neurwerk-destination" in request.headers) != check
            ):
                raise AttributionError(403, "invalid_scope")
            credential = _header(request, "authorization", r"Bearer [A-Za-z0-9._~+/:;=-]{1,8185}")
            if capacity.locked():
                raise AttributionError(503, "busy")
            async with capacity:
                verified = await provider.verify(credential)
                decision = await asyncio.to_thread(
                    authorize, policy, verified.account, secret, keycloak
                )
            principal = decision.principal
            headers = {"x-request-id": request_id, "x-agentgateway-auth-context": decision.header()}
            if socket and socket_key is not None:
                scope = GithubSocket(
                    request_id,
                    revision,
                    _header(request, "x-neurwerk-binding", r"[A-Za-z0-9_.:-]{1,128}"),
                    _header(
                        request,
                        "x-neurwerk-authority",
                        r"api\.(?:business\.|individual\.)?githubcopilot\.com",
                    ),
                    decision,
                )
                if check:
                    proof = _header(request, "x-neurwerk-ws-proof", r"[.0-9a-z]{1,128}")
                    destination = _header(
                        request,
                        "x-neurwerk-destination",
                        r"remote/github/copilot/[a-zA-Z0-9_.-]{1,100}",
                    )
                    if not scope.matches(socket_key, credential, proof, destination):
                        raise AttributionError(403, "proof_denied")
                else:
                    headers["x-neurwerk-ws-proof"] = scope.issue(socket_key, credential)
            if time.monotonic() >= verified.deadline:
                raise AttributionError(503, "verification_expired", decision.principal)
            outcome = "allowed"
            return Response(status_code=200, headers=headers)
        except AttributionError as exc:
            outcome = exc.reason
            principal = exc.principal or principal
            return Response(status_code=exc.status, headers={"x-request-id": request_id})
        except KeycloakUnavailableError:
            outcome = "authorization_unavailable"
            return Response(status_code=503, headers={"x-request-id": request_id})
        except HTTPException:
            outcome = "invalid_projection"
            return Response(status_code=503, headers={"x-request-id": request_id})
        finally:
            logger.info(
                json.dumps(
                    {
                        "event": "identity_decision",
                        "request_id": request_id,
                        "identity_source": "github-account",
                        "identity_assurance": "provider-attributed",
                        "identity_mode": policy.mode,
                        "principal_id": principal,
                        "operation": operation,
                        "policy_revision": revision,
                        "outcome": outcome,
                        "dispatched": False,
                    },
                    separators=(",", ":"),
                )
            )

    return app


def run_github(settings: Settings) -> None:
    """Only this process receives the pseudonym key; it has no database credentials."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # Admin search URLs include an external account ID.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    policy = GithubPolicy.model_validate_json((_ROOT / "policy/policy.json").read_bytes())
    secret = bytes.fromhex((_ROOT / "account/key").read_text().strip())
    kc = None
    if policy.mode == "linked":
        if not settings.keycloak_url.startswith("https://"):
            raise ValueError("Linked accounts require a verified Keycloak HTTPS endpoint")
        kc = KeycloakClient(
            build_auth_info(settings),
            agentgateway_client_id=settings.agentgateway_client_id,
            client=httpx.Client(
                verify=ssl.create_default_context(cafile=str(_ROOT / "tls/ca.crt")),
                timeout=settings.keycloak_timeout_seconds,
                trust_env=False,
            ),
            entitlement_cache_ttl_seconds=min(30, settings.entitlement_cache_ttl_seconds),
            negative_cache_ttl_seconds=settings.negative_entitlement_cache_ttl_seconds,
        )
    uvicorn.run(
        create_github_app(policy, secret, kc),
        host=settings.host,
        port=8443,
        http=GatewayProtocol,
        ws="none",
        access_log=False,
        proxy_headers=False,
        limit_concurrency=64,
        ssl_cert_reqs=ssl.CERT_REQUIRED,
        ssl_ca_certs=_ROOT / "tls/ca.crt",
        ssl_certfile=_ROOT / "tls/tls.crt",
        ssl_keyfile=_ROOT / "tls/tls.key",
    )
