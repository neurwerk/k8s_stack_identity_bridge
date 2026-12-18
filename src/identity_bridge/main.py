"""FastAPI application entry point for the Identity Bridge service."""

import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import version as get_version

import uvicorn
from fastapi import FastAPI
from prometheus_fastapi_instrumentator import Instrumentator

from identity_bridge.config.database import create_engine_and_session_factory
from identity_bridge.config.settings import Settings, build_auth_info
from identity_bridge.controllers.api_keys import router as api_keys_router
from identity_bridge.controllers.health import router as health_router
from identity_bridge.lib.jwks import JWKSCache
from identity_bridge.lib.keycloak import KeycloakClient
from identity_bridge.lib.managed_api_keys import ManagedApiKeyValidator

logger = logging.getLogger(__name__)


def create_app(database_url: str | None = None, settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application.

    *database_url* is an explicit in-memory SQLite override for tests only.
    """
    settings = settings or Settings()
    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        jwks_cache = getattr(_app.state, "jwks_cache", None)
        if jwks_cache is not None:
            jwks_cache.start()
        try:
            yield
        finally:
            if jwks_cache is not None:
                jwks_cache.stop()
            engine = getattr(_app.state, "db_engine", None)
            if engine is not None:
                engine.dispose()
                logger.info("Database engine disposed")
            kc_client = getattr(_app.state, "kc_client", None)
            if kc_client is not None:
                kc_client.close()
                logger.info("Keycloak HTTP client closed")

    app = FastAPI(
        title="Identity Bridge",
        version=get_version("identity-bridge"),
        docs_url=None,
        redoc_url=None,
        lifespan=_lifespan,
    )

    if database_url is not None:
        if database_url != "sqlite://":
            raise ValueError("Only in-memory SQLite is supported as a test override")
        app.state.db_engine, app.state.db_factory = create_engine_and_session_factory(
            database_url, allow_sqlite_for_tests=True
        )
    else:
        app.state.db_engine, app.state.db_factory = create_engine_and_session_factory(
            settings.postgres_url()
        )
    app.state.auth_info = build_auth_info(settings)
    app.state.max_keys_per_user = settings.max_keys_per_user
    app.state.managed_api_keys = ManagedApiKeyValidator(settings.managed_registrations)
    app.state.gateway_caller_oidc_clients_by_binding = {
        binding_id: frozenset(clients)
        for binding_id, clients in settings.gateway_caller_oidc_clients_by_binding.items()
    }
    app.state.agentgateway_client_id = settings.agentgateway_client_id

    # ── Singleton KeycloakClient ──────────────────────────────────────────
    # Created once at startup so the admin token (client_credentials) is cached
    # for the pod lifetime. Without this, every /validate call acquires a fresh
    # token (~170 ms) and user lookup (~170 ms), totalling ~340 ms which exceeds
    # the AgentGateway extAuthz 200 ms timeout.
    app.state.keycloak_configured = all(
        (
            app.state.auth_info.server_url,
            app.state.auth_info.realm,
            app.state.auth_info.issuer,
            app.state.auth_info.client_id,
            app.state.auth_info.client_secret,
        )
    )
    if not app.state.keycloak_configured:
        logger.error("Keycloak configuration is incomplete; bridge is unavailable")
    app.state.kc_client = (
        KeycloakClient(
            app.state.auth_info,
            agentgateway_client_id=settings.agentgateway_client_id,
            timeout_seconds=settings.keycloak_timeout_seconds,
            entitlement_cache_ttl_seconds=settings.entitlement_cache_ttl_seconds,
            negative_cache_ttl_seconds=settings.negative_entitlement_cache_ttl_seconds,
        )
        if app.state.keycloak_configured
        else None
    )

    # ── JWKS cache ─────────────────────────────────────────────────────────
    app.state.jwks_cache = (
        JWKSCache(
            app.state.kc_client,
            refresh_interval_seconds=settings.jwks_refresh_interval_seconds,
            retry_interval_seconds=settings.jwks_retry_interval_seconds,
        )
        if app.state.kc_client is not None
        else None
    )

    app.include_router(health_router)
    app.include_router(api_keys_router)

    # ── Prometheus metrics ─────────────────────────────────────────────────
    # Register after routers so the /metrics endpoint is added to the final
    # route table.
    Instrumentator(
        should_group_status_codes=False,
        should_ignore_untemplated=True,
        should_respect_env_var=False,
        should_instrument_requests_inprogress=True,
        excluded_handlers=["/health", "/metrics"],
        inprogress_name="http_requests_inprogress",
        inprogress_labels=True,
    ).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)

    return app


def main() -> None:
    """CLI entry point — start the server with uvicorn."""
    settings = Settings()
    if sys.argv[1:] == ["github"]:
        from identity_bridge.controllers.github import run_github

        run_github(settings)
        return
    if sys.argv[1:]:
        raise SystemExit("usage: identity-bridge [github]")
    uvicorn.run(
        "identity_bridge.main:create_app",
        host=settings.host,
        port=settings.port,
        factory=True,
        log_level=settings.log_level,
    )
