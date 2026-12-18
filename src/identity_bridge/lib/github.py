"""Verify one native credential against GitHub; never exchange it for platform access."""

import asyncio
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from identity_bridge.lib.identity import gateway_context
from identity_bridge.lib.keycloak import KeycloakClient, KeycloakUnavailableError
from identity_bridge.lib.permissions import is_valid_permission


class AttributionError(Exception):
    """Only these locally selected reasons are safe for the audit stream."""

    def __init__(self, status: int, reason: str, principal: str | None = None) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.principal = principal


class GithubPolicy(BaseModel):
    """One immutable policy and verification cache per installation."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)
    mode: Literal["linked", "provider"]
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    permissions: tuple[str, ...] = Field(min_length=2, max_length=256)
    eligible_accounts: tuple[str, ...] = Field(default=(), max_length=1024)
    ttl_seconds: int = Field(default=30, ge=1, le=30)

    @model_validator(mode="after")
    def check_grants(self) -> "GithubPolicy":
        if (
            "llm:invoke" not in self.permissions
            or len(set(self.permissions)) != len(self.permissions)
            or any(
                not is_valid_permission(p)
                or (p != "llm:invoke" and not p.startswith("model:remote/github/copilot/"))
                for p in self.permissions
            )
        ):
            raise ValueError("Invalid Copilot grant")
        if (
            bool(self.eligible_accounts) != (self.mode == "provider")
            or len(set(self.eligible_accounts)) != len(self.eligible_accounts)
            or any(not re.fullmatch(r"gh:v1:[0-9a-f]{64}", p) for p in self.eligible_accounts)
        ):
            raise ValueError("Invalid Copilot eligibility")
        return self


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


@dataclass(frozen=True, repr=False)
class VerifiedAccount:
    account: int
    deadline: float


class GithubVerifier:
    """Single event loop; coalesce misses without storing credentials or caching grants."""

    def __init__(self, ttl: int, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.ttl = ttl
        self.transport = transport
        self._key = secrets.token_bytes(32)
        self._cache: OrderedDict[bytes, VerifiedAccount] = OrderedDict()
        self._pending: dict[bytes, asyncio.Task[VerifiedAccount]] = {}
        self._waiters = 0

    async def verify(self, authorization: str) -> VerifiedAccount:
        key = hmac.digest(self._key, b"github-credential/v1\0" + authorization.encode(), "sha256")
        cached = self._cache.get(key)
        if cached is not None:
            if time.monotonic() < cached.deadline:
                self._cache.move_to_end(key)
                return cached
            del self._cache[key]
        task = self._pending.get(key)
        if self._waiters >= 16 or (task is None and len(self._pending) >= 8):
            raise AttributionError(503, "busy")
        if task is None:
            task = asyncio.create_task(self._lookup(key, authorization))
            self._pending[key] = task
            task.add_done_callback(_consume_failure)
        self._waiters += 1
        try:
            return await asyncio.shield(task)
        finally:
            self._waiters -= 1

    async def _lookup(self, key: bytes, authorization: str) -> VerifiedAccount:
        try:
            async with asyncio.timeout(2.0):
                account = await self._fetch(authorization)
            verified = VerifiedAccount(account, time.monotonic() + self.ttl)
            self._cache[key] = verified
            if len(self._cache) > 1024:
                self._cache.popitem(last=False)
            return verified
        except (TimeoutError, httpx.HTTPError, ValueError, RecursionError):
            raise AttributionError(503, "provider_unavailable") from None
        finally:
            self._pending.pop(key, None)

    async def _fetch(self, authorization: str) -> int:
        # A fresh client per miss also prevents cookie replay between accounts.
        async with httpx.AsyncClient(
            trust_env=False, timeout=1.5, follow_redirects=False, transport=self.transport
        ) as client:
            async with client.stream(
                "GET",
                "https://api.github.com/user",
                headers={
                    "User-Agent": "neurwerk-identity-bridge",
                    "Accept": "application/vnd.github+json",
                    "Accept-Encoding": "identity",
                    "Authorization": authorization,
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            ) as response:
                if response.status_code == 401:
                    raise AttributionError(401, "invalid_credential")
                if response.status_code == 429 or (
                    response.status_code == 403
                    and (
                        "retry-after" in response.headers
                        or response.headers.get("x-ratelimit-remaining") == "0"
                    )
                ):
                    raise AttributionError(503, "provider_rate_limit")
                if (
                    response.status_code != 200
                    or response.headers.get("content-encoding", "identity") != "identity"
                    or response.headers.get("content-type", "").split(";")[0].strip().lower()
                    != "application/json"
                ):
                    raise AttributionError(503, "provider_unavailable")
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > 65536:
                        raise ValueError
                    data.extend(chunk)
        account = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
        if (
            not isinstance(account, dict)
            or type(account.get("id")) is not int
            or account["id"] <= 0
        ):
            raise ValueError
        if account.get("type") != "User":
            raise AttributionError(403, "unsupported_account")
        return account["id"]


def _consume_failure(task: asyncio.Task[VerifiedAccount]) -> None:
    # A disconnected last waiter must not cause an unhandled-task traceback.
    if not task.cancelled():
        task.exception()


@dataclass(frozen=True)
class GithubDecision:
    principal: str
    pseudonym: str
    permissions: tuple[str, ...]
    mode: Literal["linked", "provider"]

    def header(self) -> str:
        return gateway_context(
            principal_id=self.principal,
            permissions=list(self.permissions),
            client_user_id=self.pseudonym,
            identity_mode=self.mode,
        )


def authorize(
    policy: GithubPolicy, account: int, secret: bytes, keycloak: KeycloakClient | None
) -> GithubDecision:
    """Recheck eligibility for every operation, independently of provider verification."""
    digest = hmac.digest(secret, b"account/v1\0github.com\0" + str(account).encode(), "sha256")
    pseudonym = "gh:v1:" + digest.hex()
    grants = set(policy.permissions)
    if policy.mode == "linked":
        if keycloak is None:
            raise AttributionError(503, "directory_unavailable")
        try:
            principal = keycloak.github_link(account)
            if principal is None:
                raise AttributionError(403, "link_required")
            entitlements = keycloak.get_principal_entitlements(principal)
        except KeycloakUnavailableError:
            keycloak.mark_unavailable()
            raise
        if entitlements is None:
            raise AttributionError(403, "account_disabled")
        grants.intersection_update(entitlements.permissions)
    else:
        if pseudonym not in policy.eligible_accounts:
            raise AttributionError(403, "ineligible")
        principal = pseudonym
    if "llm:invoke" not in grants or len(grants) < 2:
        raise AttributionError(403, "grant_denied", principal)
    return GithubDecision(principal, pseudonym, tuple(sorted(grants)), policy.mode)
