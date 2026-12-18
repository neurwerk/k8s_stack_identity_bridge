"""Short-lived proof of an already authenticated gateway decision."""

import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from identity_bridge.lib.github import GithubDecision
from identity_bridge.lib.permissions import is_valid_permission


def sign(
    verifier: bytes,
    request_id: str,
    principal_id: str,
    credential_kind: str,
    credential_id: str,
    permissions: list[str],
    expiry: int,
) -> str:
    claims = [request_id, principal_id, credential_kind, credential_id, sorted(permissions), expiry]
    message = b"neurwerk/ws-check/v1\0" + json.dumps(claims, separators=(",", ":")).encode()
    return f"{expiry}.{hmac.digest(verifier, message, 'sha256').hex()}"


class WebSocketCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    request_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    principal_id: str = Field(min_length=1, max_length=255)
    credential_kind: Literal["personal", "managed"]
    credential_id: str = Field(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    permissions: list[str] = Field(min_length=1)
    proof: str = Field(pattern=r"^[1-9][0-9]{0,10}\.[0-9a-f]{64}$", repr=False)

    @field_validator("permissions")
    @classmethod
    def validate_permissions(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values) or not all(map(is_valid_permission, values)):
            raise ValueError("Invalid permissions")
        return sorted(values)

    @property
    def expiry(self) -> int:
        return int(self.proof.partition(".")[0])

    def matches(self, verifier: str) -> bool:
        expected = sign(
            bytes.fromhex(verifier),
            self.request_id,
            self.principal_id,
            self.credential_kind,
            self.credential_id,
            self.permissions,
            self.expiry,
        )
        return hmac.compare_digest(self.proof, expected)


@dataclass(frozen=True)
class GithubSocket:
    """Reconstruct signed claims from the fresh decision, never from readable proof data."""

    request_id: str
    revision: str
    binding: str
    authority: str
    decision: GithubDecision

    def _mac(self, key: bytes, credential: str, issued: int, expiry: int) -> str:
        fingerprint = hmac.digest(key, b"ws-credential/v2\0" + credential.encode(), "sha256")
        claims = [
            "identity-bridge",
            "agentgateway-extproc",
            "github-account",
            "provider-attributed",
            self.decision.mode,
            self.decision.principal,
            self.decision.pseudonym,
            fingerprint.hex(),
            "github-copilot",
            "github-copilot-responses-v1",
            "forward_proxy",
            "override",
            self.binding,
            self.authority,
            self.revision,
            self.request_id,
            self.decision.permissions,
            issued,
            expiry,
        ]
        message = b"neurwerk/ws-github/v2\0" + json.dumps(claims, separators=(",", ":")).encode()
        return hmac.digest(key, message, "sha256").hex()

    def issue(self, key: bytes, credential: str) -> str:
        issued = int(time.time())
        expiry = issued + 300
        return f"gh2.{issued}.{expiry}.{self._mac(key, credential, issued, expiry)}"

    def matches(self, key: bytes, credential: str, proof: str, destination: str) -> bool:
        match = re.fullmatch(r"gh2\.([1-9]\d{0,10})\.([1-9]\d{0,10})\.([a-f0-9]{64})", proof)
        if not match or f"model:{destination}:invoke" not in self.decision.permissions:
            return False
        issued, expiry = int(match[1]), int(match[2])
        return issued <= time.time() < expiry == issued + 300 and hmac.compare_digest(
            match[3], self._mac(key, credential, issued, expiry)
        )
