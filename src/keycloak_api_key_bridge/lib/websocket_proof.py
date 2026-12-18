"""Short-lived proof of an already authenticated gateway decision."""

import hmac
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from keycloak_api_key_bridge.lib.permissions import is_valid_permission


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
