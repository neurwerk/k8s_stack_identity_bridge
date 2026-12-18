"""The bounded gateway header is independent of the key management response body."""

import json
from typing import Literal

from fastapi import HTTPException


def gateway_context(
    *,
    principal_id: str,
    permissions: list[str],
    credential_id: str | None = None,
    credential_kind: Literal["personal", "managed"] | None = None,
    account_email: str | None = None,
    groups: list[str] | None = None,
    identity_mode: Literal["linked", "provider"] | None = None,
    client_user_id: str | None = None,
) -> str:
    """Project only a platform key or a separately authorized provider account."""
    github = identity_mode is not None
    invalid = HTTPException(status_code=503, detail="Authorization context unavailable")
    if not principal_id or principal_id.startswith("gh:") != (identity_mode == "provider"):
        raise invalid
    if github:
        if (
            credential_id is not None
            or credential_kind is not None
            or groups is not None
            or account_email is not None
            or not client_user_id
            or (identity_mode == "provider" and principal_id != client_user_id)
        ):
            raise invalid
    elif not credential_id or not credential_kind or client_user_id is not None:
        raise invalid
    context = json.dumps(
        {
            "contract_version": 2,
            "identity_source": "github-account" if github else "neurwerk-api-key",
            "identity_assurance": "provider-attributed" if github else "authenticated",
            "identity_mode": identity_mode,
            "client_user_id": client_user_id,
            "principal_id": principal_id,
            "account_email": account_email,
            "permissions": permissions,
            "groups": groups or [],
            "credential_id": credential_id,
            "credential_kind": credential_kind,
        },
        ensure_ascii=True,
        separators=(",", ":"),
    )
    if len(context) > 64 * 1024:
        raise invalid
    return context
