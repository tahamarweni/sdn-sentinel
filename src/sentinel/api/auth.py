"""Identity and role-based access control.

Authentication is performed upstream by oauth2-proxy (Amazon Cognito OIDC).
oauth2-proxy strips any client-supplied identity headers and injects verified
ones; the API only listens on 127.0.0.1, so these headers can only come from
the proxy. This module turns them into a typed principal and enforces roles.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from sentinel.api.settings import Settings, get_settings

HEADER_USER = "x-forwarded-preferred-username"
HEADER_SUBJECT = "x-forwarded-user"
HEADER_EMAIL = "x-forwarded-email"
HEADER_GROUPS = "x-forwarded-groups"


class Role(StrEnum):
    """Platform roles, mapped from Cognito groups. Order = privilege."""

    VIEWER = "viewer"
    OPERATOR = "operator"


GROUP_TO_ROLE: dict[str, Role] = {
    "operators": Role.OPERATOR,
    "viewers": Role.VIEWER,
}


class Principal(BaseModel):
    """An authenticated user of the SOC platform."""

    username: str
    subject: str
    email: str | None = None
    groups: list[str] = Field(default_factory=list)
    role: Role

    @property
    def can_operate(self) -> bool:
        return self.role is Role.OPERATOR


def resolve_role(groups: list[str]) -> Role | None:
    """Highest role granted by the user's groups; None if no known group."""
    roles = {GROUP_TO_ROLE[g] for g in groups if g in GROUP_TO_ROLE}
    if Role.OPERATOR in roles:
        return Role.OPERATOR
    if Role.VIEWER in roles:
        return Role.VIEWER
    return None


def principal_from_headers(headers: dict[str, str], settings: Settings) -> Principal:
    """Build the principal from proxy headers (or the local dev identity)."""
    if settings.dev_identity:
        username, _, group = settings.dev_identity.partition(":")
        groups = [group or "operators"]
        role = resolve_role(groups) or Role.VIEWER
        return Principal(username=username, subject=f"dev:{username}", groups=groups, role=role)

    subject = headers.get(HEADER_SUBJECT)
    if not subject:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    username = headers.get(HEADER_USER) or subject
    groups = [g.strip() for g in headers.get(HEADER_GROUPS, "").split(",") if g.strip()]
    role = resolve_role(groups)
    if role is None:
        # Authenticated but not provisioned for this platform: least privilege = no access.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No role assigned to this account")
    return Principal(
        username=username,
        subject=subject,
        email=headers.get(HEADER_EMAIL),
        groups=groups,
        role=role,
    )


def current_principal(
    request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> Principal:
    headers = {k.lower(): v for k, v in request.headers.items()}
    return principal_from_headers(headers, settings)


def require_operator(principal: Annotated[Principal, Depends(current_principal)]) -> Principal:
    if not principal.can_operate:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Operator role required")
    return principal


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]
OperatorPrincipal = Annotated[Principal, Depends(require_operator)]
