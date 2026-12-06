import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.api.auth import Role, principal_from_headers, resolve_role
from sentinel.api.settings import Settings


def prod_settings() -> Settings:
    return Settings(environment="production")


def test_resolve_role_highest_wins():
    assert resolve_role(["viewers", "operators"]) is Role.OPERATOR
    assert resolve_role(["viewers"]) is Role.VIEWER
    assert resolve_role(["unknown"]) is None
    assert resolve_role([]) is None


def test_missing_identity_is_401():
    with pytest.raises(HTTPException) as exc:
        principal_from_headers({}, prod_settings())
    assert exc.value.status_code == 401


def test_authenticated_without_group_is_403():
    with pytest.raises(HTTPException) as exc:
        principal_from_headers({"x-forwarded-user": "abc"}, prod_settings())
    assert exc.value.status_code == 403


def test_viewer_from_proxy_headers():
    p = principal_from_headers(
        {
            "x-forwarded-user": "sub-123",
            "x-forwarded-preferred-username": "professor",
            "x-forwarded-groups": "viewers",
        },
        prod_settings(),
    )
    assert p.username == "professor"
    assert p.role is Role.VIEWER
    assert not p.can_operate


def test_dev_identity_refused_in_production():
    with pytest.raises(ValueError):
        Settings(environment="production", dev_identity="me:operators")


def test_api_must_bind_loopback():
    with pytest.raises(ValueError):
        Settings(environment="development", bind_host="0.0.0.0")  # noqa: S104


def test_http_endpoints():
    client = TestClient(create_app(prod_settings()))
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/api/v1/me").status_code == 401
    r = client.get(
        "/api/v1/me",
        headers={"X-Forwarded-User": "s", "X-Forwarded-Groups": "operators"},
    )
    assert r.status_code == 200
    assert r.json()["role"] == "operator"
    assert "signed out" in client.get("/signed-out").text
