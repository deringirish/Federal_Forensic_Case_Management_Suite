import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.auth import hash_password, verify_password, create_access_token
import app.db as db_module


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_health_check(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_password_hashing_and_jwt():
    hashed = hash_password("forensic-secret")
    assert verify_password("forensic-secret", hashed)
    assert not verify_password("wrong-password", hashed)
    token = create_access_token({"user_id": 1, "email": "admin@forensics.gov", "role_id": 1})
    assert isinstance(token, str) and len(token) > 20


def test_unauthenticated_access_blocked(client):
    api_res = client.get("/api/cases")
    assert api_res.status_code == 401

    web_res = client.get("/dashboard", follow_redirects=False)
    assert web_res.status_code == 302
    assert web_res.headers["location"] == "/login"


def test_csrf_blocks_cross_site_cookie_mutation(client):
    token = create_access_token({"user_id": 1, "email": "admin@forensics.gov", "role_id": 1})
    res = client.post(
        "/cases",
        cookies={"fms_session": token},
        headers={"Origin": "https://evil.example", "Host": "testserver"},
        data={"title": "CSRF Test", "scene_address": "123 St"},
    )
    assert res.status_code == 403
    assert "CSRF" in res.json()["detail"]


def test_login_and_authenticated_pages(client):
    if db_module.is_standby_mode:
        pytest.skip("MySQL is in standby mode")

    bad = client.post("/login", data={"email": "admin@forensics.gov", "password": "wrong"})
    assert bad.status_code == 401

    good = client.post(
        "/login",
        data={"email": "admin@forensics.gov", "password": "admin123"},
        follow_redirects=False,
    )
    assert good.status_code == 303
    assert "fms_session" in good.cookies

    for path in ["/dashboard", "/cases", "/evidence", "/users", "/analytics", "/export/cases", "/export/evidence", "/export/audit"]:
        r = client.get(path, cookies=good.cookies)
        assert r.status_code == 200, f"Failed on {path}"


def test_non_admin_rbac_blocked(client):
    if db_module.is_standby_mode:
        pytest.skip("MySQL is in standby mode")

    inv_login = client.post(
        "/api/auth/login",
        json={"email": "investigator@forensics.gov", "password": "investigator123"},
    )
    assert inv_login.status_code == 200
    inv_token = inv_login.json()["token"]

    res = client.post(
        "/api/users",
        headers={"Authorization": f"Bearer {inv_token}"},
        json={"first_name": "Test", "last_name": "User", "email": "test@forensics.gov"},
    )
    assert res.status_code == 403

    ev_del = client.delete(
        "/evidence/1",
        cookies={"fms_session": inv_token},
        headers={"Origin": "http://testserver", "Host": "testserver"},
    )
    assert ev_del.status_code == 403
