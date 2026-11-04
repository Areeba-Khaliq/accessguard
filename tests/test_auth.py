from app.db import open_app
from tests.conftest import TEST_PASSWORD, csrf_from, login


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["db_ok"] is True


def test_unauthenticated_redirects_to_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_login_logout(client):
    login(client, "admin")
    r = client.get("/")
    assert r.status_code == 200 and "Security Admin" in r.text
    token = csrf_from(r.text)
    client.post("/logout", data={"csrf_token": token})
    assert client.get("/", follow_redirects=False).status_code == 303


def test_wrong_password(client):
    token = csrf_from(client.get("/login").text)
    r = client.post("/login", data={"username": "admin", "password": "nope", "csrf_token": token})
    assert r.status_code == 401 and "Wrong username or password" in r.text


def test_csrf_required(client):
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": TEST_PASSWORD, "csrf_token": "forged"})
    assert r.status_code == 403
    rows = open_app().execute("SELECT action, details_json FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert rows["action"] == "forbidden_attempt" and "CSRF" in rows["details_json"]


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"]
    cookie = r.headers.get("set-cookie", "")
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()


def test_login_rate_limited(client):
    token = csrf_from(client.get("/login").text)
    codes = [client.post("/login", data={"username": "x", "password": "y", "csrf_token": token}).status_code
             for _ in range(12)]
    assert 429 in codes


def test_open_redirect_blocked(client):
    token = csrf_from(client.get("/login").text)
    r = client.post("/login", data={"username": "admin", "password": TEST_PASSWORD, "csrf_token": token,
                                    "next": "//evil.example"}, follow_redirects=False)
    assert r.headers["location"] == "/"
