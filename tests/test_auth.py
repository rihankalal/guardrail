import time

from jose import jwt

import users


def login(api, username, password="password123"):
    return api.post("/login", json={"username": username, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_wrong_password_and_unknown_user_are_rejected(api):
    assert login(api, "carol", "wrong").status_code == 401
    assert login(api, "nobody").status_code == 401


def test_query_needs_a_valid_token(api):
    body = {"question": "hello"}
    assert api.post("/query", json=body).status_code == 422
    assert api.post("/query", json=body, headers=bearer("junk")).status_code == 401


def test_token_signed_with_the_old_public_secret_is_rejected(api):
    # The first version had this secret hardcoded in a public repository
    forged = jwt.encode(
        {"sub": "admin", "role": "admin", "exp": int(time.time()) + 600},
        "solo-dev-secret-change-this-later", algorithm="HS256",
    )
    assert api.get("/admin/security-alerts", headers=bearer(forged)).status_code == 401


def test_role_change_applies_to_tokens_already_issued(api, monkeypatch):
    token = login(api, "admin").json()["access_token"]
    assert api.get("/admin/security-alerts", headers=bearer(token)).status_code == 200
    monkeypatch.setitem(users.FAKE_USERS["admin"], "role", "intern")
    assert api.get("/admin/security-alerts", headers=bearer(token)).status_code == 403


def test_only_admin_sees_alerts(api):
    for username in ("carol", "bob", "dave"):
        token = login(api, username).json()["access_token"]
        assert api.get("/admin/security-alerts", headers=bearer(token)).status_code == 403
