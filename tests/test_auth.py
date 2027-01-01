import time

from jose import jwt

import main
import users
from database import LoginLog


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


def test_every_login_is_recorded_without_the_password(api, rows):
    login(api, "bob")
    login(api, "bob", "wrong-secret")
    login(api, "nobody")
    records = rows(LoginLog)
    assert [(r.username, r.outcome) for r in records] == [("bob", "success"), ("bob", "failed"), ("nobody", "failed")]
    assert records[0].session_id and records[0].role == "employee"
    assert records[1].session_id is None
    assert not any("wrong-secret" in str(vars(r)) for r in records)


def test_password_guessing_is_stopped_and_recorded(api, rows):
    limit = main.login_limit_by_username.limit
    assert [login(api, "bob", f"guess{i}").status_code for i in range(limit)] == [401] * limit
    blocked = login(api, "bob")  # the right password does not help during the wait
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0
    assert rows(LoginLog)[-1].outcome == "rate_limited"
    assert login(api, "carol").status_code == 200


def test_trying_many_usernames_from_one_address_is_stopped(api, monkeypatch):
    monkeypatch.setattr(main.login_limit_by_address, "limit", 3)
    assert [login(api, f"user{i}").status_code for i in range(4)] == [401, 401, 401, 429]


def test_guessing_one_username_does_not_block_logins_from_the_same_address(api):
    for _ in range(main.login_limit_by_address.limit + 1):
        login(api, "bob", "guess")
    assert login(api, "carol").status_code == 200


def test_password_with_a_null_character_is_a_normal_failure(api, rows):
    assert login(api, "bob", "a\0b").status_code == 401
    assert rows(LoginLog)[-1].outcome == "failed"


def test_token_without_a_session_id_is_rejected(api):
    old = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) + 600},
                     main.config.SECRET_KEY, algorithm="HS256")
    assert api.get("/admin/security-alerts", headers=bearer(old)).status_code == 401


def test_invalid_input_is_refused_without_repeating_it(api):
    too_long = login(api, "bob", "my-secret" * 50)
    assert too_long.status_code == 422 and "my-secret" not in too_long.text
    broken = api.post("/login", content=rb'{"username": "x\ud800", "password": "x"}',
                      headers={"Content-Type": "application/json"})
    assert broken.status_code == 422
