import time
import uuid

import jwt
from sqlalchemy import select

from app.core.security import create_token
from app.models import User
from tests.conftest import ACCESS_SECRET, DEMO_EMAIL, DEMO_PASSWORD, REFRESH_SECRET

LOGIN = "/api/v1/auth/login"
REFRESH = "/api/v1/auth/refresh"
LOGOUT = "/api/v1/auth/logout"
ME = "/api/v1/auth/me"
CREDS = {"email": DEMO_EMAIL, "password": DEMO_PASSWORD}


def refresh_cookie_header(response) -> str:
    headers = [h for h in response.headers.get_list("set-cookie") if h.startswith("refresh_token=")]
    assert len(headers) == 1
    return headers[0]


def cookie_value(header: str) -> str:
    return header.split(";", 1)[0].split("=", 1)[1]


def error_of(response) -> dict:
    return response.json()["error"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---- login ----


async def test_login_returns_access_token_and_sets_cookie(client, demo_user):
    r = await client.post(LOGIN, json=CREDS)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"access_token", "token_type", "expires_in"}
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900
    assert r.headers["cache-control"] == "no-store"

    header = refresh_cookie_header(r).lower()
    assert "httponly" in header
    assert "samesite=lax" in header
    assert "path=/api/v1/auth" in header
    assert "max-age=604800" in header
    assert "secure" not in header.replace("httponly", "")  # COOKIE_SECURE defaults to false


async def test_refresh_token_is_never_in_the_response_body(client, demo_user):
    r = await client.post(LOGIN, json=CREDS)
    assert cookie_value(refresh_cookie_header(r)) not in r.text


async def test_cookie_has_secure_flag_when_enabled(client, app, demo_user):
    from app.core.config import get_settings
    from tests.conftest import make_settings

    secure = make_settings(cookie_secure=True)
    app.dependency_overrides[get_settings] = lambda: secure
    r = await client.post(LOGIN, json=CREDS)
    assert "secure" in refresh_cookie_header(r).lower().replace("httponly", "")


async def test_access_token_claims(client, demo_user):
    r = await client.post(LOGIN, json=CREDS)
    claims = jwt.decode(r.json()["access_token"], ACCESS_SECRET, algorithms=["HS256"])
    assert set(claims) == {"sub", "exp", "iat", "type"}
    assert claims["type"] == "access"
    assert claims["exp"] - claims["iat"] == 900
    assert claims["sub"] == str(demo_user.id)


async def test_refresh_token_claims(client, demo_user):
    r = await client.post(LOGIN, json=CREDS)
    claims = jwt.decode(
        cookie_value(refresh_cookie_header(r)), REFRESH_SECRET, algorithms=["HS256"]
    )
    assert {"sub", "exp", "iat", "type"} <= set(claims)
    assert claims["type"] == "refresh"
    assert claims["exp"] - claims["iat"] == 7 * 24 * 3600


async def test_login_email_is_case_insensitive(client, demo_user):
    r = await client.post(LOGIN, json={"email": "  Demo@Example.COM ", "password": DEMO_PASSWORD})
    assert r.status_code == 200


async def test_wrong_password_and_unknown_email_look_the_same(client, demo_user):
    wrong = await client.post(LOGIN, json={"email": DEMO_EMAIL, "password": "nope"})
    unknown = await client.post(LOGIN, json={"email": "nobody@example.com", "password": "nope"})
    assert wrong.status_code == unknown.status_code == 401
    assert error_of(wrong) == error_of(unknown)
    assert error_of(wrong)["code"] == "INVALID_CREDENTIALS"
    assert "set-cookie" not in wrong.headers


async def test_password_longer_than_bcrypt_limit_is_a_normal_401(client, demo_user):
    r = await client.post(LOGIN, json={"email": DEMO_EMAIL, "password": "a" * 200})
    assert r.status_code == 401
    assert error_of(r)["code"] == "INVALID_CREDENTIALS"


async def test_login_validation_error_uses_the_error_shape(client):
    r = await client.post(LOGIN, json={"email": ""})
    assert r.status_code == 422
    assert error_of(r)["code"] == "VALIDATION_ERROR"


async def test_inactive_user_cannot_log_in(client, make_user):
    await make_user(active=False)
    r = await client.post(LOGIN, json=CREDS)
    assert r.status_code == 401
    assert error_of(r)["code"] == "INVALID_CREDENTIALS"


async def test_password_is_stored_as_a_bcrypt_hash(session_factory, demo_user):
    async with session_factory() as session:
        stored = await session.scalar(select(User.password_hash).where(User.email == DEMO_EMAIL))
    assert stored != DEMO_PASSWORD
    assert DEMO_PASSWORD not in stored
    assert stored.startswith("$2")


# ---- /me ----


async def test_me_with_a_valid_access_token(client, demo_user):
    token = (await client.post(LOGIN, json=CREDS)).json()["access_token"]
    r = await client.get(ME, headers=bearer(token))
    assert r.status_code == 200
    assert r.json() == {"id": str(demo_user.id), "email": DEMO_EMAIL}


async def test_me_without_a_token(client):
    r = await client.get(ME)
    assert r.status_code == 401
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_with_a_malformed_token(client):
    r = await client.get(ME, headers=bearer("not.a.jwt"))
    assert r.status_code == 401
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_with_another_scheme(client):
    r = await client.get(ME, headers={"Authorization": "Basic abc"})
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_with_an_expired_token(client, demo_user):
    from datetime import timedelta

    token = create_token(demo_user.id, "access", ACCESS_SECRET, timedelta(seconds=-5))
    r = await client.get(ME, headers=bearer(token))
    assert r.status_code == 401
    assert error_of(r)["code"] == "ACCESS_TOKEN_EXPIRED"


async def test_me_rejects_a_refresh_token(client, demo_user):
    login = await client.post(LOGIN, json=CREDS)
    refresh_token = cookie_value(refresh_cookie_header(login))
    r = await client.get(ME, headers=bearer(refresh_token))
    assert r.status_code == 401
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_rejects_a_token_with_the_wrong_type_claim(client, demo_user):
    from datetime import timedelta

    # Signed with the right secret but marked as a refresh token: the type claim rejects it.
    token = create_token(demo_user.id, "refresh", ACCESS_SECRET, timedelta(minutes=5))
    r = await client.get(ME, headers=bearer(token))
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_rejects_a_token_signed_with_another_key(client, demo_user):
    forged = jwt.encode(
        {
            "sub": str(demo_user.id),
            "type": "access",
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
        },
        "some-other-key-that-is-32-bytes-long!!",
        algorithm="HS256",
    )
    r = await client.get(ME, headers=bearer(forged))
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_rejects_an_unsigned_token(client, demo_user):
    unsigned = jwt.encode(
        {
            "sub": str(demo_user.id),
            "type": "access",
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
        },
        None,
        algorithm="none",
    )
    r = await client.get(ME, headers=bearer(unsigned))
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


async def test_me_for_a_deactivated_user(client, make_user, session_factory):
    user = await make_user()
    token = (await client.post(LOGIN, json=CREDS)).json()["access_token"]
    async with session_factory() as session:
        (await session.get(User, user.id)).is_active = False
        await session.commit()
    r = await client.get(ME, headers=bearer(token))
    assert error_of(r)["code"] == "NOT_AUTHENTICATED"


# ---- refresh and rotation ----


async def test_refresh_returns_a_new_access_token_and_a_new_cookie(client, demo_user):
    login = await client.post(LOGIN, json=CREDS)
    old_cookie = cookie_value(refresh_cookie_header(login))

    r = await client.post(REFRESH)  # the client's cookie jar sends the cookie
    assert r.status_code == 200
    assert r.json()["token_type"] == "bearer"
    assert r.json()["expires_in"] == 900
    new_cookie_header = refresh_cookie_header(r)
    assert cookie_value(new_cookie_header) != old_cookie
    lowered = new_cookie_header.lower()
    assert "httponly" in lowered and "samesite=lax" in lowered and "path=/api/v1/auth" in lowered
    # The new access token works.
    me = await client.get(ME, headers=bearer(r.json()["access_token"]))
    assert me.status_code == 200


async def test_every_refresh_rotates_the_cookie_even_within_one_second(client, demo_user):
    await client.post(LOGIN, json=CREDS)
    seen = {client.cookies.get("refresh_token", path="/api/v1/auth")}
    for _ in range(4):
        r = await client.post(REFRESH)
        assert r.status_code == 200
        seen.add(cookie_value(refresh_cookie_header(r)))
    assert len(seen) == 5


async def test_the_cookie_jar_follows_the_rotation(client, demo_user):
    await client.post(LOGIN, json=CREDS)
    first = client.cookies.get("refresh_token", path="/api/v1/auth")
    await client.post(REFRESH)
    second = client.cookies.get("refresh_token", path="/api/v1/auth")
    assert first and second and first != second


async def test_refresh_without_a_cookie(client):
    r = await client.post(REFRESH)
    assert r.status_code == 401
    assert error_of(r)["code"] == "REFRESH_TOKEN_MISSING"


async def test_refresh_with_an_expired_cookie(client, demo_user):
    from datetime import timedelta

    token = create_token(demo_user.id, "refresh", REFRESH_SECRET, timedelta(seconds=-5))
    r = await client.post(REFRESH, headers={"Cookie": f"refresh_token={token}"})
    assert r.status_code == 401
    assert error_of(r)["code"] == "REFRESH_TOKEN_EXPIRED"


async def test_refresh_with_an_access_token_in_the_cookie(client, demo_user):
    token = (await client.post(LOGIN, json=CREDS)).json()["access_token"]
    client.cookies.clear()
    r = await client.post(REFRESH, headers={"Cookie": f"refresh_token={token}"})
    assert r.status_code == 401
    assert error_of(r)["code"] == "INVALID_REFRESH_TOKEN"


async def test_refresh_rejects_a_wrong_type_claim_with_the_right_secret(client, demo_user):
    from datetime import timedelta

    token = create_token(demo_user.id, "access", REFRESH_SECRET, timedelta(minutes=5))
    r = await client.post(REFRESH, headers={"Cookie": f"refresh_token={token}"})
    assert error_of(r)["code"] == "INVALID_REFRESH_TOKEN"


async def test_refresh_with_garbage_in_the_cookie(client):
    r = await client.post(REFRESH, headers={"Cookie": "refresh_token=garbage"})
    assert error_of(r)["code"] == "INVALID_REFRESH_TOKEN"


async def test_refresh_for_a_user_that_no_longer_exists(client):
    from datetime import timedelta

    token = create_token(uuid.uuid4(), "refresh", REFRESH_SECRET, timedelta(minutes=5))
    r = await client.post(REFRESH, headers={"Cookie": f"refresh_token={token}"})
    assert error_of(r)["code"] == "INVALID_REFRESH_TOKEN"


async def test_inactive_user_cannot_refresh(client, make_user, session_factory):
    user = await make_user()
    await client.post(LOGIN, json=CREDS)
    async with session_factory() as session:
        (await session.get(User, user.id)).is_active = False
        await session.commit()
    r = await client.post(REFRESH)
    assert r.status_code == 401
    assert error_of(r)["code"] == "INVALID_REFRESH_TOKEN"


# ---- logout ----


async def test_logout_clears_the_cookie_with_the_same_path_and_flags(client, demo_user):
    await client.post(LOGIN, json=CREDS)
    r = await client.post(LOGOUT)
    assert r.status_code == 200
    assert r.json() == {"status": "logged_out"}
    header = refresh_cookie_header(r).lower()
    assert cookie_value(header) in ("", '""')
    assert "max-age=0" in header
    assert "path=/api/v1/auth" in header
    assert "httponly" in header and "samesite=lax" in header


async def test_refresh_after_logout_is_rejected(client, demo_user):
    await client.post(LOGIN, json=CREDS)
    await client.post(LOGOUT)
    assert client.cookies.get("refresh_token", path="/api/v1/auth") is None
    r = await client.post(REFRESH)
    assert r.status_code == 401
    assert error_of(r)["code"] == "REFRESH_TOKEN_MISSING"


async def test_logout_without_a_session_still_succeeds(client):
    r = await client.post(LOGOUT)
    assert r.status_code == 200


# ---- CORS ----


async def test_cors_allows_credentials_for_the_configured_origin(client):
    origin = "http://localhost:3000"
    r = await client.options(
        REFRESH,
        headers={"Origin": origin, "Access-Control-Request-Method": "POST"},
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == origin
    assert r.headers["access-control-allow-credentials"] == "true"


async def test_cors_does_not_allow_other_origins(client):
    r = await client.options(
        REFRESH,
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in r.headers


async def test_actual_response_carries_the_credentials_header(client, demo_user):
    r = await client.post(LOGIN, json=CREDS, headers={"Origin": "http://localhost:3000"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert r.headers["access-control-allow-credentials"] == "true"


async def test_preflight_allows_the_authorization_header(client):
    r = await client.options(
        ME,
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert r.status_code == 200
    allowed = {h.strip().lower() for h in r.headers["access-control-allow-headers"].split(",")}
    assert {"authorization", "content-type"} <= allowed


async def test_an_old_refresh_cookie_still_works_because_there_is_no_reuse_detection(
    client, demo_user
):
    # Documented limit, not a feature: the kit has no token store, so rotation does not invalidate
    # the previous value. The README says so ("no reuse detection").
    login = await client.post(LOGIN, json=CREDS)
    old = cookie_value(refresh_cookie_header(login))
    await client.post(REFRESH)  # rotates; the jar now holds a newer value
    client.cookies.clear()
    r = await client.post(REFRESH, headers={"Cookie": f"refresh_token={old}"})
    assert r.status_code == 200
