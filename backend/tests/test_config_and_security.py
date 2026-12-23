import uuid
from datetime import timedelta

import pytest
from pydantic import ValidationError

from app.core.security import (
    TokenExpired,
    TokenInvalid,
    create_token,
    decode_token,
    hash_password,
    verify_password,
)
from tests.conftest import ACCESS_SECRET, REFRESH_SECRET, make_settings


def test_production_refuses_the_placeholder_secrets():
    with pytest.raises(ValidationError, match="placeholder"):
        make_settings(app_env="production", jwt_secret="change-me-access-secret-at-least-32-bytes")
    with pytest.raises(ValidationError, match="placeholder"):
        make_settings(
            app_env="production", jwt_refresh_secret="change-me-refresh-secret-at-least-32-bytes"
        )


def test_production_refuses_identical_secrets():
    with pytest.raises(ValidationError, match="different"):
        make_settings(
            app_env="production", jwt_secret=ACCESS_SECRET, jwt_refresh_secret=ACCESS_SECRET
        )


def test_production_accepts_real_secrets_and_development_accepts_placeholders():
    assert make_settings(app_env="production").app_env == "production"
    placeholder = "change-me-access-secret-at-least-32-bytes"
    assert make_settings(app_env="development", jwt_secret=placeholder).jwt_secret == placeholder


def test_wildcard_cors_origin_is_refused():
    with pytest.raises(ValidationError, match="explicit origins"):
        make_settings(cors_origins="*")


def test_cors_origins_are_split_on_commas():
    s = make_settings(cors_origins="http://localhost:3000, https://app.example.com")
    assert s.cors_origins == ["http://localhost:3000", "https://app.example.com"]


def test_hash_is_salted_and_verifies():
    a, b = hash_password("secret-1"), hash_password("secret-1")
    assert a != b
    assert verify_password("secret-1", a)
    assert not verify_password("secret-2", a)


def test_verify_password_returns_false_for_more_than_72_bytes():
    assert verify_password("a" * 100, hash_password("a" * 72)) is False


def test_hash_password_refuses_more_than_72_bytes():
    with pytest.raises(ValueError):
        hash_password("a" * 73)


def test_decode_round_trip_and_expiry():
    uid = uuid.uuid4()
    token = create_token(uid, "access", ACCESS_SECRET, timedelta(minutes=1))
    assert decode_token(token, ACCESS_SECRET, "access") == uid
    expired = create_token(uid, "access", ACCESS_SECRET, timedelta(seconds=-1))
    with pytest.raises(TokenExpired):
        decode_token(expired, ACCESS_SECRET, "access")


def test_decode_rejects_the_wrong_secret_and_the_wrong_type():
    uid = uuid.uuid4()
    token = create_token(uid, "refresh", REFRESH_SECRET, timedelta(minutes=1))
    with pytest.raises(TokenInvalid):
        decode_token(token, ACCESS_SECRET, "refresh")
    with pytest.raises(TokenInvalid):
        decode_token(token, REFRESH_SECRET, "access")
