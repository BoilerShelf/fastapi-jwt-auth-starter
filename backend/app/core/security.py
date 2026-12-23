"""Password hashing and token encoding. No database, no HTTP."""

import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Literal

import bcrypt
import jwt

ALGORITHM = "HS256"
TokenType = Literal["access", "refresh"]
BCRYPT_MAX_BYTES = 72


class TokenExpired(Exception):
    """The token was valid once and its exp has passed."""


class TokenInvalid(Exception):
    """Malformed, wrong signature, wrong type or missing claims."""


def hash_password(password: str) -> str:
    raw = password.encode()
    if len(raw) > BCRYPT_MAX_BYTES:
        raise ValueError("password is longer than 72 bytes, which bcrypt cannot hash")
    return bcrypt.hashpw(raw, bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    raw = password.encode()
    if len(raw) > BCRYPT_MAX_BYTES:
        return False  # No stored hash can match, and bcrypt would raise.
    return bcrypt.checkpw(raw, password_hash.encode())


@lru_cache
def dummy_hash() -> str:
    """Checked when the email is unknown, so both failures take about the same time."""
    return hash_password("not-a-real-password")


def create_token(
    user_id: uuid.UUID, token_type: TokenType, secret: str, lifetime: timedelta
) -> str:
    now = datetime.now(UTC)
    claims: dict[str, object] = {
        "sub": str(user_id),
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + lifetime).timestamp()),
    }
    if token_type == "refresh":
        # Random id so two refresh tokens issued in the same second still differ.
        # There is no token store: this is not reuse detection.
        claims["jti"] = uuid.uuid4().hex
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def decode_token(token: str, secret: str, expected_type: TokenType) -> uuid.UUID:
    """Return the user id, or raise TokenExpired or TokenInvalid."""
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "iat", "sub", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpired from exc
    except jwt.PyJWTError as exc:
        raise TokenInvalid from exc
    if claims["type"] != expected_type:
        raise TokenInvalid
    try:
        return uuid.UUID(claims["sub"])
    except ValueError as exc:
        raise TokenInvalid from exc
