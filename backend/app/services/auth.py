"""The login, refresh and current-user logic. Knows nothing about HTTP."""

import asyncio
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.security import (
    TokenExpired,
    TokenInvalid,
    create_token,
    decode_token,
    dummy_hash,
    verify_password,
)
from app.models import User


async def authenticate(session: AsyncSession, email: str, password: str) -> User:
    """Same error for an unknown email, a wrong password and an inactive user."""
    user = await session.scalar(select(User).where(User.email == email.strip().lower()))
    # bcrypt is slow and blocking, so it runs in a thread.
    stored = user.password_hash if user else dummy_hash()
    matches = await asyncio.to_thread(verify_password, password, stored)
    if user is None or not matches or not user.is_active:
        raise AppError("INVALID_CREDENTIALS", "Email or password is incorrect.", 401)
    return user


def issue_access_token(user: User, settings: Settings) -> str:
    return create_token(
        user.id,
        "access",
        settings.jwt_secret,
        timedelta(minutes=settings.access_token_expire_minutes),
    )


def issue_refresh_token(user: User, settings: Settings) -> str:
    return create_token(
        user.id,
        "refresh",
        settings.jwt_refresh_secret,
        timedelta(days=settings.refresh_token_expire_days),
    )


async def user_from_refresh_token(
    session: AsyncSession, token: str | None, settings: Settings
) -> User:
    if not token:
        raise AppError("REFRESH_TOKEN_MISSING", "No refresh token was sent.", 401)
    try:
        user_id = decode_token(token, settings.jwt_refresh_secret, "refresh")
    except TokenExpired:
        raise AppError(
            "REFRESH_TOKEN_EXPIRED", "The refresh token has expired. Sign in again.", 401
        ) from None
    except TokenInvalid:
        raise AppError("INVALID_REFRESH_TOKEN", "The refresh token is not valid.", 401) from None
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError("INVALID_REFRESH_TOKEN", "The refresh token is not valid.", 401)
    return user


async def user_from_access_token(
    session: AsyncSession, token: str | None, settings: Settings
) -> User:
    if not token:
        raise AppError("NOT_AUTHENTICATED", "Sign in to use this route.", 401)
    try:
        user_id = decode_token(token, settings.jwt_secret, "access")
    except TokenExpired:
        raise AppError(
            "ACCESS_TOKEN_EXPIRED", "The access token has expired. Refresh it.", 401
        ) from None
    except TokenInvalid:
        raise AppError("NOT_AUTHENTICATED", "Sign in to use this route.", 401) from None
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError("NOT_AUTHENTICATED", "Sign in to use this route.", 401)
    return user
