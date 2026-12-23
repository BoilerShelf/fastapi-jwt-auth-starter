from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_session
from app.schemas.auth import LoginRequest, LogoutResponse, MeResponse, TokenResponse
from app.services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "refresh_token"
# The cookie is only sent to the auth routes, never to the rest of the API.
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=settings.refresh_token_expire_days * 24 * 3600,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def _token_response(user, response: Response, settings: Settings) -> TokenResponse:
    _set_refresh_cookie(response, auth_service.issue_refresh_token(user, settings), settings)
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(
        access_token=auth_service.issue_access_token(user, settings),
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    response: Response,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    user = await auth_service.authenticate(session, body.email, body.password)
    return _token_response(user, response, settings)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    user = await auth_service.user_from_refresh_token(
        session, request.cookies.get(REFRESH_COOKIE), settings
    )
    # Rotation: every refresh sets a new cookie and returns a new access token.
    return _token_response(user, response, settings)


@router.post("/logout", response_model=LogoutResponse)
async def logout(response: Response, settings: Settings = Depends(get_settings)) -> LogoutResponse:
    # Same path and flags as when the cookie was set, or the browser keeps it.
    response.delete_cookie(
        REFRESH_COOKIE,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return LogoutResponse()


@router.get("/me", response_model=MeResponse)
async def me(
    request: Request,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> MeResponse:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    bearer = token.strip() if scheme.lower() == "bearer" else None
    user = await auth_service.user_from_access_token(session, bearer, settings)
    return MeResponse(id=str(user.id), email=user.email)
