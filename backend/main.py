import logging

from fastapi import Depends, FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_session
from app.core.exceptions import register_exception_handlers
from app.routers import auth

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("app")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title="fastapi-jwt-auth-starter")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,  # needed for the refresh cookie; origins must be explicit
        # Listed explicitly: with credentials a browser does not let "*" cover Authorization.
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    register_exception_handlers(app)
    app.include_router(auth.router, prefix="/api/v1")

    @app.get("/health")
    async def health(
        response: Response, session: AsyncSession = Depends(get_session)
    ) -> dict[str, str]:
        try:
            await session.execute(text("SELECT 1"))
        except Exception:
            logger.exception("health check: database unreachable")
            response.status_code = 503
            return {"status": "error", "database": "unreachable"}
        return {"status": "ok", "database": "ok"}

    return app


app = create_app()
