import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable

import httpx
import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from alembic import command
from app.core.config import Settings, get_settings
from app.core.database import get_session
from app.core.security import hash_password
from app.models import User
from main import create_app

# Tests run against a real PostgreSQL (the kit's database). Locally: `docker compose up -d db`.
TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+asyncpg://postgres:postgres@localhost:5435/jwt_auth_test"
)
ACCESS_SECRET = "test-access-secret-of-at-least-32-bytes"
REFRESH_SECRET = "test-refresh-secret-of-at-least-32-bytes"
DEMO_EMAIL = "demo@example.com"
DEMO_PASSWORD = "demo-password-for-tests"


async def _create_database_if_missing() -> None:
    url = make_url(TEST_DATABASE_URL)
    admin = create_async_engine(
        url.set(database="postgres"), isolation_level="AUTOCOMMIT", poolclass=NullPool
    )
    async with admin.connect() as conn:
        exists = await conn.scalar(
            text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": url.database}
        )
        if not exists:
            await conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    await admin.dispose()


@pytest.fixture(scope="session", autouse=True)
def database() -> None:
    """Create the test database and run the real Alembic migration once."""
    asyncio.run(_create_database_if_missing())
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", TEST_DATABASE_URL)
    command.upgrade(config, "head")


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = dict(
        database_url=TEST_DATABASE_URL,
        jwt_secret=ACCESS_SECRET,
        jwt_refresh_secret=REFRESH_SECRET,
        demo_email=DEMO_EMAIL,
        demo_password=DEMO_PASSWORD,
    )
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
async def session_factory() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE users"))
    yield factory
    await engine.dispose()


@pytest.fixture
def app(settings: Settings, session_factory: async_sessionmaker[AsyncSession]):
    app = create_app(settings)

    async def _session() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_session] = _session
    return app


@pytest.fixture
async def client(app) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


UserFactory = Callable[..., Awaitable[User]]


@pytest.fixture
def make_user(session_factory: async_sessionmaker[AsyncSession]) -> UserFactory:
    async def _make(
        email: str = DEMO_EMAIL, password: str = DEMO_PASSWORD, active: bool = True
    ) -> User:
        async with session_factory() as session:
            user = User(
                id=uuid.uuid4(),
                email=email,
                password_hash=hash_password(password),
                is_active=active,
            )
            session.add(user)
            await session.commit()
            return user

    return _make


@pytest.fixture
async def demo_user(make_user: UserFactory) -> User:
    return await make_user()
