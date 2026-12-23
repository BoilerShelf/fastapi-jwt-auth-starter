import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.core.database import get_session
from app.models import User
from app.seed import seed_demo_user
from tests.conftest import DEMO_EMAIL, DEMO_PASSWORD, make_settings


async def test_seed_creates_the_demo_user_once(session_factory, settings, client):
    async with session_factory() as session:
        assert await seed_demo_user(session, settings) is True
    async with session_factory() as session:
        assert await seed_demo_user(session, settings) is False
        count = len((await session.scalars(select(User))).all())
    assert count == 1
    r = await client.post(
        "/api/v1/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASSWORD}
    )
    assert r.status_code == 200


async def test_seed_stores_the_email_in_lower_case(session_factory):
    settings = make_settings(demo_email="Demo@Example.com")
    async with session_factory() as session:
        await seed_demo_user(session, settings)
        email = await session.scalar(select(User.email))
    assert email == "demo@example.com"


async def test_users_table_has_the_spec_columns(session_factory):
    async with session_factory() as session:
        rows = await session.execute(
            text("SELECT column_name FROM information_schema.columns WHERE table_name = 'users'")
        )
    assert {r[0] for r in rows} == {"id", "email", "password_hash", "is_active", "created_at"}


async def test_database_rejects_a_duplicate_or_upper_case_email(make_user, session_factory):
    await make_user(email="a@example.com")
    with pytest.raises(IntegrityError):
        await make_user(email="a@example.com")
    with pytest.raises(IntegrityError):
        await make_user(email="B@example.com")


async def test_health_reports_the_database(client):
    r = await client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "database": "ok"}


async def test_health_returns_503_when_the_database_is_down(client, app):
    class Broken:
        async def execute(self, *_):
            raise ConnectionError("down")

    async def _broken():
        yield Broken()

    app.dependency_overrides[get_session] = _broken
    r = await client.get("/health")
    assert r.status_code == 503
    assert r.json() == {"status": "error", "database": "unreachable"}
