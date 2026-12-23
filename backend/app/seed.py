"""Create the demo user if it does not exist. Run: python -m app.seed"""

import asyncio
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_sessionmaker
from app.core.security import hash_password
from app.models import User

logger = logging.getLogger("seed")


async def seed_demo_user(session: AsyncSession, settings: Settings) -> bool:
    """Return True if the user was created, False if it was already there."""
    email = settings.demo_email.strip().lower()
    if await session.scalar(select(User).where(User.email == email)):
        return False
    session.add(User(email=email, password_hash=hash_password(settings.demo_password)))
    await session.commit()
    return True


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    settings = get_settings()
    async with get_sessionmaker()() as session:
        created = await seed_demo_user(session, settings)
    logger.info("demo user %s", "created" if created else "already exists")


if __name__ == "__main__":
    asyncio.run(main())
