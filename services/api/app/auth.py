import os
import uuid
from collections.abc import AsyncIterator

import jwt
from fastapi import Depends, Request
from fastapi_users import BaseUserManager, FastAPIUsers, UUIDIDMixin, exceptions
from fastapi_users.authentication import (
    AuthenticationBackend,
    BearerTransport,
    CookieTransport,
    JWTStrategy,
)
from fastapi_users.db import SQLAlchemyUserDatabase
from fastapi_users.exceptions import InvalidPasswordException
from fastapi_users.jwt import decode_jwt, generate_jwt
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings as app_config
from app.database import async_session_factory, get_db
from app.models.user import User
from app.security import derive_subkey_hex, validate_auth_secret

AUTH_SECRET: str = validate_auth_secret(os.environ.get("AUTH_SECRET", ""))
JWT_SECRET: str = derive_subkey_hex(AUTH_SECRET, b"unifi-dashboard:jwt-auth")
RESET_PASSWORD_SECRET: str = derive_subkey_hex(AUTH_SECRET, b"unifi-dashboard:reset-password")
VERIFICATION_SECRET: str = derive_subkey_hex(AUTH_SECRET, b"unifi-dashboard:verify")
TOKEN_LIFETIME: int = int(os.getenv("AUTH_TOKEN_LIFETIME_SECONDS", str(60 * 60 * 24)))
SESSION_COOKIE_NAME = "unifi_session"


async def get_user_db(
    session: AsyncSession = Depends(get_db),
) -> AsyncIterator[SQLAlchemyUserDatabase]:
    yield SQLAlchemyUserDatabase(session, User)


class UserManager(UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    reset_password_token_secret = RESET_PASSWORD_SECRET
    verification_token_secret = VERIFICATION_SECRET

    async def on_after_register(self, user: User, request: Request | None = None) -> None:
        count = await self.user_db.session.scalar(select(func.count()).select_from(User))
        if count == 1:
            user.is_superuser = True
            await self.user_db.session.commit()
            await self.user_db.session.refresh(user)

    async def validate_password(self, password: str, user: User | None = None) -> None:
        if len(password) < 12:
            raise InvalidPasswordException(reason="Password must be at least 12 characters")


async def get_user_manager(user_db=Depends(get_user_db)):
    yield UserManager(user_db)


class VersionedJWTStrategy(JWTStrategy[User, uuid.UUID]):
    async def write_token(self, user: User) -> str:
        data = {
            "sub": str(user.id),
            "aud": self.token_audience,
            "tv": int(getattr(user, "token_version", 0)),
        }
        return generate_jwt(
            data, self.encode_key, self.lifetime_seconds, algorithm=self.algorithm
        )

    async def read_token(
        self, token: str | None, user_manager: BaseUserManager[User, uuid.UUID]
    ) -> User | None:
        if token is None:
            return None
        try:
            data = decode_jwt(
                token, self.decode_key, self.token_audience, algorithms=[self.algorithm]
            )
            user_id = data.get("sub")
            token_version = data.get("tv")
            if user_id is None or not isinstance(token_version, int):
                return None
        except jwt.PyJWTError:
            return None

        try:
            parsed_id = user_manager.parse_id(user_id)
            user = await user_manager.get(parsed_id)
        except (exceptions.UserNotExists, exceptions.InvalidID):
            return None

        if int(getattr(user, "token_version", 0)) != token_version:
            return None
        return user

    async def destroy_token(self, token: str, user: User) -> None:
        del token
        async with async_session_factory() as session:
            await session.execute(
                update(User)
                .where(User.id == user.id)
                .values(token_version=User.token_version + 1)
            )
            await session.commit()


cookie_transport = CookieTransport(
    cookie_name=SESSION_COOKIE_NAME,
    cookie_max_age=TOKEN_LIFETIME,
    cookie_secure=app_config.auth_cookie_secure,
    cookie_httponly=True,
    cookie_samesite="strict",
)
bearer_transport = BearerTransport(tokenUrl="/api/v1/auth/bearer/login")


def get_jwt_strategy() -> VersionedJWTStrategy:
    return VersionedJWTStrategy(secret=JWT_SECRET, lifetime_seconds=TOKEN_LIFETIME)


cookie_backend = AuthenticationBackend(
    name="cookie",
    transport=cookie_transport,
    get_strategy=get_jwt_strategy,
)
bearer_backend = AuthenticationBackend(
    name="jwt",
    transport=bearer_transport,
    get_strategy=get_jwt_strategy,
)
# Keep auth_backend alias pointing at cookie_backend for primary browser auth.
auth_backend = cookie_backend

fastapi_users = FastAPIUsers[User, uuid.UUID](
    get_user_manager, [cookie_backend, bearer_backend]
)

current_active_user = fastapi_users.current_user(active=True)
current_superuser = fastapi_users.current_user(active=True, superuser=True)
