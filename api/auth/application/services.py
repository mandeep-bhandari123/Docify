import asyncio
from datetime import datetime, timedelta, timezone

import jwt
import logging

from passlib.context import CryptContext
from jwt import PyJWTError

from api.shared.domain.exception import ConflictException, PasswordValidationException
from api.auth.domain.repositories import IUserRepository
from api.auth.domain.entities import UserCreate
from api.shared.config import setting


class AuthServices:
    def __init__(self, user_repo: IUserRepository):
        self.user_repo = user_repo
        self.pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
        self.logger = logging.getLogger(__name__)

    async def hash_password(self, plain_password: str) -> str:
        return await asyncio.to_thread(self.pwd_context.hash, plain_password)

    async def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        return await asyncio.to_thread(
            self.pwd_context.verify, plain_password, hashed_password
        )

    async def __create_token(self, data: dict, expires_delta: timedelta) -> str:
        to_encode = data.copy()
        expire = datetime.now(tz=timezone.utc) + expires_delta
        to_encode.update({"exp": expire})
        return jwt.encode(to_encode, setting.auth_secret, algorithm=setting.algorithm)

    async def create_access_token(self, data: dict) -> str:
        payload = data.copy()
        payload.update({"token_type": "access"})
        return await self.__create_token(
            payload, timedelta(minutes=setting.access_token_expiry_time)
        )

    async def create_refresh_token(self, data: dict) -> str:
        payload = data.copy()
        payload.update({"token_type": "refresh"})
        return await self.__create_token(
            payload, timedelta(days=setting.refresh_token_expiry_time)
        )

    async def verify_token(
        self, token: str, credentials_exception, *, token_type: str = "access"
    ) -> dict:
        try:
            payload = jwt.decode(
                token, setting.auth_secret, algorithms=[setting.algorithm]
            )
            if token_type == "refresh":
                if payload.get("token_type") != "refresh":
                    raise credentials_exception
            else:
                if payload.get("token_type") == "refresh":
                    raise credentials_exception

            username = payload.get("sub")
            if username is None:
                raise credentials_exception

            return payload
        except PyJWTError as e:
            self.logger.warning(f"JWT verification failed: {e}")
            raise credentials_exception


class UserService:
    def __init__(self, user_repo: IUserRepository):
        self.user_repo = user_repo

    async def validate_user(self, user: UserCreate):
        await self.__check_uniqueness(user)
        await self.__check_matching_password(user)

    async def __check_uniqueness(self, user: UserCreate):
        existing_user = await self.user_repo.get_user_by_email(user.email)
        if existing_user:
            raise ConflictException("User already exists!")

    async def __check_matching_password(self, user: UserCreate):
        if user.password != user.confirm_password:
            raise PasswordValidationException("Passwords do not match")
