from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import Optional
from datetime import datetime
from uuid import UUID


class LoginResponse(BaseModel):
    access_token: str
    token_type: str


class UserBase(BaseModel):
    full_name: str
    email: EmailStr


class UserCreate(UserBase):
    password: str

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if len(value) < 8:
            raise ValueError("Password must be at least 8 characters long")
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain at least one digit")
        if not any(char.isupper() for char in value):
            raise ValueError("Password must contain at least one uppercase letter")
        return value


class UserOut(UserBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None


class UserSignedUp(UserOut):
    message: str = (
        "User registered successfully! Please contact super-admin for activation"
    )

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserStore(UserBase):
    password: str
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    soft_deleted: Optional[bool] = None


class UserUpdateBase(BaseModel):
    full_name: Optional[str] = None
    email: Optional[EmailStr] = None

class UserUpdate(UserUpdateBase): ...

class FullUpdate(UserUpdateBase):
    password: Optional[str] = None
    generated_password: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    soft_deleted: Optional[bool] = None
