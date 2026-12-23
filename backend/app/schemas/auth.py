from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    # Plain strings, not EmailStr: an odd address must give the same 401 as a wrong password.
    email: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class MeResponse(BaseModel):
    id: str
    email: str


class LogoutResponse(BaseModel):
    status: str = "logged_out"
