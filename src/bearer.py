import secrets

from fastapi import HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import SecretStr


def require_token(credentials: HTTPAuthorizationCredentials, token: SecretStr) -> None:
    """401 unless the bearer token is `token`, compared in constant time."""
    if not secrets.compare_digest(credentials.credentials, token.get_secret_value()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
