import secrets
from typing import Annotated

from classy_fastapi import Routable, post
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import SecretStr

from src.authorisation.authorisation_service import (
    AuthorisationRequest,
    AuthorisationResponse,
    AuthorisationService,
)


class AuthorisationController(Routable):
    """Tap checks from the register (contract: POST /authorisations)."""

    def __init__(
        self, authorisations: AuthorisationService, register_token: SecretStr
    ) -> None:
        """Inject the authorisation service and the register's bearer token."""
        super().__init__()
        self.authorisations = authorisations
        self.register_token = register_token

    # Reason: async for the same single-thread SQLite access as CardController
    @post(
        "/authorisations",
        status_code=status.HTTP_200_OK,
        response_model=AuthorisationResponse,
        summary="Check a tap",
        description="Verifies the Visa CVN 18 ARQC (9F26) of an issued card and returns the decision. Register token only.",
    )
    async def authorise(
        self,
        request: AuthorisationRequest,
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
    ) -> AuthorisationResponse:
        """Approve or decline one tap when the bearer token is the register's."""
        expected = self.register_token.get_secret_value()
        if not secrets.compare_digest(credentials.credentials, expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
        return self.authorisations.authorise(request)
