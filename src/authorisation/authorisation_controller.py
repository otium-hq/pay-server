from datetime import UTC, datetime
from typing import Annotated

from classy_fastapi import Routable, post
from fastapi import Depends, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import SecretStr

from src.authorisation.authorisation_models import (
    AuthorisationRequest,
    AuthorisationResponse,
)
from src.authorisation.authorisation_service import AuthorisationService
from src.bearer import require_token


class AuthorisationController(Routable):
    """Tap checks from the register (contract 2: POST /authorisations)."""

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
        description="Verifies the otium-hmac cryptogram (9F26) of the ATC's single-use key, then revocation, "
        "currency and limits. Register token only.",
    )
    async def authorise(
        self,
        request: AuthorisationRequest,
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
    ) -> AuthorisationResponse:
        """Approve or decline one tap when the bearer token is the register's."""
        require_token(credentials, self.register_token)
        return self.authorisations.authorise(request, datetime.now(UTC))
