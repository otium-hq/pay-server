from classy_fastapi import Routable, post
from fastapi import status

from src.authorisation.authorisation_service import (
    AuthorisationRequest,
    AuthorisationResponse,
    AuthorisationService,
)


class AuthorisationController(Routable):
    """Tap checks from the register (contract: POST /authorisations)."""

    def __init__(self, authorisations: AuthorisationService) -> None:
        """Inject the authorisation service."""
        super().__init__()
        self.authorisations = authorisations

    # Reason: async for the same single-thread SQLite access as CardController
    @post(
        "/authorisations",
        status_code=status.HTTP_200_OK,
        response_model=AuthorisationResponse,
        summary="Check a tap",
        description="Verifies the Visa CVN 18 ARQC (9F26) of an issued card and returns the decision.",
    )
    async def authorise(self, request: AuthorisationRequest) -> AuthorisationResponse:
        """Approve or decline one tap."""
        return self.authorisations.authorise(request)
