from datetime import date
from typing import Annotated

from classy_fastapi import Routable, post, put
from fastapi import Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import SecretStr

from src.attestation.attestation_service import AttestationError
from src.bearer import require_token
from src.card.card_service import CardLimits, CardService, CardSetup, IssuedCard

OwnerCredentials = Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())]


class CardController(Routable):
    """Card setup and owner controls for pay-client (contracts 1 and 1c); owner token only."""

    def __init__(self, cards: CardService, owner_token: SecretStr) -> None:
        """Inject the card service and the owner's bearer token."""
        super().__init__()
        self.cards = cards
        self.owner_token = owner_token

    # Reason: async so every SQLite call runs on the event loop thread, one at a time,
    # instead of FastAPI's threadpool sharing one connection across threads
    @post(
        "/cards",
        status_code=status.HTTP_201_CREATED,
        response_model=IssuedCard,
        summary="Issue a card",
        description="Issues the next card, bound to the phone's attested wrap and sign keys. 403 when attestation fails.",
    )
    async def issue(
        self, setup: CardSetup, credentials: OwnerCredentials
    ) -> IssuedCard:
        """Issue a card when the bearer token is the owner's."""
        require_token(credentials, self.owner_token)
        try:
            return self.cards.issue(setup, date.today())
        except AttestationError as err:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(err)) from err

    @put(
        "/cards/{pan}/limits",
        status_code=status.HTTP_200_OK,
        response_model=CardLimits,
        summary="Set a card's limits",
        description="Per-tap and rolling 24 h amount limits in minor units, and taps per hour; omitted means no limit.",
    )
    async def set_limits(
        self, pan: str, limits: CardLimits, credentials: OwnerCredentials
    ) -> CardLimits:
        """Replace the card's limits."""
        require_token(credentials, self.owner_token)
        self._require_card(pan)
        self.cards.set_limits(pan, limits)
        return limits

    @post(
        "/cards/{pan}/revoke",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Revoke a card",
        description="Declines the card's next tap (ARC 62) and stops its replenishes.",
    )
    async def revoke(self, pan: str, credentials: OwnerCredentials) -> Response:
        """Revoke the card."""
        require_token(credentials, self.owner_token)
        self._require_card(pan)
        self.cards.revoke(pan)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    def _require_card(self, pan: str) -> None:
        if self.cards.card(pan) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND)
