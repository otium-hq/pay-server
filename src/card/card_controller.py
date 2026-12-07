import secrets
from datetime import date
from typing import Annotated

from classy_fastapi import Routable, post
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import SecretStr

from src.card.card_service import CardService, IssuedCard


class CardController(Routable):
    """Card setup for pay-client (contract: POST /cards)."""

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
        description="Issues the next test card and returns its Option A MK_AC. Owner token only.",
    )
    async def issue(
        self,
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
    ) -> IssuedCard:
        """Issue a card when the bearer token is the owner's."""
        expected = self.owner_token.get_secret_value()
        if not secrets.compare_digest(credentials.credentials, expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
        return self.cards.issue(date.today())
