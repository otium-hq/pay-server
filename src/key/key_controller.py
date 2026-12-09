from datetime import UTC, datetime
from typing import Annotated

from classy_fastapi import Routable, post
from fastapi import Header, HTTPException, Request, status
from pydantic import BaseModel

from src.card.card_service import CardService
from src.key.key_service import IssuedKey, KeyService
from src.key.request_signature import SignatureError, verify_signed_request


class ReplenishResponse(BaseModel):
    """New single-use keys for the phone (contract 1b)."""

    keys: list[IssuedKey]


class KeyController(Routable):
    """Key replenish for the card's phone (contract 1b), signed with the card's sign key."""

    def __init__(self, cards: CardService, keys: KeyService) -> None:
        """Inject the card registry and key service."""
        super().__init__()
        self.cards = cards
        self.keys = keys

    # Reason: async for the same single-thread SQLite access as CardController
    @post(
        "/cards/{pan}/keys",
        status_code=status.HTTP_200_OK,
        response_model=ReplenishResponse,
        summary="Replenish keys",
        description="Tops the phone up to 5 unexpired single-use keys. 401 unless signed by the card's phone "
        "within 5 minutes and not replayed, 403 when the card is revoked.",
    )
    async def replenish(
        self,
        pan: str,
        request: Request,
        x_otium_timestamp: Annotated[str, Header()],
        x_otium_signature: Annotated[str, Header()],
    ) -> ReplenishResponse:
        """Verify the phone's signature, then issue its new keys."""
        now = datetime.now(UTC)
        card = self.cards.card(pan)
        # Reason: an unknown card is 401 like a bad signature, so PANs can't be probed here
        if card is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED)
        body = (await request.body()).decode()
        try:
            verify_signed_request(
                card.sign_key,
                request.url.path,
                x_otium_timestamp,
                body,
                x_otium_signature,
                now,
            )
        except SignatureError as err:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(err)) from err
        if not self.keys.remember_request(pan, int(x_otium_timestamp), now):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Replayed request")
        if card.revoked:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "The card is revoked")
        return ReplenishResponse(keys=self.keys.replenish(card, now))
