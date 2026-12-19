import enum
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.authorisation.dol import dol_values


class EmvTags(BaseModel):
    """The data objects 9F26 covers plus 9F26 itself, uppercase hex keyed by tag."""

    model_config = ConfigDict(validate_by_name=True, validate_by_alias=True)

    tag_9f02: str = Field(alias="9F02")
    tag_9f03: str = Field(alias="9F03")
    tag_9f1a: str = Field(alias="9F1A")
    tag_95: str = Field(alias="95")
    tag_5f2a: str = Field(alias="5F2A")
    tag_9a: str = Field(alias="9A")
    tag_9c: str = Field(alias="9C")
    tag_9f37: str = Field(alias="9F37")
    tag_82: str = Field(alias="82")
    tag_9f36: str = Field(alias="9F36")
    tag_9f10: str = Field(alias="9F10")
    tag_9f26: str = Field(alias="9F26")


class Arc(enum.StrEnum):
    """Authorisation Response Codes, tag 8A as hex of two ASCII characters (ISO 8583 meanings)."""

    APPROVED = "3030"  # 00
    # Reason: unknown card, replayed ATC and cryptogram mismatch share 05, the owner chose not to tell them apart
    DECLINED = "3035"  # 05 do not honour
    KEY_EXPIRED = "3534"  # 54 expired: no unexpired key was issued for the ATC
    NOT_PERMITTED = "3537"  # 57 transaction not permitted: not the card's currency
    OVER_AMOUNT_LIMIT = "3631"  # 61 exceeds the per-tap or rolling 24 h amount limit
    RESTRICTED_CARD = "3632"  # 62 restricted card: revoked
    OVER_FREQUENCY_LIMIT = "3635"  # 65 exceeds the taps per hour limit


class SentDol(BaseModel):
    """The DOL of the command that produced the ARQC, and its Related Data exactly as sent to the card."""

    tag: Literal["8C", "9F38"]  # CDOL1 for GENERATE AC, PDOL for GET PROCESSING OPTIONS
    value: str
    data: str


class CardData(BaseModel):
    """The card's GENERATE AC response objects, uppercase hex."""

    model_config = ConfigDict(validate_by_name=True, validate_by_alias=True)

    tag_9f26: str = Field(alias="9F26")
    tag_9f27: str = Field(alias="9F27")
    tag_9f36: str = Field(alias="9F36")
    tag_9f10: str = Field(alias="9F10")
    tag_82: str = Field(alias="82")


class AuthorisationRequest(BaseModel):
    """Tap check sent by the register (contract 2: POST /authorisations): no scheme-specific tag list."""

    pan: str
    psn: str
    dol: SentDol
    card: CardData

    def tags(self) -> EmvTags:
        """The terminal values as the card got them, plus the card's own objects."""
        sent = dol_values(self.dol.value, self.dol.data)
        return EmvTags.model_validate(sent | self.card.model_dump(by_alias=True))

    @model_validator(mode="after")
    def _covers_the_cryptogram(self) -> Self:
        # Reason: fail at the edge with a 422 when the DOL doesn't carry every value 9F26 covers
        self.tags()
        return self


class AuthorisationResponse(BaseModel):
    """Issuer decision (contract 2): the ARC, and 91 (ARPC then CSU) only on approval."""

    arc: Arc
    issuer_authentication_data: str | None
