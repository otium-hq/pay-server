import enum

from pydantic import BaseModel, ConfigDict, Field


class EmvTags(BaseModel):
    """EMV data objects of a tap's ARQC, uppercase hex keyed by tag (contract 2: POST /authorisations)."""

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


class AuthorisationRequest(BaseModel):
    """Tap check sent by the register: card identity plus the EMV tags of the ARQC (contract 2)."""

    pan: str
    psn: str
    tags: EmvTags


class AuthorisationResponse(BaseModel):
    """Issuer decision for a tap check; arpc/csu only on approval (contract 2)."""

    approved: bool
    arc: Arc
    arpc: str | None
    csu: str | None
