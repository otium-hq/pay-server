from typing import Final

from pydantic import BaseModel, ConfigDict, Field
from pyemv.cvn import VisaCVN18

from src.card.card_service import CardService

APPROVED_ARC: Final[str] = "3030"
DECLINED_ARC: Final[str] = "3035"
# Reason: the CSU has no card-status updates to carry yet, so it's all zeros (contract)
CSU: Final[str] = "00000000"


class EmvTags(BaseModel):
    """EMV data objects of a Visa CVN 18 ARQC, uppercase hex keyed by tag (contract: POST /authorisations)."""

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


class AuthorisationRequest(BaseModel):
    """Tap check sent by the register: card identity plus the EMV tags of the ARQC."""

    pan: str
    psn: str
    tags: EmvTags


class AuthorisationResponse(BaseModel):
    """Issuer decision for a tap check; arpc/csu only on approval (contract: POST /authorisations)."""

    approved: bool
    arc: str
    arpc: str | None
    csu: str | None


class AuthorisationService:
    """Issuer decision for taps: the card must be one we issued and its ARQC must verify."""

    def __init__(self, cards: CardService, imk: bytes) -> None:
        """Keep the card registry and the issuer master key."""
        self.cards = cards
        self.imk = imk

    def authorise(self, request: AuthorisationRequest) -> AuthorisationResponse:
        """Approve with a CVN 18 Method 2 ARPC; decline unknown cards, replays and bad ARQCs with ARC 3035."""
        if not self._is_fresh_tap_of_issued_card(request) or not verify_arqc(
            self.imk, request
        ):
            return AuthorisationResponse(
                approved=False, arc=DECLINED_ARC, arpc=None, csu=None
            )
        # Reason: only approved taps move the ATC, so a forged high ATC can't lock out the card
        atc = int(request.tags.tag_9f36, 16)
        self.cards.record_approved_atc(request.pan, request.psn, atc)
        arpc = _card(self.imk, request).generate_arpc(
            tag_9f26=bytes.fromhex(request.tags.tag_9f26),
            tag_9f36=bytes.fromhex(request.tags.tag_9f36),
            csu=bytes.fromhex(CSU),
        )
        return AuthorisationResponse(
            approved=True, arc=APPROVED_ARC, arpc=arpc.hex().upper(), csu=CSU
        )

    def _is_fresh_tap_of_issued_card(self, request: AuthorisationRequest) -> bool:
        """Card is ours and its ATC is higher than its last approved one, the way issuers stop replays."""
        if not self.cards.is_issued(request.pan, request.psn):
            return False
        last_atc = self.cards.last_approved_atc(request.pan, request.psn)
        return last_atc is None or int(request.tags.tag_9f36, 16) > last_atc


def verify_arqc(imk: bytes, request: AuthorisationRequest) -> bool:
    """
    Recompute the Visa CVN 18 ARQC and compare it to tag 9F26.

    Args:
        imk: 16-byte issuer master key for application cryptograms
        request: the register's tap check

    Returns:
        True when the card's 9F26 matches the recomputed ARQC
    """
    tags = request.tags
    arqc = _card(imk, request).generate_ac(
        tag_9f02=bytes.fromhex(tags.tag_9f02),
        tag_9f03=bytes.fromhex(tags.tag_9f03),
        tag_9f1a=bytes.fromhex(tags.tag_9f1a),
        tag_95=bytes.fromhex(tags.tag_95),
        tag_5f2a=bytes.fromhex(tags.tag_5f2a),
        tag_9a=bytes.fromhex(tags.tag_9a),
        tag_9c=bytes.fromhex(tags.tag_9c),
        tag_9f37=bytes.fromhex(tags.tag_9f37),
        tag_82=bytes.fromhex(tags.tag_82),
        tag_9f36=bytes.fromhex(tags.tag_9f36),
        tag_9f10=bytes.fromhex(tags.tag_9f10),
    )
    return arqc == bytes.fromhex(tags.tag_9f26)


def _card(imk: bytes, request: AuthorisationRequest) -> VisaCVN18:
    """Issuer-side view of the card: its ICC master keys derived from the IMK."""
    # Reason: pyemv derives with "Option B", which is Option A for PANs of 16 digits or fewer,
    # matching how /cards derives mk_ac. SMI/SMC keys aren't used for ARQC/ARPC, so the IMK stands in.
    return VisaCVN18(imk, imk, imk, request.pan, request.psn)
