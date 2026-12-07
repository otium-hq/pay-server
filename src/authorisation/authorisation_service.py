from pydantic import BaseModel, ConfigDict, Field
from pyemv.cvn import VisaCVN18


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


def verify_arqc(imk: bytes, request: AuthorisationRequest) -> bool:
    """
    Recompute the Visa CVN 18 ARQC and compare it to tag 9F26.

    Args:
        imk: 16-byte issuer master key for application cryptograms
        request: the register's tap check

    Returns:
        True when the card's 9F26 matches the recomputed ARQC
    """
    # Reason: pyemv derives with "Option B", which is Option A for PANs of 16 digits or fewer,
    # matching how /cards derives mk_ac. SMI/SMC keys aren't used for ARQCs, so the IMK stands in.
    card = VisaCVN18(imk, imk, imk, request.pan, request.psn)
    tags = request.tags
    arqc = card.generate_ac(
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
