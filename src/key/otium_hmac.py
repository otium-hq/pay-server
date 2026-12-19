import hashlib
import hmac
from typing import Final

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.authorisation.authorisation_models import EmvTags

ATC_KEY_BYTES: Final[int] = 32
CRYPTOGRAM_BYTES: Final[int] = 8


def derive_atc_key(mk_ac: bytes, pan: str, psn: str, atc: int) -> bytes:
    """
    The single-use key of one ATC: HKDF-SHA256(MK_AC, info = pan|psn|atc), no salt.

    Only pay-server derives keys, so these parameters are its own; the phone just imports the result.

    Args:
        mk_ac: the card's 16-byte ICC master key for application cryptograms
        pan: card number
        psn: PAN sequence number
        atc: the transaction counter the key is for

    Returns:
        32-byte HMAC-SHA256 key
    """
    info = f"{pan}|{psn}|{atc:04X}".encode()
    return HKDF(
        algorithm=hashes.SHA256(), length=ATC_KEY_BYTES, salt=None, info=info
    ).derive(mk_ac)


def cryptogram(atc_key: bytes, tags: EmvTags) -> bytes:
    """
    otium-hmac 9F26: HMAC-SHA256 truncated to 8 bytes (contract 2).

    Args:
        atc_key: the key of the tap's ATC
        tags: the tap's data objects

    Returns:
        The 8-byte cryptogram the card should have produced
    """
    # Reason: the 11 raw values back to back, no tags or lengths, in the same order as Visa CVN 18
    data = b"".join(
        bytes.fromhex(value)
        for value in (
            tags.tag_9f02,
            tags.tag_9f03,
            tags.tag_9f1a,
            tags.tag_95,
            tags.tag_5f2a,
            tags.tag_9a,
            tags.tag_9c,
            tags.tag_9f37,
            tags.tag_82,
            tags.tag_9f36,
            tags.tag_9f10,
        )
    )
    return hmac.new(atc_key, data, hashlib.sha256).digest()[:CRYPTOGRAM_BYTES]
