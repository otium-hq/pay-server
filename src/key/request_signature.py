import base64
import binascii
from datetime import datetime, timedelta
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

TIMESTAMP_WINDOW: Final[timedelta] = timedelta(minutes=5)


class SignatureError(ValueError):
    """The replenish request isn't the phone's, or isn't fresh."""


def verify_signed_request(
    sign_key_der: bytes,
    path: str,
    timestamp: str,
    body: str,
    signature: str,
    now: datetime,
) -> None:
    """
    Check a replenish request was signed by the card's phone within the last 5 minutes (contract 1b).

    Replays inside the window are caught separately, by remembering each timestamp per card.

    Args:
        sign_key_der: the card's EC P-256 sign key, SubjectPublicKeyInfo DER
        path: the request path, e.g. /cards/<pan>/keys
        timestamp: X-Otium-Timestamp, unix seconds
        body: the raw request body
        signature: X-Otium-Signature, base64 DER SHA256withECDSA over POST|path|timestamp|body
        now: the server's time

    Raises:
        SignatureError: on a malformed or stale timestamp, or a signature that doesn't verify
    """
    if not timestamp.isdecimal():
        raise SignatureError("The timestamp isn't unix seconds")
    sent_at = datetime.fromtimestamp(int(timestamp), now.tzinfo)
    if abs(now - sent_at) > TIMESTAMP_WINDOW:
        raise SignatureError("The timestamp is more than 5 minutes off")
    sign_key = serialization.load_der_public_key(sign_key_der)
    if not isinstance(sign_key, ec.EllipticCurvePublicKey):
        raise SignatureError("The card's sign key isn't an EC key")
    message = f"POST|{path}|{timestamp}|{body}".encode()
    try:
        sign_key.verify(
            base64.b64decode(signature, validate=True),
            message,
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, binascii.Error) as err:
        raise SignatureError("The signature doesn't verify") from err
