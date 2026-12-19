import base64
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from src.key.request_signature import SignatureError, verify_signed_request

NOW: Final[datetime] = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
PATH: Final[str] = "/cards/4761739001010010/keys"


class SignKey:
    """The phone's EC P-256 sign key, signing replenish requests like PayServerClient does."""

    def __init__(self) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_der = self.private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def sign(self, timestamp: str, body: str = "{}", path: str = PATH) -> str:
        """X-Otium-Signature: base64 of the DER SHA256withECDSA over POST|path|timestamp|body."""
        message = f"POST|{path}|{timestamp}|{body}".encode()
        return base64.b64encode(
            self.private_key.sign(message, ec.ECDSA(hashes.SHA256()))
        ).decode()


def _timestamp(at: datetime) -> str:
    return str(int(at.timestamp()))


def test_accepts_a_fresh_signed_request() -> None:
    """The phone's signature over the request, within the window, passes."""
    # Arrange
    key = SignKey()
    timestamp = _timestamp(NOW)

    # Act
    actual = verify_signed_request(
        key.public_der, PATH, timestamp, "{}", key.sign(timestamp), NOW
    )

    # Assert
    assert actual is None


def test_rejects_a_changed_body() -> None:
    """The signature covers the body."""
    # Arrange
    key = SignKey()
    timestamp = _timestamp(NOW)

    # Act / Assert
    with pytest.raises(SignatureError, match="signature"):
        verify_signed_request(
            key.public_der, PATH, timestamp, '{"x":1}', key.sign(timestamp), NOW
        )


def test_rejects_another_cards_path() -> None:
    """A request signed for one card can't replenish another."""
    # Arrange
    key = SignKey()
    timestamp = _timestamp(NOW)
    other_path = "/cards/4761739001010028/keys"

    # Act / Assert
    with pytest.raises(SignatureError, match="signature"):
        verify_signed_request(
            key.public_der, other_path, timestamp, "{}", key.sign(timestamp), NOW
        )


def test_rejects_a_stale_timestamp() -> None:
    """More than 5 minutes off is outside the window, even when correctly signed."""
    # Arrange
    key = SignKey()
    timestamp = _timestamp(NOW - timedelta(minutes=5, seconds=1))

    # Act / Assert
    with pytest.raises(SignatureError, match="timestamp"):
        verify_signed_request(
            key.public_der, PATH, timestamp, "{}", key.sign(timestamp), NOW
        )


def test_rejects_a_malformed_signature() -> None:
    """Garbage in the signature header is a rejection, not a crash."""
    # Arrange
    key = SignKey()
    timestamp = _timestamp(NOW)

    # Act / Assert
    with pytest.raises(SignatureError, match="signature"):
        verify_signed_request(key.public_der, PATH, timestamp, "{}", "%%%", NOW)


def test_rejects_a_malformed_timestamp() -> None:
    """The timestamp must be unix seconds."""
    # Arrange
    key = SignKey()

    # Act / Assert
    with pytest.raises(SignatureError, match="timestamp"):
        verify_signed_request(
            key.public_der, PATH, "yesterday", "{}", key.sign("yesterday"), NOW
        )
