import base64
import sqlite3
from datetime import date

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from src.attestation.attestation_service import AttestationError
from src.attestation.test_attestation_service import Chain
from src.card.card_service import (
    CardLimits,
    CardProfile,
    CardService,
    CardSetup,
    IssuedCard,
)


class Phone:
    """A phone's TEE keys, a wrap key and a sign key, attested under one test root."""

    def __init__(self) -> None:
        self.wrap_private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.sign_private_key = ec.generate_private_key(ec.SECP256R1())
        self.wrap = Chain(phone_key=self.wrap_private_key.public_key())
        self.sign = Chain(
            phone_key=self.sign_private_key.public_key(),
            root_key=self.wrap.root_key,
        )
        self.roots = self.wrap.roots

    def setup(self, attested: bool = True) -> CardSetup:
        """POST /cards body for these keys, optionally without attestation chains."""
        return CardSetup.model_validate(
            {
                "wrap_key": _b64(self.wrap.key),
                "attestation_chain": [_b64(c) for c in self.wrap.certs if attested],
                "sign_key": _b64(self.sign.key),
                "sign_attestation_chain": [
                    _b64(c) for c in self.sign.certs if attested
                ],
            }
        )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_issue_first_card() -> None:
    """The first card starts the PAN sequence, expires in 3 years and carries no key material."""
    # Arrange
    phone = Phone()
    cards = CardService(sqlite3.connect(":memory:"), phone.roots)
    expected = IssuedCard(
        pan="4761739001010010",
        psn="01",
        expiry="2912",
        profile=CardProfile.OTIUM_HMAC,
    )

    # Act
    actual = cards.issue(phone.setup(), date(2026, 12, 7))

    # Assert
    assert actual == expected


def test_issue_binds_the_card_to_the_phones_keys() -> None:
    """The card remembers the wrap and sign keys the phone attested."""
    # Arrange
    phone = Phone()
    cards = CardService(sqlite3.connect(":memory:"), phone.roots)
    expected = (phone.wrap.key, phone.sign.key)

    # Act
    pan = cards.issue(phone.setup(), date(2026, 12, 7)).pan

    # Assert
    card = cards.card(pan)
    assert card is not None
    assert (card.wrap_key, card.sign_key) == expected


def test_issue_continues_pan_sequence() -> None:
    """Each card gets the next Luhn-valid PAN."""
    # Arrange
    phone = Phone()
    cards = CardService(sqlite3.connect(":memory:"), phone.roots)
    cards.issue(phone.setup(), date(2026, 12, 7))
    expected = "4761739001010028"

    # Act
    actual = cards.issue(phone.setup(), date(2026, 12, 7)).pan

    # Assert
    assert actual == expected


def test_issue_refuses_unattested_keys() -> None:
    """With trusted roots configured, keys without an attestation chain get no card."""
    # Arrange
    phone = Phone()
    cards = CardService(sqlite3.connect(":memory:"), phone.roots)

    # Act / Assert
    with pytest.raises(AttestationError):
        cards.issue(phone.setup(attested=False), date(2026, 12, 7))


def test_issue_without_roots_skips_attestation() -> None:
    """The loop's software keys have no chain; no trusted roots means attestation is off."""
    # Arrange
    phone = Phone()
    cards = CardService(sqlite3.connect(":memory:"), None)
    expected = "4761739001010010"

    # Act
    actual = cards.issue(phone.setup(attested=False), date(2026, 12, 7)).pan

    # Assert
    assert actual == expected


def test_revoke_marks_the_card() -> None:
    """A revoked card stays in the registry, flagged."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), None)
    pan = cards.issue(Phone().setup(attested=False), date(2026, 12, 7)).pan

    # Act
    cards.revoke(pan)

    # Assert
    card = cards.card(pan)
    assert card is not None
    assert card.revoked


def test_set_limits_are_stored() -> None:
    """The owner's limits come back from the registry."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), None)
    pan = cards.issue(Phone().setup(attested=False), date(2026, 12, 7)).pan
    expected = CardLimits(per_tap_max=2500, daily_max=10000, taps_per_hour=3)

    # Act
    cards.set_limits(pan, expected)

    # Assert
    card = cards.card(pan)
    assert card is not None
    assert card.limits == expected


def test_card_is_none_for_unknown_pan() -> None:
    """Cards we didn't issue aren't found."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), None)

    # Act
    actual = cards.card("4761739001010010")

    # Assert
    assert actual is None
