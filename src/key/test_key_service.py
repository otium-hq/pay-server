import base64
import sqlite3
from datetime import UTC, date, datetime, timedelta
from typing import Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyemv import kd

from src.card.card_service import CardRecord, CardService
from src.card.test_card_service import Phone
from src.key.der import read_children
from src.key.key_service import KEY_LIFETIME, KeyService
from src.key.otium_hmac import derive_atc_key
from src.key.secure_key_wrapper import TRANSPORT_OAEP

# Test IMK, never a real key
TEST_IMK: Final[bytes] = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
NOW: Final[datetime] = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


class Issuer:
    """pay-server's card registry and key service over one database, with one phone's card."""

    def __init__(self) -> None:
        db = sqlite3.connect(":memory:")
        self.phone = Phone()
        self.cards = CardService(db, None)
        self.keys = KeyService(db, TEST_IMK)
        self.pan = self.cards.issue(
            self.phone.setup(attested=False), date(2026, 12, 9)
        ).pan

    def card(self) -> CardRecord:
        """The registry's current view of the phone's card."""
        card = self.cards.card(self.pan)
        assert card is not None
        return card

    def unwrap(self, wrapped_key: str) -> bytes:
        """What the phone's TEE imports from a SecureKeyWrapper."""
        return unwrap(self.phone, wrapped_key)


def unwrap(phone: Phone, wrapped_key: str) -> bytes:
    """What the phone's TEE imports from a SecureKeyWrapper (base64)."""
    _, transport, iv, description, encrypted, tag = read_children(
        base64.b64decode(wrapped_key)
    )
    transport_key = phone.wrap_private_key.decrypt(transport.value, TRANSPORT_OAEP)
    return AESGCM(transport_key).decrypt(
        iv.value, encrypted.value + tag.value, description.encoded
    )


def test_replenish_issues_five_keys_from_atc_one() -> None:
    """A new card gets the keys of ATCs 0001 to 0005, each valid for 24 h."""
    # Arrange
    issuer = Issuer()
    expected = [(f"{atc:04X}", NOW + KEY_LIFETIME) for atc in range(1, 6)]

    # Act
    keys = issuer.keys.replenish(issuer.card(), NOW)

    # Assert
    actual = [(key.atc, key.not_after) for key in keys]
    assert actual == expected


def test_replenish_wraps_each_atcs_derived_key() -> None:
    """The phone imports exactly HKDF(MK_AC, pan|psn|atc), the key pay-server checks 9F26 with."""
    # Arrange
    issuer = Issuer()
    mk_ac = kd.derive_icc_mk_a(TEST_IMK, issuer.pan, "01")
    expected = derive_atc_key(mk_ac, issuer.pan, "01", 1)

    # Act
    keys = issuer.keys.replenish(issuer.card(), NOW)

    # Assert
    assert issuer.unwrap(keys[0].wrapped_key) == expected


def test_replenish_tops_up_after_spent_keys() -> None:
    """After two taps, the phone holds three keys, so it gets two more after the highest issued."""
    # Arrange
    issuer = Issuer()
    issuer.keys.replenish(issuer.card(), NOW)
    issuer.cards.record_spent_atc(issuer.pan, 2)
    expected = ["0006", "0007"]

    # Act
    keys = issuer.keys.replenish(issuer.card(), NOW)

    # Assert
    assert [key.atc for key in keys] == expected


def test_replenish_issues_nothing_to_a_full_phone() -> None:
    """Five unexpired unspent keys is the allowance."""
    # Arrange
    issuer = Issuer()
    issuer.keys.replenish(issuer.card(), NOW)

    # Act
    keys = issuer.keys.replenish(issuer.card(), NOW + timedelta(hours=1))

    # Assert
    assert keys == []


def test_replenish_replaces_expired_keys() -> None:
    """A day later the keys have expired, so five new ones follow the highest issued ATC."""
    # Arrange
    issuer = Issuer()
    issuer.keys.replenish(issuer.card(), NOW)
    expected = ["0006", "0007", "0008", "0009", "000A"]

    # Act
    keys = issuer.keys.replenish(issuer.card(), NOW + KEY_LIFETIME)

    # Assert
    assert [key.atc for key in keys] == expected


def test_key_not_after_of_issued_and_unissued_atcs() -> None:
    """An issued ATC has its expiry, any other ATC has no key."""
    # Arrange
    issuer = Issuer()
    issuer.keys.replenish(issuer.card(), NOW)
    expected = (NOW + KEY_LIFETIME, None)

    # Act
    actual = (
        issuer.keys.key_not_after(issuer.pan, 1),
        issuer.keys.key_not_after(issuer.pan, 6),
    )

    # Assert
    assert actual == expected


def test_remember_request_refuses_a_seen_timestamp() -> None:
    """A replayed replenish request reuses its timestamp, so the second one is refused."""
    # Arrange
    issuer = Issuer()
    timestamp = int(NOW.timestamp())
    expected = (True, False, True)

    # Act
    actual = (
        issuer.keys.remember_request(issuer.pan, timestamp, NOW),
        issuer.keys.remember_request(issuer.pan, timestamp, NOW),
        issuer.keys.remember_request("4761739001010028", timestamp, NOW),
    )

    # Assert
    assert actual == expected
