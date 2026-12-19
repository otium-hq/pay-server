from datetime import timedelta

from pyemv import kd
from pyemv.cvn import VisaCVN18

from src.authorisation.authorisation_models import (
    Arc,
    AuthorisationRequest,
    AuthorisationResponse,
    CardData,
    EmvTags,
    SentDol,
)
from src.authorisation.authorisation_service import CSU, AuthorisationService
from src.authorisation.test_dol import CDOL1
from src.key.key_service import KEY_LIFETIME
from src.key.otium_hmac import cryptogram, derive_atc_key
from src.key.test_key_service import NOW, TEST_IMK, Issuer


class Shop:
    """An issued card with keys on the phone, and the register's tap checks against pay-server."""

    def __init__(self) -> None:
        self.issuer = Issuer()
        self.issuer.keys.replenish(self.issuer.card(), NOW)
        self.authorisations = AuthorisationService(
            self.issuer.cards, self.issuer.keys, TEST_IMK
        )
        self.pan = self.issuer.pan

    def tap(
        self, atc: int, amount: int = 1000, currency: str = "0840"
    ) -> AuthorisationRequest:
        """The tap check for a purchase made with the key of this ATC, as the phone computes 9F26."""
        mk_ac = kd.derive_icc_mk_a(TEST_IMK, self.pan, "01")
        return tap_request(
            self.pan, atc, derive_atc_key(mk_ac, self.pan, "01", atc), amount, currency
        )

    def arc(self, request: AuthorisationRequest, after: timedelta = timedelta()) -> Arc:
        """The decision's ARC for a tap check made some time after the keys were issued."""
        return self.authorisations.authorise(request, NOW + after).arc


def tap_request(
    pan: str, atc: int, key: bytes, amount: int = 1000, currency: str = "0840"
) -> AuthorisationRequest:
    """The register's tap check for a purchase signed with `key`, the phone's key for this ATC."""
    # CDOL1 Related Data, in CDOL1 order
    terminal = {
        "9F02": f"{amount:012d}",
        "9F03": "000000000000",
        "9F1A": "0840",
        "95": "0000000000",
        "5F2A": currency,
        "9A": "261209",
        "9C": "00",
        "9F37": "12345678",
    }
    card = {"9F27": "80", "82": "0000", "9F36": f"{atc:04X}", "9F10": "06011203A00000"}
    tags = EmvTags.model_validate(terminal | card | {"9F26": "0000000000000000"})
    card["9F26"] = cryptogram(key, tags).hex().upper()
    return AuthorisationRequest(
        pan=pan,
        psn="01",
        dol=SentDol(tag="8C", value=CDOL1, data="".join(terminal.values())),
        card=CardData.model_validate(card),
    )


def test_approves_a_tap_with_its_atcs_key() -> None:
    """A tap signed with the ATC's key is approved, 91 being its CVN 18 Method 2 ARPC then the CSU."""
    # Arrange
    shop = Shop()
    request = shop.tap(1)
    arpc = VisaCVN18(TEST_IMK, TEST_IMK, TEST_IMK, shop.pan, "01").generate_arpc(
        tag_9f26=bytes.fromhex(request.card.tag_9f26),
        tag_9f36=bytes.fromhex("0001"),
        csu=bytes.fromhex(CSU),
    )
    expected = AuthorisationResponse(
        arc=Arc.APPROVED, issuer_authentication_data=arpc.hex().upper() + CSU
    )

    # Act
    actual = shop.authorisations.authorise(request, NOW)

    # Assert
    assert actual == expected


def test_declines_an_unknown_card() -> None:
    """A card pay-server didn't issue is declined 05 without Issuer Authentication Data."""
    # Arrange
    shop = Shop()
    request = shop.tap(1).model_copy(update={"pan": "4761739001010028"})
    expected = AuthorisationResponse(arc=Arc.DECLINED, issuer_authentication_data=None)

    # Act
    actual = shop.authorisations.authorise(request, NOW)

    # Assert
    assert actual == expected


def test_declines_an_atc_without_a_key() -> None:
    """ATC 6 has no key yet, so the tap is 54."""
    # Arrange
    shop = Shop()

    # Act
    actual = shop.arc(shop.tap(6))

    # Assert
    assert actual == Arc.KEY_EXPIRED


def test_declines_an_expired_key() -> None:
    """A key is good for 24 h."""
    # Arrange
    shop = Shop()

    # Act
    actual = shop.arc(shop.tap(1), after=KEY_LIFETIME)

    # Assert
    assert actual == Arc.KEY_EXPIRED


def test_declines_a_replayed_tap() -> None:
    """The same ATC twice is a replay, 05."""
    # Arrange
    shop = Shop()
    request = shop.tap(1)
    shop.arc(request)

    # Act
    actual = shop.arc(request)

    # Assert
    assert actual == Arc.DECLINED


def test_declines_a_wrong_cryptogram_without_spending_the_key() -> None:
    """A tampered amount fails the cryptogram, 05, and the genuine tap with that ATC still goes through."""
    # Arrange
    shop = Shop()
    genuine = shop.tap(1)
    tampered = genuine.model_copy(deep=True)
    tampered.dol.data = "000000099999" + genuine.dol.data[12:]

    # Act
    actual = (shop.arc(tampered), shop.arc(genuine))

    # Assert
    assert actual == (Arc.DECLINED, Arc.APPROVED)


def test_declines_a_revoked_card() -> None:
    """Revocation takes effect on the next tap, 62."""
    # Arrange
    shop = Shop()
    shop.issuer.cards.revoke(shop.pan)

    # Act
    actual = shop.arc(shop.tap(1))

    # Assert
    assert actual == Arc.RESTRICTED_CARD


def test_declines_another_currency() -> None:
    """The card is USD (0840); a euro tap is 57."""
    # Arrange
    shop = Shop()

    # Act
    actual = shop.arc(shop.tap(1, currency="0978"))

    # Assert
    assert actual == Arc.NOT_PERMITTED


def test_declined_genuine_tap_spends_its_key() -> None:
    """A genuine tap declined for another reason still used its key, so replaying it is 05."""
    # Arrange
    shop = Shop()
    request = shop.tap(1, currency="0978")
    shop.arc(request)

    # Act
    actual = shop.arc(request)

    # Assert
    assert actual == Arc.DECLINED
