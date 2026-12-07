import sqlite3
from datetime import date
from typing import Final

from src.authorisation.authorisation_service import (
    AuthorisationRequest,
    AuthorisationResponse,
    AuthorisationService,
    verify_arqc,
)
from src.card.card_service import CardService

# Test IMK, never a real key
TEST_IMK: Final[bytes] = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")

# Reason: qVSDC GPO of the emv-card-simulator card personalised exactly like pay-client does it (Visa AID,
# online-only, CVN 18) from POST /cards card #1 of TEST_IMK, see tests/fixtures/CaptureArqc.java
CAPTURED_REQUEST: Final[dict[str, object]] = {
    "pan": "4761739001010010",
    "psn": "01",
    "tags": {
        "9F02": "000000001000",
        "9F03": "000000000000",
        "9F1A": "0840",
        "95": "0000000000",
        "5F2A": "0840",
        "9A": "261207",
        "9C": "00",
        "9F37": "12345678",
        "82": "0000",
        "9F36": "00F1",
        "9F10": "06011203A01000",
        "9F26": "6A1A59D613608C27",
    },
}


def test_verify_arqc_accepts_simulator_cryptogram() -> None:
    """A cryptogram from the simulator card verifies under the IMK that derived its MK_AC."""
    # Arrange
    request = AuthorisationRequest.model_validate(CAPTURED_REQUEST)

    # Act
    verified = verify_arqc(TEST_IMK, request)

    # Assert
    assert verified is True


def _service_with_fixture_card() -> AuthorisationService:
    """Authorisation service whose registry holds the fixture card, the first card issued (4761739001010010/01)."""
    cards = CardService(sqlite3.connect(":memory:"), TEST_IMK)
    cards.issue(date(2026, 12, 7))
    return AuthorisationService(cards, TEST_IMK)


# Reason: contact flow GENERATE AC of the same card, see tests/fixtures/ContactArpc.java. The card
# accepted ARPC FBF8F182 with CSU 00000000 in EXTERNAL AUTHENTICATE (9000), so it's checked on the card, not just by pyemv.
CONTACT_REQUEST: Final[dict[str, object]] = {
    "pan": "4761739001010010",
    "psn": "01",
    "tags": {
        "9F02": "000000001000",
        "9F03": "000000000000",
        "9F1A": "0840",
        "95": "0000000000",
        "5F2A": "0840",
        "9A": "261207",
        "9C": "00",
        "9F37": "12345678",
        "82": "3C00",
        "9F36": "00F1",
        "9F10": "06011203A4A002",
        "9F26": "D01C6A8AB4621B46",
    },
}


def test_authorise_approves_with_arpc_the_card_accepts() -> None:
    """A valid ARQC is approved with ARC 3030 and the Method 2 ARPC over CSU 00000000."""
    # Arrange
    request = AuthorisationRequest.model_validate(CONTACT_REQUEST)
    expected = AuthorisationResponse(
        approved=True, arc="3030", arpc="FBF8F182", csu="00000000"
    )

    # Act
    actual = _service_with_fixture_card().authorise(request)

    # Assert
    assert actual == expected


def test_authorise_declines_tampered_cryptogram() -> None:
    """An ARQC that doesn't verify is declined with ARC 3035 and no ARPC/CSU."""
    # Arrange
    request = AuthorisationRequest.model_validate(CONTACT_REQUEST)
    request.tags.tag_9f26 = "D01C6A8AB4621B47"
    expected = AuthorisationResponse(approved=False, arc="3035", arpc=None, csu=None)

    # Act
    actual = _service_with_fixture_card().authorise(request)

    # Assert
    assert actual == expected


def test_authorise_declines_unknown_card() -> None:
    """A valid ARQC from a card this server never issued is still declined."""
    # Arrange
    service = AuthorisationService(
        CardService(sqlite3.connect(":memory:"), TEST_IMK), TEST_IMK
    )
    request = AuthorisationRequest.model_validate(CONTACT_REQUEST)
    expected = AuthorisationResponse(approved=False, arc="3035", arpc=None, csu=None)

    # Act
    actual = service.authorise(request)

    # Assert
    assert actual == expected


# Reason: second tap of the CaptureArqc card, its ATC (9F36) is one higher than CAPTURED_REQUEST's
SECOND_TAP_REQUEST: Final[dict[str, object]] = {
    "pan": "4761739001010010",
    "psn": "01",
    "tags": {
        **CAPTURED_REQUEST["tags"],  # type: ignore[dict-item]
        "9F36": "00F2",
        "9F26": "90BF758722D76C3A",
    },
}


def test_authorise_declines_replayed_tap() -> None:
    """The same ATC twice is a replay: the second one is declined."""
    # Arrange
    service = _service_with_fixture_card()
    request = AuthorisationRequest.model_validate(CAPTURED_REQUEST)
    service.authorise(request)
    expected = AuthorisationResponse(approved=False, arc="3035", arpc=None, csu=None)

    # Act
    actual = service.authorise(request)

    # Assert
    assert actual == expected


def test_authorise_approves_higher_atc() -> None:
    """The card's next tap, with a higher ATC, is approved after the first."""
    # Arrange
    service = _service_with_fixture_card()
    service.authorise(AuthorisationRequest.model_validate(CAPTURED_REQUEST))
    request = AuthorisationRequest.model_validate(SECOND_TAP_REQUEST)

    # Act
    actual = service.authorise(request).approved

    # Assert
    assert actual is True


def test_authorise_ignores_atc_of_declined_tap() -> None:
    """A forged tap with a high ATC is declined and doesn't lock out the card's real taps."""
    # Arrange
    service = _service_with_fixture_card()
    forged = AuthorisationRequest.model_validate(CAPTURED_REQUEST)
    forged.tags.tag_9f36 = "FFFF"
    service.authorise(forged)
    request = AuthorisationRequest.model_validate(CAPTURED_REQUEST)

    # Act
    actual = service.authorise(request).approved

    # Assert
    assert actual is True
