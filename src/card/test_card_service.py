import sqlite3
from datetime import date
from typing import Final

from src.card.card_service import CardService, IssuedCard

# Test IMK, never a real key
TEST_IMK: Final[bytes] = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")


def test_issue_first_card() -> None:
    """The first card is the start of the PAN sequence with an Option A MK_AC and a 3-year expiry."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), TEST_IMK)
    # Reason: MK_AC is the Option A derivation the simulator ARQC fixtures were captured with
    expected = IssuedCard(
        pan="4761739001010010",
        psn="01",
        expiry="2912",
        profile="visa-cvn18",
        mk_ac="2F02C8B0E9CBC7B05B5167F7A1CDE6E5",
    )

    # Act
    actual = cards.issue(date(2026, 12, 7))

    # Assert
    assert actual == expected


def test_issue_continues_pan_sequence() -> None:
    """Each card gets the next Luhn-valid PAN."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), TEST_IMK)
    cards.issue(date(2026, 12, 7))
    expected = "4761739001010028"

    # Act
    actual = cards.issue(date(2026, 12, 7)).pan

    # Assert
    assert actual == expected


def test_is_issued_knows_only_issued_cards() -> None:
    """Issued cards are known; anything else, even the next PAN in the sequence, isn't."""
    # Arrange
    cards = CardService(sqlite3.connect(":memory:"), TEST_IMK)
    card = cards.issue(date(2026, 12, 7))
    expected = (True, False, False)

    # Act
    actual = (
        cards.is_issued(card.pan, card.psn),
        cards.is_issued("4761739001010028", "01"),
        cards.is_issued(card.pan, "02"),
    )

    # Assert
    assert actual == expected
