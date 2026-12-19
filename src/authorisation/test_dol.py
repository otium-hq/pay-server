import pytest

from src.authorisation.dol import dol_values

# CDOL1 of the otium-hmac card: amount, other amount, country, TVR, currency, date, type, UN
CDOL1 = "9F02069F03069F1A0295055F2A029A039C019F3704"
CDOL1_DATA = (
    "000000001000" "000000000000" "0840" "0000000000" "0840" "261209" "00" "12345678"
)


def test_splits_dol_data_by_tag() -> None:
    """Each DOL entry takes its length of the data, in order, keyed by uppercase tag."""
    # Arrange
    expected = {
        "9F02": "000000001000",
        "9F03": "000000000000",
        "9F1A": "0840",
        "95": "0000000000",
        "5F2A": "0840",
        "9A": "261209",
        "9C": "00",
        "9F37": "12345678",
    }

    # Act
    actual = dol_values(CDOL1, CDOL1_DATA)

    # Assert
    assert actual == expected


def test_data_shorter_than_the_dol_is_refused() -> None:
    """Data that doesn't cover every DOL entry wasn't built from this DOL."""
    # Arrange
    short = CDOL1_DATA[:-2]

    # Act, Assert
    with pytest.raises(ValueError, match="length"):
        dol_values(CDOL1, short)


def test_data_longer_than_the_dol_is_refused() -> None:
    """Trailing data the DOL doesn't describe means the two don't belong together."""
    # Arrange
    long = CDOL1_DATA + "00"

    # Act, Assert
    with pytest.raises(ValueError, match="length"):
        dol_values(CDOL1, long)


def test_three_byte_tag_is_read_whole() -> None:
    """A tag continues while its bytes have bit 8 set after a first byte of xxx11111 (EMV Book 3, B1)."""
    # Arrange
    dol = "DF810102"
    data = "ABCD"

    # Act
    actual = dol_values(dol, data)

    # Assert
    assert actual == {"DF8101": "ABCD"}
