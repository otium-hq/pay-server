from src.authorisation.tap_policy import policy_decline_code


def test_policy_passes_a_tap_inside_every_limit() -> None:
    """No decline (0) for a USD tap of an active card within all its limits."""
    # Arrange
    expected = 0

    # Act
    actual = policy_decline_code(False, True, 500, 1000, 5000, 1000, 5, 4)

    # Assert
    assert actual == expected


def test_policy_declines_a_revoked_card_first() -> None:
    """Revocation (62) wins over every other rule."""
    # Arrange
    expected = 62

    # Act
    actual = policy_decline_code(True, False, 9999, 1, 1, 0, 1, 1)

    # Assert
    assert actual == expected


def test_policy_declines_another_currency() -> None:
    """A tap in another currency than the card's is not permitted (57)."""
    # Arrange
    expected = 57

    # Act
    actual = policy_decline_code(False, False, 500, None, None, 0, None, 0)

    # Assert
    assert actual == expected


def test_policy_declines_over_the_daily_amount() -> None:
    """A tap that takes the rolling 24 h total over daily_max is over the amount limit (61)."""
    # Arrange
    expected = 61

    # Act
    actual = policy_decline_code(False, True, 500, None, 1000, 600, None, 0)

    # Assert
    assert actual == expected


def test_policy_declines_the_tap_after_the_hourly_count() -> None:
    """With taps_per_hour already used up, the next tap is over the frequency limit (65)."""
    # Arrange
    expected = 65

    # Act
    actual = policy_decline_code(False, True, 500, None, None, 0, 3, 3)

    # Assert
    assert actual == expected
