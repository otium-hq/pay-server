from datetime import timedelta

from src.authorisation.authorisation_models import Arc
from src.authorisation.test_authorisation_service import Shop
from src.card.card_service import CardLimits
from src.key.test_key_service import NOW


def test_declines_over_the_per_tap_limit() -> None:
    """$25.01 against a $25 per-tap limit is 61."""
    # Arrange
    shop = Shop()
    shop.issuer.cards.set_limits(shop.pan, CardLimits(per_tap_max=2500))

    # Act
    actual = (shop.arc(shop.tap(1, amount=2501)), shop.arc(shop.tap(2, amount=2500)))

    # Assert
    assert actual == (Arc.OVER_AMOUNT_LIMIT, Arc.APPROVED)


def test_declines_over_the_rolling_daily_limit() -> None:
    """Approved taps count towards the rolling 24 h total; a tap past it is 61."""
    # Arrange
    shop = Shop()
    shop.issuer.cards.set_limits(shop.pan, CardLimits(daily_max=3000))
    shop.arc(shop.tap(1, amount=2000))

    # Act
    actual = (shop.arc(shop.tap(2, amount=1001)), shop.arc(shop.tap(3, amount=1000)))

    # Assert
    assert actual == (Arc.OVER_AMOUNT_LIMIT, Arc.APPROVED)


def test_daily_limit_rolls_after_24_hours() -> None:
    """A tap 24 h after an approval no longer counts it."""
    # Arrange
    shop = Shop()
    shop.issuer.cards.set_limits(shop.pan, CardLimits(daily_max=3000))
    shop.arc(shop.tap(1, amount=3000))
    later = timedelta(hours=24)
    shop.issuer.keys.replenish(shop.issuer.card(), NOW + later)

    # Act
    actual = shop.arc(shop.tap(6, amount=3000), after=later)

    # Assert
    assert actual == Arc.APPROVED


def test_declines_over_the_taps_per_hour_limit() -> None:
    """Two taps an hour allowed, the third within the hour is 65."""
    # Arrange
    shop = Shop()
    shop.issuer.cards.set_limits(shop.pan, CardLimits(taps_per_hour=2))
    shop.arc(shop.tap(1))
    shop.arc(shop.tap(2), after=timedelta(minutes=30))

    # Act
    actual = (
        shop.arc(shop.tap(3), after=timedelta(minutes=59)),
        shop.arc(shop.tap(4), after=timedelta(minutes=61)),
    )

    # Assert
    assert actual == (Arc.OVER_FREQUENCY_LIMIT, Arc.APPROVED)
