"""Broken twin of src/authorisation/tap_policy.py: `poe verify` must reject it, or verification is unsound."""

from src.contracts import Ensures, Requires, Result


def policy_decline_code(
    revoked: bool,
    in_card_currency: bool,
    amount: int,
    per_tap_max: int | None,
    daily_max: int | None,
    day_total: int,
    taps_per_hour: int | None,
    hour_taps: int,
) -> int:
    """
    ISO 8583 code of the first rule a genuine tap breaks, 0 when it passes them all.

    Args:
        revoked: the owner revoked the card
        in_card_currency: the tap's currency (5F2A) is the card's
        amount: the tap's amount in minor units (9F02)
        per_tap_max: largest single tap, None for no limit
        daily_max: largest rolling 24 h total including this tap, None for no limit
        day_total: amount approved in the rolling 24 h before this tap
        taps_per_hour: most approvals in a rolling hour, None for no limit
        hour_taps: approvals in the rolling hour before this tap

    Returns:
        0 pass, 62 revoked, 57 not the card's currency, 61 over an amount limit, 65 over the taps per hour
    """
    Requires(amount >= 0)
    Requires(day_total >= 0)
    Requires(hour_taps >= 0)
    # Reason: literals, not named constants, and a fresh local returned: see src/contracts.py
    Ensures(Result() != 0 or not revoked)
    Ensures(Result() != 0 or in_card_currency)
    Ensures(Result() != 0 or per_tap_max is None or amount <= per_tap_max)
    Ensures(Result() != 0 or daily_max is None or day_total + amount <= daily_max)
    Ensures(Result() != 0 or taps_per_hour is None or hour_taps < taps_per_hour)
    Ensures(Result() == 62 or not revoked)
    code = 0
    if revoked:
        code = 62
    elif not in_card_currency:
        code = 57
    elif (per_tap_max is not None and amount > per_tap_max) or (
        daily_max is not None and day_total + amount > daily_max
    ):
        code = 61
    elif (
        taps_per_hour is not None and hour_taps > taps_per_hour
    ):  # broken on purpose: must be >=
        code = 65
    return code
