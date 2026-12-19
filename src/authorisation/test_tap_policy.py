from pathlib import Path
from typing import Final

import pytest
from pydantic import BaseModel

from src.authorisation.tap_policy import policy_decline_code


class TapPolicyCase(BaseModel):
    """One row of the shared tap_policy vector: policy_decline_code's arguments and its answer."""

    name: str
    revoked: bool
    in_card_currency: bool
    amount: int
    per_tap_max: int | None
    daily_max: int | None
    day_total: int
    taps_per_hour: int | None
    hour_taps: int
    expected: int


class TapPolicyVector(BaseModel):
    """Cases pay-client's demo issuer must also pass, so it can't drift from the proven rules."""

    about: str
    cases: list[TapPolicyCase]


VECTOR: Final[TapPolicyVector] = TapPolicyVector.model_validate_json(
    (Path(__file__).parent / "tap_policy_vector.json").read_text()
)


@pytest.mark.parametrize("case", VECTOR.cases, ids=lambda case: case.name)
def test_policy_matches_the_shared_vector(case: TapPolicyCase) -> None:
    """Every vector row gets its ISO 8583 code (0 pass, 62, 57, 61, 65)."""
    # Arrange
    expected = case.expected

    # Act
    actual = policy_decline_code(
        case.revoked,
        case.in_card_currency,
        case.amount,
        case.per_tap_max,
        case.daily_max,
        case.day_total,
        case.taps_per_hour,
        case.hour_taps,
    )

    # Assert
    assert actual == expected
