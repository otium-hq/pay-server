from fastapi.testclient import TestClient

from src.card.test_card_service import Phone
from tests.phone import OWNER, PhoneClient
from tests.app_client import client, attesting_client


def test_post_cards_issues_a_card_without_key_material(client: TestClient) -> None:
    """The owner gets the first card of the sequence; no master key in the response."""
    # Arrange
    body = Phone().setup(attested=False).model_dump(mode="json")
    expected = {"pan": "4761739001010010", "psn": "01", "profile": "otium-hmac"}

    # Act
    response = client.post("/cards", json=body, headers=OWNER)

    # Assert
    actual = {k: v for k, v in response.json().items() if k != "expiry"}
    assert (response.status_code, actual) == (201, expected)


def test_post_cards_refuses_unattested_keys_when_attestation_is_on(
    attesting_client: TestClient,
) -> None:
    """A deployed pay-server only binds cards to keys attested under Google's roots."""
    # Arrange
    body = Phone().setup(attested=False).model_dump(mode="json")

    # Act
    response = attesting_client.post("/cards", json=body, headers=OWNER)

    # Assert
    assert response.status_code == 403


def test_post_cards_rejects_wrong_token(client: TestClient) -> None:
    """Without the owner token no card is issued."""
    # Arrange
    body = Phone().setup(attested=False).model_dump(mode="json")

    # Act
    response = client.post(
        "/cards", json=body, headers={"Authorization": "Bearer not-the-token"}
    )

    # Assert
    assert response.status_code == 401


def test_put_limits_and_revoke_need_the_owner_token(client: TestClient) -> None:
    """Owner controls refuse anyone else."""
    # Arrange
    pan = PhoneClient(client).pan
    wrong = {"Authorization": "Bearer not-the-token"}

    # Act
    actual = (
        client.put(
            f"/cards/{pan}/limits", json={"per_tap_max": "100"}, headers=wrong
        ).status_code,
        client.post(f"/cards/{pan}/revoke", headers=wrong).status_code,
    )

    # Assert
    assert actual == (401, 401)


def test_owner_controls_unknown_card_are_404(client: TestClient) -> None:
    """Limits and revocation only apply to cards pay-server issued."""
    # Arrange
    pan = "4761739001010010"

    # Act
    actual = (
        client.put(f"/cards/{pan}/limits", json={}, headers=OWNER).status_code,
        client.post(f"/cards/{pan}/revoke", headers=OWNER).status_code,
    )

    # Assert
    assert actual == (404, 404)
