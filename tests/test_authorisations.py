from fastapi.testclient import TestClient

from src.authorisation.test_authorisation_service import tap_request
from tests.phone import OWNER, REGISTER, PhoneClient
from tests.app_client import client


def test_tap_with_a_replenished_key_is_approved(client: TestClient) -> None:
    """Card setup, signed replenish, then a tap with ATC 1's key: approved."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()

    # Act
    response = phone.tap(1)

    # Assert
    assert response.json()["arc"] == "3030"


def test_replayed_tap_is_declined(client: TestClient) -> None:
    """The same ATC twice is 05."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()
    phone.tap(1)

    # Act
    response = phone.tap(1)

    # Assert
    assert response.json() == {"arc": "3035", "issuer_authentication_data": None}


def test_tap_after_revocation_is_declined(client: TestClient) -> None:
    """Revoking takes effect on the next tap: 62."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()
    client.post(f"/cards/{phone.pan}/revoke", headers=OWNER)

    # Act
    response = phone.tap(1)

    # Assert
    assert response.json()["arc"] == "3632"


def test_tap_over_the_owners_per_tap_limit_is_declined(client: TestClient) -> None:
    """The owner's limit set through the API applies: $10.00 over a $5.00 limit is 61."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()
    client.put(f"/cards/{phone.pan}/limits", json={"per_tap_max": "500"}, headers=OWNER)

    # Act
    response = phone.tap(1)

    # Assert
    assert response.json()["arc"] == "3631"


def test_tap_missing_a_cryptogram_input_is_refused(client: TestClient) -> None:
    """A DOL that doesn't carry every value 9F26 covers can't be checked: 422, not a decline."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()
    body = tap_request(phone.pan, 1, phone.keys[1]).model_dump(
        mode="json", by_alias=True
    )
    body["dol"] = {"tag": "8C", "value": "9F0206", "data": "000000001000"}

    # Act
    response = client.post("/authorisations", json=body, headers=REGISTER)

    # Assert
    assert response.status_code == 422


def test_post_authorisations_rejects_wrong_token(client: TestClient) -> None:
    """Only the register may ask for a decision."""
    # Arrange
    phone = PhoneClient(client)
    phone.replenish()
    body = tap_request(phone.pan, 1, phone.keys[1]).model_dump(
        mode="json", by_alias=True
    )
    headers = {"Authorization": "Bearer not-the-token"}

    # Act
    response = client.post("/authorisations", json=body, headers=headers)

    # Assert
    assert response.status_code == 401


def test_post_authorisations_rejects_missing_token(client: TestClient) -> None:
    """No Authorization header is unauthenticated too."""
    # Arrange
    headers: dict[str, str] = {}

    # Act
    response = client.post("/authorisations", json={}, headers=headers)

    # Assert
    assert response.status_code == 401
