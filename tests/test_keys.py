from datetime import UTC, datetime

from fastapi.testclient import TestClient

from tests.phone import OWNER, PhoneClient
from tests.app_client import client


def test_replenish_gives_a_new_card_five_keys(client: TestClient) -> None:
    """The phone's signed request gets the keys of ATCs 0001 to 0005."""
    # Arrange
    phone = PhoneClient(client)
    expected = (200, ["0001", "0002", "0003", "0004", "0005"])

    # Act
    response = phone.replenish()

    # Assert
    actual = (response.status_code, [key["atc"] for key in response.json()["keys"]])
    assert actual == expected


def test_replenish_refuses_a_replayed_request(client: TestClient) -> None:
    """The same signed request twice: the first tops up, the second is a replay."""
    # Arrange
    phone = PhoneClient(client)
    timestamp = str(int(datetime.now(UTC).timestamp()))
    expected = (200, 401)

    # Act
    actual = (
        phone.replenish(timestamp=timestamp).status_code,
        phone.replenish(timestamp=timestamp).status_code,
    )

    # Assert
    assert actual == expected


def test_replenish_refuses_another_phones_signature(client: TestClient) -> None:
    """Only the card's own sign key can replenish it."""
    # Arrange
    phone = PhoneClient(client)
    thief = PhoneClient(client)
    thief.pan = phone.pan

    # Act
    response = thief.replenish()

    # Assert
    assert response.status_code == 401


def test_replenish_refuses_a_revoked_card(client: TestClient) -> None:
    """A revoked card gets no more keys."""
    # Arrange
    phone = PhoneClient(client)
    client.post(f"/cards/{phone.pan}/revoke", headers=OWNER)

    # Act
    response = phone.replenish()

    # Assert
    assert response.status_code == 403


def test_replenish_of_unknown_card_is_401(client: TestClient) -> None:
    """No card, no key to check the signature with."""
    # Arrange
    phone = PhoneClient(client)
    phone.pan = "4761739001010028"

    # Act
    response = phone.replenish()

    # Assert
    assert response.status_code == 401
