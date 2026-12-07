from fastapi.testclient import TestClient

from src.authorisation.test_authorisation_service import (
    CAPTURED_REQUEST,
    CONTACT_REQUEST,
)
from tests.conftest import TEST_OWNER_TOKEN


def test_post_authorisations_approves_issued_card(client: TestClient) -> None:
    """A tap from a card issued via /cards gets the ARPC the simulator card accepted."""
    # Arrange
    client.post("/cards", headers={"Authorization": f"Bearer {TEST_OWNER_TOKEN}"})
    expected = {"approved": True, "arc": "3030", "arpc": "FBF8F182", "csu": "00000000"}

    # Act
    response = client.post("/authorisations", json=CONTACT_REQUEST)

    # Assert
    assert response.json() == expected


def test_post_authorisations_declines_unissued_card(client: TestClient) -> None:
    """The same tap is declined when the server never issued the card."""
    # Arrange
    expected = {"approved": False, "arc": "3035", "arpc": None, "csu": None}

    # Act
    response = client.post("/authorisations", json=CONTACT_REQUEST)

    # Assert
    assert response.json() == expected


def test_post_authorisations_approves_pay_client_tap(client: TestClient) -> None:
    """A qVSDC tap from a card personalised like pay-client does is approved; emvpt only uses the decision."""
    # Arrange
    client.post("/cards", headers={"Authorization": f"Bearer {TEST_OWNER_TOKEN}"})
    expected = (True, "3030")

    # Act
    response = client.post("/authorisations", json=CAPTURED_REQUEST)

    # Assert
    actual = (response.json()["approved"], response.json()["arc"])
    assert actual == expected
