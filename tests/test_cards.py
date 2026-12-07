from fastapi.testclient import TestClient

from tests.conftest import TEST_OWNER_TOKEN


def test_post_cards_issues_card(client: TestClient) -> None:
    """The owner gets the first card of the sequence with its derived MK_AC."""
    # Arrange
    headers = {"Authorization": f"Bearer {TEST_OWNER_TOKEN}"}

    # Act
    response = client.post("/cards", headers=headers)

    # Assert
    actual = (response.status_code, response.json()["pan"], response.json()["mk_ac"])
    expected = (201, "4761739001010010", "2F02C8B0E9CBC7B05B5167F7A1CDE6E5")
    assert actual == expected


def test_post_cards_rejects_wrong_token(client: TestClient) -> None:
    """Without the owner token no card is issued."""
    # Arrange
    headers = {"Authorization": "Bearer not-the-token"}

    # Act
    response = client.post("/cards", headers=headers)

    # Assert
    assert response.status_code == 401


def test_post_cards_rejects_missing_token(client: TestClient) -> None:
    """No Authorization header is unauthenticated too."""
    # Arrange
    headers: dict[str, str] = {}

    # Act
    response = client.post("/cards", headers=headers)

    # Assert
    assert response.status_code == 401
