from fastapi.testclient import TestClient


def test_healthcheck_endpoint(client: TestClient) -> None:
    """Test the healthcheck endpoint returns 'ok'."""
    # Arrange
    expected_text = "ok"

    # Act
    response = client.get("/")

    # Assert
    assert response.text == expected_text
