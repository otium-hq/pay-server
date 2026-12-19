import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.app_module import AppModule
from src.schema import SchemaMismatchError
from tests.app_client import TEST_IMK, TEST_OWNER_TOKEN, TEST_REGISTER_TOKEN, client


def test_healthcheck_endpoint(client: TestClient) -> None:
    """Test the healthcheck endpoint returns 'ok'."""
    # Arrange
    expected_text = "ok"

    # Act
    response = client.get("/")

    # Assert
    assert response.text == expected_text


def _app_module(db_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppModule:
    monkeypatch.setenv("PAY_IMK", TEST_IMK)
    monkeypatch.setenv("PAY_OWNER_TOKEN", TEST_OWNER_TOKEN)
    monkeypatch.setenv("PAY_REGISTER_TOKEN", TEST_REGISTER_TOKEN)
    app_module = AppModule()
    app_module.settings.db_path = db_path
    return app_module


def test_app_refuses_to_start_on_an_older_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A database from an older build (cards without last_atc) stops the app at startup."""
    # Arrange
    db_path = tmp_path / "cards.db"
    with sqlite3.connect(db_path) as old:
        old.execute(
            "CREATE TABLE cards (pan TEXT NOT NULL, psn TEXT NOT NULL, PRIMARY KEY (pan, psn))"
        )
    app_module = _app_module(db_path, monkeypatch)

    # Act / Assert
    with pytest.raises(SchemaMismatchError, match=r"cards\.db"):
        app_module.create_app()


def test_app_starts_again_on_its_own_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Restarting on the database this build made is accepted."""
    # Arrange
    expected_text = "ok"
    db_path = tmp_path / "cards.db"
    _app_module(db_path, monkeypatch).create_app()

    # Act
    response = TestClient(_app_module(db_path, monkeypatch).create_app()).get("/")

    # Assert
    assert response.text == expected_text


def test_app_names_a_missing_data_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a mounted data directory the app stops with an error naming it, not sqlite's bare one."""
    # Arrange
    app_module = _app_module(tmp_path / "data" / "pay-server.db", monkeypatch)

    # Act / Assert
    with pytest.raises(FileNotFoundError, match=r"data"):
        app_module.create_app()
