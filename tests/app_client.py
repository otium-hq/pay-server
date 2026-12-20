"""Explicit app-client fixtures: test files import what they use."""

from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient

from src.app_module import AppModule

# Test secrets, never real ones
TEST_IMK: Final[str] = "0123456789ABCDEFFEDCBA9876543210"
TEST_OWNER_TOKEN: Final[str] = (
    "test-owner-token"  # noqa: S105  # test fixture, not a real secret
)
TEST_REGISTER_TOKEN: Final[str] = (
    "test-register-token"  # noqa: S105  # test fixture, not a real secret
)


def _client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, require_attestation: bool
) -> Iterator[TestClient]:
    monkeypatch.setenv("PAY_IMK", TEST_IMK)
    monkeypatch.setenv("PAY_OWNER_TOKEN", TEST_OWNER_TOKEN)
    monkeypatch.setenv("PAY_REGISTER_TOKEN", TEST_REGISTER_TOKEN)
    app_module = AppModule()
    app_module.settings.db_path = tmp_path / "cards.db"
    app_module.settings.require_attestation = require_attestation
    with TestClient(app_module.create_app()) as test_client:
        yield test_client


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """App client with test secrets, a fresh SQLite card registry, and attestation off like the loop."""
    yield from _client(tmp_path, monkeypatch, require_attestation=False)


@pytest.fixture
def attesting_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    """App client that requires Google-rooted attestation, like a deployed pay-server."""
    yield from _client(tmp_path, monkeypatch, require_attestation=True)
