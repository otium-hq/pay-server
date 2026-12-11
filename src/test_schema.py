import sqlite3

import pytest

from src.schema import SchemaMismatchError, require_schema


def _db(*ddl: str) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    for statement in ddl:
        db.execute(statement)
    return db


def test_require_schema_accepts_the_same_tables() -> None:
    """A database this build made passes."""
    # Arrange
    actual = _db("CREATE TABLE cards (pan TEXT, last_atc INTEGER)")
    expected = _db("CREATE TABLE cards (pan TEXT, last_atc INTEGER)")

    # Act
    require_schema(actual, expected, "cards.db")

    # Assert: no SchemaMismatchError


def test_require_schema_refuses_an_older_table() -> None:
    """A table missing a column this build adds is refused, naming the file."""
    # Arrange
    actual = _db("CREATE TABLE cards (pan TEXT)")
    expected = _db("CREATE TABLE cards (pan TEXT, last_atc INTEGER)")

    # Act / Assert
    with pytest.raises(SchemaMismatchError, match=r"cards\.db"):
        require_schema(actual, expected, "cards.db")
