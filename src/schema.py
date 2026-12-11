"""Refuse to start on a database whose schema isn't the one this build creates."""

import sqlite3
from typing import Final

# Reason: CREATE TABLE IF NOT EXISTS keeps an old table's shape, so the stored DDL is the truth
SCHEMA_QUERY: Final[str] = (
    "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name"
)


class SchemaMismatchError(RuntimeError):
    """The database was made by another build; there's no migration, so it has to be reset."""


def require_schema(
    actual: sqlite3.Connection, expected: sqlite3.Connection, db_path: str
) -> None:
    """
    Compare the database's schema with a fresh one this build created.

    Args:
        actual: the database the app will use, after its CREATE TABLE IF NOT EXISTS ran
        expected: an empty database the same services just created their tables in
        db_path: named in the error so the operator knows which file to reset

    Raises:
        SchemaMismatchError: when any table or index differs
    """
    found = actual.execute(SCHEMA_QUERY).fetchall()
    wanted = expected.execute(SCHEMA_QUERY).fetchall()
    if found != wanted:
        raise SchemaMismatchError(
            f"{db_path} has a schema this build doesn't create; there are no migrations, "
            f"so delete it to start fresh. Found {found}, expected {wanted}"
        )
