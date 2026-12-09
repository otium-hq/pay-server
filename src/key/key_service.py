import base64
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Final

from pydantic import BaseModel
from pyemv import kd

from src.card.card_service import CardRecord
from src.key.otium_hmac import derive_atc_key
from src.key.request_signature import TIMESTAMP_WINDOW
from src.key.secure_key_wrapper import wrap_key

KEY_LIFETIME: Final[timedelta] = timedelta(hours=24)
KEYS_PER_PHONE: Final[int] = 5
# Reason: unlock, then tap within this window; the TEE enforces it (contract 1b)
AUTH_TIMEOUT_SECONDS: Final[int] = 60


class IssuedKey(BaseModel):
    """One single-use key for the phone (contract 1b), the ATC as 4 hex digits."""

    atc: str
    wrapped_key: str
    not_after: datetime


class KeyService:
    """Issues each card's single-use per-ATC keys, wrapped so only the card's phone can import them."""

    def __init__(self, db: sqlite3.Connection, imk: bytes) -> None:
        """Keep the connection and IMK, and create the keys table on first use."""
        self.db = db
        self.imk = imk
        # Reason: keys are re-derived from the IMK when needed, so only each ATC's expiry is stored
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS card_keys ("
            "pan TEXT NOT NULL, atc INTEGER NOT NULL, not_after INTEGER NOT NULL, "
            "PRIMARY KEY (pan, atc))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS replenish_requests ("
            "pan TEXT NOT NULL, timestamp INTEGER NOT NULL, PRIMARY KEY (pan, timestamp))"
        )

    def replenish(self, card: CardRecord, now: datetime) -> list[IssuedKey]:
        """
        Top the phone up to KEYS_PER_PHONE unexpired unspent keys.

        Args:
            card: the card to replenish, bound to the phone's wrap key
            now: issue time, keys expire KEY_LIFETIME later

        Returns:
            Only the new keys, ATCs after the highest one ever issued to the card
        """
        (held,) = self.db.execute(
            "SELECT COUNT(*) FROM card_keys WHERE pan = ? AND atc > ? AND not_after > ?",
            (card.pan, card.last_atc or 0, int(now.timestamp())),
        ).fetchone()
        (highest,) = self.db.execute(
            "SELECT COALESCE(MAX(atc), 0) FROM card_keys WHERE pan = ?", (card.pan,)
        ).fetchone()
        mk_ac = kd.derive_icc_mk_a(self.imk, card.pan, card.psn)
        not_after = now + KEY_LIFETIME
        keys = [
            IssuedKey(
                atc=f"{atc:04X}",
                wrapped_key=base64.b64encode(
                    wrap_key(
                        card.wrap_key,
                        derive_atc_key(mk_ac, card.pan, card.psn, atc),
                        AUTH_TIMEOUT_SECONDS,
                    )
                ).decode(),
                not_after=not_after,
            )
            for atc in range(highest + 1, highest + 1 + KEYS_PER_PHONE - held)
        ]
        with self.db:
            self.db.executemany(
                "INSERT INTO card_keys (pan, atc, not_after) VALUES (?, ?, ?)",
                [
                    (card.pan, int(key.atc, 16), int(not_after.timestamp()))
                    for key in keys
                ],
            )
        return keys

    def key_not_after(self, pan: str, atc: int) -> datetime | None:
        """Expiry of the card's key for this ATC, None when no key was issued for it."""
        row = self.db.execute(
            "SELECT not_after FROM card_keys WHERE pan = ? AND atc = ?", (pan, atc)
        ).fetchone()
        return None if row is None else datetime.fromtimestamp(row[0], UTC)

    def remember_request(self, pan: str, timestamp: int, now: datetime) -> bool:
        """
        Record a replenish request's timestamp; False when the card already used it (a replay).

        Args:
            pan: the card
            timestamp: the request's X-Otium-Timestamp, unix seconds
            now: the server's time, timestamps older than twice the window are forgotten
        """
        # Reason: anything this old is outside the timestamp window anyway, so it can't be replayed
        forget_before = int((now - 2 * TIMESTAMP_WINDOW).timestamp())
        with self.db:
            self.db.execute(
                "DELETE FROM replenish_requests WHERE timestamp < ?", (forget_before,)
            )
            inserted = self.db.execute(
                "INSERT OR IGNORE INTO replenish_requests (pan, timestamp) VALUES (?, ?)",
                (pan, timestamp),
            ).rowcount
        return inserted == 1
