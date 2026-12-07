import enum
import sqlite3
from datetime import date
from typing import Final

from pydantic import BaseModel
from pyemv import kd

# Reason: Visa test prefix 476173; starting here makes the first card 4761739001010010, the contract example
PAN_BODY_START: Final[int] = 476173900101001
PSN: Final[str] = "01"
VALIDITY_YEARS: Final[int] = 3


class CardProfile(enum.StrEnum):
    """Card application profiles pay-server can issue and verify."""

    VISA_CVN18 = "visa-cvn18"


class IssuedCard(BaseModel):
    """A newly issued card with its derived key (contract: POST /cards response)."""

    pan: str
    psn: str
    expiry: str
    profile: CardProfile
    mk_ac: str


class CardService:
    """Issues test cards and records them in SQLite so taps from unknown cards can be declined."""

    def __init__(self, db: sqlite3.Connection, imk: bytes) -> None:
        """Keep the connection and IMK, and create the cards table on first use."""
        self.db = db
        self.imk = imk
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS cards ("
            "pan TEXT NOT NULL, psn TEXT NOT NULL, expiry TEXT NOT NULL, profile TEXT NOT NULL, "
            # Reason: ATC of the last approved tap, so replays (ATC not higher) can be declined; NULL until the first one
            "last_atc INTEGER, "
            "PRIMARY KEY (pan, psn))"
        )

    def issue(self, today: date) -> IssuedCard:
        """
        Issue the next card in the PAN sequence and record it.

        Args:
            today: issue date, the card expires VALIDITY_YEARS later in the same month

        Returns:
            The card with its Option A MK_AC; the IMK itself never leaves the server
        """
        (issued,) = self.db.execute("SELECT COUNT(*) FROM cards").fetchone()
        body = str(PAN_BODY_START + issued)
        pan = body + _luhn_check_digit(body)
        expiry = f"{(today.year + VALIDITY_YEARS) % 100:02d}{today.month:02d}"
        card = IssuedCard(
            pan=pan,
            psn=PSN,
            expiry=expiry,
            profile=CardProfile.VISA_CVN18,
            mk_ac=kd.derive_icc_mk_a(self.imk, pan, PSN).hex().upper(),
        )
        with self.db:
            self.db.execute(
                "INSERT INTO cards (pan, psn, expiry, profile) VALUES (?, ?, ?, ?)",
                (card.pan, card.psn, card.expiry, card.profile.value),
            )
        return card

    def is_issued(self, pan: str, psn: str) -> bool:
        """Whether this server issued the card."""
        row = self.db.execute(
            "SELECT 1 FROM cards WHERE pan = ? AND psn = ?", (pan, psn)
        ).fetchone()
        return row is not None

    def last_approved_atc(self, pan: str, psn: str) -> int | None:
        """ATC of the card's last approved tap, None before its first approval."""
        (atc,) = self.db.execute(
            "SELECT last_atc FROM cards WHERE pan = ? AND psn = ?", (pan, psn)
        ).fetchone()
        return None if atc is None else int(atc)

    def record_approved_atc(self, pan: str, psn: str, atc: int) -> None:
        """Remember the ATC of an approved tap."""
        with self.db:
            self.db.execute(
                "UPDATE cards SET last_atc = ? WHERE pan = ? AND psn = ?",
                (atc, pan, psn),
            )


def _luhn_check_digit(body: str) -> str:
    """Luhn (mod 10) check digit for a PAN without its last digit."""
    # Reason: double every second digit from the right of the body, since the check digit will sit rightmost
    total = sum(
        (d * 2 - 9 if d * 2 > 9 else d * 2) if i % 2 == 0 else d
        for i, d in enumerate(int(c) for c in reversed(body))
    )
    return str((10 - total % 10) % 10)
