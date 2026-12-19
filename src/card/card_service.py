import enum
import sqlite3
from datetime import date
from typing import Final

from pydantic import Base64Bytes, BaseModel

from src.attestation.attestation_service import verify_attested_key

# Reason: Visa test prefix 476173; starting here makes the first card 4761739001010010, the contract example
PAN_BODY_START: Final[int] = 476173900101001
PSN: Final[str] = "01"
VALIDITY_YEARS: Final[int] = 3


class CardProfile(enum.StrEnum):
    """Card application profiles pay-server can issue and verify."""

    OTIUM_HMAC = "otium-hmac"


class CardSetup(BaseModel):
    """POST /cards body: the phone's TEE keys and their attestation chains (contract 1)."""

    wrap_key: Base64Bytes
    attestation_chain: list[Base64Bytes]
    sign_key: Base64Bytes
    sign_attestation_chain: list[Base64Bytes]


class IssuedCard(BaseModel):
    """A newly issued card (contract 1: POST /cards response); no key material."""

    pan: str
    psn: str
    expiry: str
    profile: CardProfile


class CardLimits(BaseModel):
    """Owner limits, amounts in minor units; None means no limit (contract 1c)."""

    per_tap_max: int | None = None
    daily_max: int | None = None
    taps_per_hour: int | None = None


class CardRecord(BaseModel):
    """A card in the registry."""

    pan: str
    psn: str
    expiry: str
    profile: CardProfile
    wrap_key: bytes
    sign_key: bytes
    revoked: bool
    limits: CardLimits
    last_atc: int | None


class CardService:
    """Issues cards bound to a phone's TEE keys, and keeps their revocation, limits and last ATC."""

    def __init__(
        self, db: sqlite3.Connection, trusted_roots: list[bytes] | None
    ) -> None:
        """
        Keep the connection and create the cards table on first use.

        Args:
            db: the card registry
            trusted_roots: attestation roots the phone's keys must chain to; None turns attestation
                off, for the loop's software keys only
        """
        self.db = db
        self.trusted_roots = trusted_roots
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS cards ("
            "pan TEXT NOT NULL, psn TEXT NOT NULL, expiry TEXT NOT NULL, profile TEXT NOT NULL, "
            "wrap_key BLOB NOT NULL, sign_key BLOB NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, "
            "per_tap_max INTEGER, daily_max INTEGER, taps_per_hour INTEGER, "
            # Reason: ATC of the last tap whose cryptogram verified, its key is spent; NULL before the first
            "last_atc INTEGER, "
            "PRIMARY KEY (pan, psn))"
        )

    def issue(self, setup: CardSetup, today: date) -> IssuedCard:
        """
        Issue the next card in the PAN sequence, bound to the phone's attested keys.

        Args:
            setup: the phone's wrap and sign keys with their attestation chains
            today: issue date, the card expires VALIDITY_YEARS later in the same month

        Returns:
            The card; its keys stay on the server, the phone gets single-use keys via replenish

        Raises:
            AttestationError: when trusted roots are set and either key isn't attested by them
        """
        if self.trusted_roots is not None:
            verify_attested_key(
                setup.wrap_key, setup.attestation_chain, self.trusted_roots
            )
            verify_attested_key(
                setup.sign_key, setup.sign_attestation_chain, self.trusted_roots
            )
        (issued,) = self.db.execute("SELECT COUNT(*) FROM cards").fetchone()
        body = str(PAN_BODY_START + issued)
        card = IssuedCard(
            pan=body + _luhn_check_digit(body),
            psn=PSN,
            expiry=f"{(today.year + VALIDITY_YEARS) % 100:02d}{today.month:02d}",
            profile=CardProfile.OTIUM_HMAC,
        )
        with self.db:
            self.db.execute(
                "INSERT INTO cards (pan, psn, expiry, profile, wrap_key, sign_key) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    card.pan,
                    card.psn,
                    card.expiry,
                    card.profile.value,
                    setup.wrap_key,
                    setup.sign_key,
                ),
            )
        return card

    def card(self, pan: str) -> CardRecord | None:
        """The card with this PAN, None when we didn't issue it."""
        row = self.db.execute(
            "SELECT pan, psn, expiry, profile, wrap_key, sign_key, revoked, "
            "per_tap_max, daily_max, taps_per_hour, last_atc FROM cards WHERE pan = ?",
            (pan,),
        ).fetchone()
        if row is None:
            return None
        _, psn, expiry, profile, wrap_key, sign_key, revoked = row[:7]
        per_tap_max, daily_max, taps_per_hour, last_atc = row[7:]
        return CardRecord(
            pan=pan,
            psn=psn,
            expiry=expiry,
            profile=CardProfile(profile),
            wrap_key=wrap_key,
            sign_key=sign_key,
            revoked=bool(revoked),
            limits=CardLimits(
                per_tap_max=per_tap_max,
                daily_max=daily_max,
                taps_per_hour=taps_per_hour,
            ),
            last_atc=last_atc,
        )

    def revoke(self, pan: str) -> None:
        """Revoke the card; its next tap and replenish are declined."""
        with self.db:
            self.db.execute("UPDATE cards SET revoked = 1 WHERE pan = ?", (pan,))

    def set_limits(self, pan: str, limits: CardLimits) -> None:
        """Replace the card's limits."""
        with self.db:
            self.db.execute(
                "UPDATE cards SET per_tap_max = ?, daily_max = ?, taps_per_hour = ? "
                "WHERE pan = ?",
                (limits.per_tap_max, limits.daily_max, limits.taps_per_hour, pan),
            )

    def record_spent_atc(self, pan: str, atc: int) -> None:
        """Remember the ATC of a tap whose cryptogram verified: its key is used up."""
        with self.db:
            self.db.execute("UPDATE cards SET last_atc = ? WHERE pan = ?", (atc, pan))


def _luhn_check_digit(body: str) -> str:
    """Luhn (mod 10) check digit for a PAN without its last digit."""
    # Reason: double every second digit from the right of the body, since the check digit will sit rightmost
    total = sum(
        (d * 2 - 9 if d * 2 > 9 else d * 2) if i % 2 == 0 else d
        for i, d in enumerate(int(c) for c in reversed(body))
    )
    return str((10 - total % 10) % 10)
