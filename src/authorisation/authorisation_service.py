import hmac
from datetime import datetime, timedelta
from typing import Final

from pyemv import kd
from pyemv.cvn import VisaCVN18

from src.authorisation.authorisation_models import (
    Arc,
    AuthorisationRequest,
    AuthorisationResponse,
)
from src.authorisation.tap_policy import policy_decline_code
from src.card.card_service import CardRecord, CardService
from src.key.key_service import KeyService
from src.key.otium_hmac import cryptogram, derive_atc_key

# Reason: the CSU has no card-status updates to carry yet, so it's all zeros (contract 2)
CSU: Final[str] = "00000000"
CARD_CURRENCY: Final[str] = "0840"  # USD, ISO 4217
DAILY_WINDOW: Final[timedelta] = timedelta(hours=24)
HOURLY_WINDOW: Final[timedelta] = timedelta(hours=1)
# ISO 8583 codes policy_decline_code returns, 0 (pass) has no ARC
POLICY_ARCS: Final[dict[int, Arc]] = {
    62: Arc.RESTRICTED_CARD,
    57: Arc.NOT_PERMITTED,
    61: Arc.OVER_AMOUNT_LIMIT,
    65: Arc.OVER_FREQUENCY_LIMIT,
}


class AuthorisationService:
    """Issuer decisions for taps: a single-use key per ATC, then revocation, currency and the owner's limits."""

    def __init__(self, cards: CardService, keys: KeyService, imk: bytes) -> None:
        """Keep the registries and IMK, and create the approvals table the limits are counted from."""
        self.cards = cards
        self.keys = keys
        self.imk = imk
        self.db = cards.db
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS approvals ("
            "pan TEXT NOT NULL, atc INTEGER NOT NULL, amount INTEGER NOT NULL, "
            "approved_at INTEGER NOT NULL)"
        )

    def authorise(
        self, request: AuthorisationRequest, now: datetime
    ) -> AuthorisationResponse:
        """
        Decide one tap (contract 2); every decline has its own ARC, see Arc.

        Args:
            request: the register's tap check
            now: the server's time, for key expiry and the rolling limits

        Returns:
            Approval with a CVN 18 Method 2 ARPC, or a decline without one
        """
        card = self.cards.card(request.pan)
        if card is None or card.psn != request.psn:
            return _decline(Arc.DECLINED)
        atc = int(request.tags.tag_9f36, 16)
        not_after = self.keys.key_not_after(card.pan, atc)
        if not_after is None or now >= not_after:
            return _decline(Arc.KEY_EXPIRED)
        if card.last_atc is not None and atc <= card.last_atc:
            return _decline(Arc.DECLINED)
        mk_ac = kd.derive_icc_mk_a(self.imk, card.pan, card.psn)
        key = derive_atc_key(mk_ac, card.pan, card.psn, atc)
        if not hmac.compare_digest(
            cryptogram(key, request.tags), bytes.fromhex(request.tags.tag_9f26)
        ):
            return _decline(Arc.DECLINED)
        # Reason: the TEE allows one use per key, so a genuine tap spends it whatever the decision;
        # a failed cryptogram doesn't, or a forged tap could burn the phone's keys
        self.cards.record_spent_atc(card.pan, atc)
        amount = int(request.tags.tag_9f02)
        arc = self._policy_decline(card, request, amount, now)
        if arc is not None:
            return _decline(arc)
        with self.db:
            self.db.execute(
                "INSERT INTO approvals (pan, atc, amount, approved_at) VALUES (?, ?, ?, ?)",
                (card.pan, atc, amount, int(now.timestamp())),
            )
        arpc = VisaCVN18(
            self.imk, self.imk, self.imk, card.pan, card.psn
        ).generate_arpc(
            tag_9f26=bytes.fromhex(request.tags.tag_9f26),
            tag_9f36=bytes.fromhex(request.tags.tag_9f36),
            csu=bytes.fromhex(CSU),
        )
        return AuthorisationResponse(
            approved=True, arc=Arc.APPROVED, arpc=arpc.hex().upper(), csu=CSU
        )

    def _policy_decline(
        self,
        card: CardRecord,
        request: AuthorisationRequest,
        amount: int,
        now: datetime,
    ) -> Arc | None:
        """The ARC of the first issuer rule a genuine tap breaks, None when it passes them all."""
        limits = card.limits
        day_total, _ = self._approved_since(card.pan, now - DAILY_WINDOW)
        _, hour_taps = self._approved_since(card.pan, now - HOURLY_WINDOW)
        code = policy_decline_code(
            card.revoked,
            request.tags.tag_5f2a == CARD_CURRENCY,
            amount,
            limits.per_tap_max,
            limits.daily_max,
            day_total,
            limits.taps_per_hour,
            hour_taps,
        )
        return POLICY_ARCS.get(code)

    def _approved_since(self, pan: str, since: datetime) -> tuple[int, int]:
        """Total amount and number of the card's approvals after `since`."""
        total, count = self.db.execute(
            "SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM approvals "
            "WHERE pan = ? AND approved_at > ?",
            (pan, int(since.timestamp())),
        ).fetchone()
        return int(total), int(count)


def _decline(arc: Arc) -> AuthorisationResponse:
    return AuthorisationResponse(approved=False, arc=arc, arpc=None, csu=None)
