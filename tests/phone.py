import base64
from datetime import UTC, datetime
from typing import cast

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from httpx import Response

from src.authorisation.test_authorisation_service import tap_request
from src.card.test_card_service import Phone
from src.key.test_key_service import unwrap
from tests.app_client import TEST_OWNER_TOKEN, TEST_REGISTER_TOKEN

OWNER: dict[str, str] = {"Authorization": f"Bearer {TEST_OWNER_TOKEN}"}
REGISTER: dict[str, str] = {"Authorization": f"Bearer {TEST_REGISTER_TOKEN}"}


class PhoneClient:
    """pay-client against the API: sets up a card, replenishes signed, taps with its keys."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.phone = Phone()
        self.keys: dict[int, bytes] = {}
        response = client.post(
            "/cards",
            json=self.phone.setup(attested=False).model_dump(mode="json"),
            headers=OWNER,
        )
        self.pan: str = response.json()["pan"]

    def replenish(self, timestamp: str | None = None, body: str = "{}") -> Response:
        """Signed POST /cards/{pan}/keys; keeps the unwrapped keys like the TEE would."""
        path = f"/cards/{self.pan}/keys"
        timestamp = timestamp or str(int(datetime.now(UTC).timestamp()))
        signature = self.phone.sign_private_key.sign(
            f"POST|{path}|{timestamp}|{body}".encode(), ec.ECDSA(hashes.SHA256())
        )
        # Reason: ty can't see through starlette's TestClient, which returns httpx Responses
        response = cast(
            Response,
            self.client.post(
                path,
                content=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Otium-Timestamp": timestamp,
                    "X-Otium-Signature": base64.b64encode(signature).decode(),
                },
            ),
        )
        if response.status_code == 200:
            for key in response.json()["keys"]:
                self.keys[int(key["atc"], 16)] = unwrap(self.phone, key["wrapped_key"])
        return response

    def tap(self, atc: int) -> Response:
        """POST /authorisations for a purchase made with the held key of this ATC."""
        request = tap_request(self.pan, atc, self.keys[atc])
        return cast(
            Response,
            self.client.post(
                "/authorisations",
                json=request.model_dump(mode="json", by_alias=True),
                headers=REGISTER,
            ),
        )
