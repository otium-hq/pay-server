from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import BaseModel

from src.key.der import read_children
from src.key.secure_key_wrapper import key_description, seal_key, wrap_key

# Reason: Keystore's importWrappedKey fixes MGF1 to SHA-1, it's not our choice
MGF1_DIGEST: Final[hashes.SHA1] = hashes.SHA1()  # noqa: S303  # nosec B303
# Reason: spelled out here, not imported, so a wrong OAEP in the wrapper can't pass by agreeing with itself
KEYSTORE_OAEP: Final[padding.OAEP] = padding.OAEP(
    mgf=padding.MGF1(MGF1_DIGEST),
    algorithm=hashes.SHA256(),
    label=None,
)


class OtiumHmacVector(BaseModel):
    """pay-client's reference vector for otium-hmac keys (contracts 1b and 2)."""

    hmac_key: str
    data_objects: list[tuple[str, str]]
    expected_9F26: str  # noqa: N815  # field name from the shared vector file
    auth_timeout_seconds: int
    key_description_der: str
    transport_key: str
    iv: str
    encrypted_key: str
    tag: str
    imk: str
    pan: str
    psn: str
    atc: int
    mk_ac: str
    atc_key: str


VECTOR: Final[OtiumHmacVector] = OtiumHmacVector.model_validate_json(
    (Path(__file__).parent / "otium_hmac_vector.json").read_text()
)


def test_key_description_matches_pay_client() -> None:
    """The authorization list the TEE enforces is byte for byte what pay-client expects."""
    # Arrange
    expected = VECTOR.key_description_der

    # Act
    actual = key_description(VECTOR.auth_timeout_seconds).hex().upper()

    # Assert
    assert actual == expected


def test_seal_key_matches_pay_client() -> None:
    """The deterministic AES-GCM half of the envelope matches the reference."""
    # Arrange
    expected = VECTOR.encrypted_key + VECTOR.tag

    # Act
    actual = seal_key(
        hmac_key=bytes.fromhex(VECTOR.hmac_key),
        transport_key=bytes.fromhex(VECTOR.transport_key),
        iv=bytes.fromhex(VECTOR.iv),
        description=bytes.fromhex(VECTOR.key_description_der),
    )

    # Assert
    assert actual.hex().upper() == expected


def test_wrap_key_transport_key_opens_with_the_phones_wrap_key() -> None:
    """Only the phone's wrap key recovers the transport key, which opens the sealed HMAC key."""
    # Arrange
    phone_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrap_key_der = phone_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    hmac_key = bytes.fromhex(VECTOR.hmac_key)

    # Act
    wrapper = wrap_key(wrap_key_der, hmac_key, VECTOR.auth_timeout_seconds)

    # Assert
    _, encrypted_transport_key, iv, description, encrypted_key, tag = read_children(
        wrapper
    )
    transport_key = phone_key.decrypt(encrypted_transport_key.value, KEYSTORE_OAEP)
    actual = seal_key(hmac_key, transport_key, iv.value, description.encoded)
    assert actual == encrypted_key.value + tag.value
