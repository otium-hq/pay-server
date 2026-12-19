import hashlib
import hmac

from pyemv import kd

from src.authorisation.authorisation_models import EmvTags
from src.key.otium_hmac import cryptogram, derive_atc_key
from src.key.test_secure_key_wrapper import VECTOR


def test_cryptogram_matches_pay_client() -> None:
    """9F26 is HMAC-SHA256 over the 11 raw values, truncated to 8 bytes, as the phone's TEE computes it."""
    # Arrange
    tags = EmvTags.model_validate(
        dict(VECTOR.data_objects) | {"9F26": VECTOR.expected_9F26}
    )
    expected = VECTOR.expected_9F26

    # Act
    actual = cryptogram(bytes.fromhex(VECTOR.hmac_key), tags)

    # Assert
    assert actual.hex().upper() == expected


def test_derive_atc_key_is_hkdf_sha256_of_mk_ac() -> None:
    """Each ATC's key is HKDF-SHA256 (RFC 5869, no salt) of MK_AC with info pan|psn|atc."""
    # Arrange
    mk_ac = bytes.fromhex("2F02C8B0E9CBC7B05B5167F7A1CDE6E5")
    info = b"4761739001010010|01|0001"
    prk = hmac.new(bytes(32), mk_ac, hashlib.sha256).digest()
    expected = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

    # Act
    actual = derive_atc_key(mk_ac, "4761739001010010", "01", 1)

    # Assert
    assert actual == expected


def test_derivation_chain_matches_pay_client() -> None:
    """IMK -> MK_AC (EMV Option A) -> ATC key (HKDF), the chain pay-client's demo issuer ports."""
    # Arrange
    expected = (VECTOR.mk_ac, VECTOR.atc_key)

    # Act
    mk_ac = kd.derive_icc_mk_a(bytes.fromhex(VECTOR.imk), VECTOR.pan, VECTOR.psn)
    atc_key = derive_atc_key(mk_ac, VECTOR.pan, VECTOR.psn, VECTOR.atc)

    # Assert
    assert (mk_ac.hex().upper(), atc_key.hex().upper()) == expected
