import enum
import os
from typing import Final

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.key.der import explicit, integer, octet_string, sequence, set_of

# Reason: Keystore's importWrappedKey fixes MGF1 to SHA-1, it's not our choice
MGF1_DIGEST: Final[hashes.SHA1] = hashes.SHA1()  # noqa: S303  # nosec B303
# Reason: importWrappedKey's RSA step is OAEP SHA-256 with MGF1 SHA-1 (contract 1b)
TRANSPORT_OAEP: Final[padding.OAEP] = padding.OAEP(
    mgf=padding.MGF1(MGF1_DIGEST),
    algorithm=hashes.SHA256(),
    label=None,
)
TRANSPORT_KEY_BYTES: Final[int] = 32
GCM_IV_BYTES: Final[int] = 12
GCM_TAG_BYTES: Final[int] = 16
KEY_FORMAT_RAW: Final[int] = 3
WRAPPER_VERSION: Final[int] = 0


class KeyMintTag(enum.IntEnum):
    """KeyMint authorization tag numbers, as the [n] EXPLICIT tags of an AuthorizationList."""

    PURPOSE = 1
    ALGORITHM = 2
    KEY_SIZE = 3
    DIGEST = 5
    MIN_MAC_LENGTH = 8
    USAGE_COUNT_LIMIT = 405
    USER_AUTH_TYPE = 504
    AUTH_TIMEOUT = 505


PURPOSE_SIGN: Final[int] = 2
ALGORITHM_HMAC: Final[int] = 128
DIGEST_SHA_2_256: Final[int] = 4
# Reason: password | fingerprint, so unlocking the phone (PIN or biometric) authorises the tap
USER_AUTH_PASSWORD_OR_FINGERPRINT: Final[int] = 3
HMAC_KEY_BITS: Final[int] = 256


def key_description(auth_timeout_seconds: int) -> bytes:
    """
    DER KeyDescription of a single-use HMAC-SHA256 key; the TEE enforces exactly this list.

    Args:
        auth_timeout_seconds: how long after the user's unlock the key may be used

    Returns:
        DER of KeyDescription ::= SEQUENCE { keyFormat RAW, AuthorizationList }
    """
    authorizations = sequence(
        explicit(KeyMintTag.PURPOSE, set_of(integer(PURPOSE_SIGN))),
        explicit(KeyMintTag.ALGORITHM, integer(ALGORITHM_HMAC)),
        explicit(KeyMintTag.KEY_SIZE, integer(HMAC_KEY_BITS)),
        explicit(KeyMintTag.DIGEST, set_of(integer(DIGEST_SHA_2_256))),
        explicit(KeyMintTag.MIN_MAC_LENGTH, integer(HMAC_KEY_BITS)),
        explicit(KeyMintTag.USAGE_COUNT_LIMIT, integer(1)),
        explicit(KeyMintTag.USER_AUTH_TYPE, integer(USER_AUTH_PASSWORD_OR_FINGERPRINT)),
        explicit(KeyMintTag.AUTH_TIMEOUT, integer(auth_timeout_seconds)),
    )
    return sequence(integer(KEY_FORMAT_RAW), authorizations)


def seal_key(
    hmac_key: bytes, transport_key: bytes, iv: bytes, description: bytes
) -> bytes:
    """AES-256-GCM of the HMAC key under the transport key, AAD = DER(KeyDescription); ciphertext || tag."""
    # Reason: Keystore XORs the transport key with a masking key, which is all zeros here, so it's used as-is
    return AESGCM(transport_key).encrypt(iv, hmac_key, description)


def wrap_key(wrap_key_der: bytes, hmac_key: bytes, auth_timeout_seconds: int) -> bytes:
    """
    Keystore SecureKeyWrapper of one HMAC key, importable only by the phone that holds the wrap key.

    Args:
        wrap_key_der: the phone's RSA PURPOSE_WRAP_KEY public key, SubjectPublicKeyInfo DER
        hmac_key: the 32-byte key to import
        auth_timeout_seconds: AUTH_TIMEOUT of the imported key

    Returns:
        DER SecureKeyWrapper { version, encryptedTransportKey, iv, KeyDescription, encryptedKey, tag }
    """
    phone_key = serialization.load_der_public_key(wrap_key_der)
    if not isinstance(phone_key, rsa.RSAPublicKey):
        raise TypeError("The wrap key must be an RSA public key")
    transport_key = os.urandom(TRANSPORT_KEY_BYTES)
    iv = os.urandom(GCM_IV_BYTES)
    description = key_description(auth_timeout_seconds)
    sealed = seal_key(hmac_key, transport_key, iv, description)
    return sequence(
        integer(WRAPPER_VERSION),
        octet_string(phone_key.encrypt(transport_key, TRANSPORT_OAEP)),
        octet_string(iv),
        description,
        octet_string(sealed[:-GCM_TAG_BYTES]),
        octet_string(sealed[-GCM_TAG_BYTES:]),
    )
