import enum
from itertools import pairwise
from pathlib import Path
from typing import Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from src.key.der import read_children

# Reason: lab-only constant (contract 1); a server nonce from GET /cards/challenge replaces it before a real issuer
ATTESTATION_CHALLENGE: Final[bytes] = b"otium-pay-card-setup"
KEY_DESCRIPTION_OID: Final[x509.ObjectIdentifier] = x509.ObjectIdentifier(
    "1.3.6.1.4.1.11129.2.1.17"
)
# Reason: positions in the attestation KeyDescription SEQUENCE (Android key attestation schema, all versions)
SECURITY_LEVEL_INDEX: Final[int] = 1
CHALLENGE_INDEX: Final[int] = 4
GOOGLE_ROOTS_PEM: Final[Path] = Path(__file__).parent / "google_attestation_roots.pem"


class SecurityLevel(enum.IntEnum):
    """Where Keystore holds the key (KeyMint SecurityLevel)."""

    SOFTWARE = 0
    TRUSTED_ENVIRONMENT = 1
    STRONG_BOX = 2


class AttestationError(ValueError):
    """The key isn't proven to live in the phone's TEE."""


def google_attestation_roots() -> list[bytes]:
    """SubjectPublicKeyInfo DER of Google's hardware attestation roots (https://android.googleapis.com/attestation/root)."""
    certs = x509.load_pem_x509_certificates(GOOGLE_ROOTS_PEM.read_bytes())
    return [_spki(cert) for cert in certs]


def verify_attested_key(
    public_key_der: bytes, chain: list[bytes], trusted_roots: list[bytes]
) -> None:
    """
    Check that a Keystore key was generated in the phone's TEE for pay-server's challenge.

    Verified boot state isn't required: OTIUM phones may report an unlocked bootloader (key design),
    so binding is one control among limits and revocation, not the only one.

    Args:
        public_key_der: the key the card gets bound to, SubjectPublicKeyInfo DER
        chain: the attestation certificates, DER, leaf first and root last
        trusted_roots: SubjectPublicKeyInfo DER of the accepted roots

    Raises:
        AttestationError: on any check that fails
    """
    if not chain:
        raise AttestationError("No attestation chain")
    certs = [x509.load_der_x509_certificate(der) for der in chain]
    for cert, issuer in pairwise(certs):
        try:
            cert.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature) as err:
            raise AttestationError(
                f"{cert.subject.rfc4514_string()} isn't signed by the next certificate"
            ) from err
    if _spki(certs[-1]) not in trusted_roots:
        raise AttestationError("The chain doesn't end at a trusted root")
    leaf = certs[0]
    if _spki(leaf) != public_key_der:
        raise AttestationError("The attestation certifies another key")
    try:
        extension = leaf.extensions.get_extension_for_oid(KEY_DESCRIPTION_OID).value
    except x509.ExtensionNotFound as err:
        raise AttestationError("The leaf has no key attestation") from err
    if not isinstance(extension, x509.UnrecognizedExtension):
        raise AttestationError("Unexpected key attestation extension type")
    description = read_children(extension.value)
    if description[CHALLENGE_INDEX].value != ATTESTATION_CHALLENGE:
        raise AttestationError("The attestation answers another challenge")
    level = int.from_bytes(description[SECURITY_LEVEL_INDEX].value, "big")
    if level == SecurityLevel.SOFTWARE:
        raise AttestationError("The key isn't held in the TEE")


def _spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
