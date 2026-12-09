from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.x509.oid import NameOID

from src.attestation.attestation_service import (
    ATTESTATION_CHALLENGE,
    AttestationError,
    SecurityLevel,
    google_attestation_roots,
    verify_attested_key,
)
from src.key.der import integer, octet_string, sequence, tlv

KEY_DESCRIPTION_OID: Final[x509.ObjectIdentifier] = x509.ObjectIdentifier(
    "1.3.6.1.4.1.11129.2.1.17"
)
ENUMERATED: Final[bytes] = b"\x0a"


def _spki(key: CertificatePublicKeyTypes) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _key_description(challenge: bytes, level: SecurityLevel) -> bytes:
    """Attestation KeyDescription with empty authorization lists, enough for what pay-server reads."""
    return sequence(
        integer(300),
        tlv(ENUMERATED, bytes([level])),
        integer(300),
        tlv(ENUMERATED, bytes([level])),
        octet_string(challenge),
        octet_string(b""),
        sequence(),
        sequence(),
    )


def _cert(
    subject: str,
    public_key: CertificatePublicKeyTypes,
    issuer: str,
    issuer_key: ec.EllipticCurvePrivateKey,
    extension: bytes | None = None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
    )
    if extension is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(KEY_DESCRIPTION_OID, extension), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


class Chain:
    """A phone key attested by a test root, like a TEE attests a Keystore key."""

    def __init__(
        self,
        challenge: bytes = ATTESTATION_CHALLENGE,
        level: SecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT,
        phone_key: CertificatePublicKeyTypes | None = None,
        root_key: ec.EllipticCurvePrivateKey | None = None,
    ) -> None:
        self.root_key = root_key or ec.generate_private_key(ec.SECP256R1())
        self.phone_key = (
            phone_key or ec.generate_private_key(ec.SECP256R1()).public_key()
        )
        root = _cert("root", self.root_key.public_key(), "root", self.root_key)
        leaf = _cert(
            "Android Keystore Key",
            self.phone_key,
            "root",
            self.root_key,
            _key_description(challenge, level),
        )
        self.certs = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, root)]
        self.key = _spki(self.phone_key)
        self.roots = [_spki(self.root_key.public_key())]


def test_accepts_a_tee_key_attested_by_a_trusted_root() -> None:
    """A Keystore key with our challenge, attested in the TEE under a trusted root, is accepted."""
    # Arrange
    chain = Chain()

    # Act
    actual = verify_attested_key(chain.key, chain.certs, chain.roots)

    # Assert
    assert actual is None


def test_rejects_an_untrusted_root() -> None:
    """A chain that ends anywhere but a trusted root proves nothing."""
    # Arrange
    chain = Chain()
    other_roots = Chain().roots

    # Act / Assert
    with pytest.raises(AttestationError, match="trusted root"):
        verify_attested_key(chain.key, chain.certs, other_roots)


def test_rejects_a_key_the_leaf_does_not_certify() -> None:
    """The attested key must be the key the card is bound to."""
    # Arrange
    chain = Chain()
    other_key = Chain().key

    # Act / Assert
    with pytest.raises(AttestationError, match="key"):
        verify_attested_key(other_key, chain.certs, chain.roots)


def test_rejects_another_challenge() -> None:
    """The attestation must answer pay-server's challenge."""
    # Arrange
    chain = Chain(challenge=b"someone-else")

    # Act / Assert
    with pytest.raises(AttestationError, match="challenge"):
        verify_attested_key(chain.key, chain.certs, chain.roots)


def test_rejects_a_software_key() -> None:
    """A key outside the TEE could be copied off a rooted phone."""
    # Arrange
    chain = Chain(level=SecurityLevel.SOFTWARE)

    # Act / Assert
    with pytest.raises(AttestationError, match="TEE"):
        verify_attested_key(chain.key, chain.certs, chain.roots)


def test_rejects_an_empty_chain() -> None:
    """No chain, no attestation."""
    # Arrange
    chain = Chain()

    # Act / Assert
    with pytest.raises(AttestationError, match="chain"):
        verify_attested_key(chain.key, [], chain.roots)


def test_rejects_a_forged_link() -> None:
    """Each certificate must be signed by the next one."""
    # Arrange
    chain = Chain()
    forged = Chain()
    certs = [chain.certs[0], forged.certs[1]]

    # Act / Assert
    with pytest.raises(AttestationError, match="signed"):
        verify_attested_key(chain.key, certs, forged.roots)


def test_google_attestation_roots_load() -> None:
    """Both Google roots, the RSA one and Key Attestation CA1, are trusted for real phones."""
    # Arrange
    expected = 2

    # Act
    actual = len(google_attestation_roots())

    # Assert
    assert actual == expected
