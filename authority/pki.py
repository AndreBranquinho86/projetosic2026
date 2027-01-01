"""Certificate creation and validation for the SecureLabBLE development PKI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from common.crypto import CryptoError, load_private_key_pem
from device.constants import KNOWN_ROLES

# Keep certificate IDs and EKUs aligned with the shared handshake profiles.
HEX128_RE = re.compile(r"[0-9a-f]{32}")
CERTIFICATE_PROFILES = {
    "user-client": (ExtendedKeyUsageOID.CLIENT_AUTH,),
    "device": (ExtendedKeyUsageOID.SERVER_AUTH,),
    "gateway": (ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH),
    "policy-authority": (ExtendedKeyUsageOID.CODE_SIGNING,),
}
IDENTIFIED_PROFILES = frozenset({"user-client", "device", "gateway"})


class AuthorityError(ValueError):
    """Raised when PKI input is invalid or certificate validation fails."""


# --- P-256 key and key-pair checks -------------------------------------------

def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _validate_validity_days(days: int, *, maximum: int) -> None:
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= maximum:
        raise AuthorityError(f"Validity must be between 1 and {maximum} days.")


def _check_p256_key(key: object) -> ec.EllipticCurvePrivateKey:
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise AuthorityError("Only ECDSA P-256 private keys are supported.")
    return key


def validate_signing_key(key: object) -> ec.EllipticCurvePrivateKey:
    """Ensure a key is compatible with SecureLabBLE's ECDSA P-256 signatures."""
    return _check_p256_key(key)


def _check_public_key(cert: x509.Certificate) -> ec.EllipticCurvePublicKey:
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise AuthorityError("Certificate must contain an ECDSA P-256 public key.")
    return key


def _check_key_pair(key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
    encoding = serialization.Encoding.DER
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(encoding, fmt) != cert.public_key().public_bytes(
        encoding, fmt
    ):
        raise AuthorityError("Private key does not match the certificate.")


def validate_certificate_keypair(
    cert: x509.Certificate,
    key: ec.EllipticCurvePrivateKey,
) -> None:
    """Ensure a private key corresponds to the public key in a certificate."""
    _check_key_pair(_check_p256_key(key), cert)


# --- Root CA validation and creation -----------------------------------------

def _validate_ca_certificate(
    cert: x509.Certificate,
    *,
    key: ec.EllipticCurvePrivateKey | None = None,
    now: datetime | None = None,
) -> None:
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        raise AuthorityError("Validation time must include a timezone.")
    ref = ref.astimezone(timezone.utc)
    if not cert.not_valid_before_utc <= ref <= cert.not_valid_after_utc:
        raise AuthorityError("CA certificate is outside its validity period.")
    if cert.subject != cert.issuer:
        raise AuthorityError("Only a self-signed root CA may issue certificates.")
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise AuthorityError("CA certificate lacks required constraints or key usage.") from exc
    if not constraints.ca or not usage.key_cert_sign:
        raise AuthorityError("Issuer certificate is not authorized to issue certificates.")
    public_key = _check_public_key(cert)
    try:
        public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    except InvalidSignature as exc:
        raise AuthorityError("CA self-signature is invalid.") from exc
    if key is not None:
        _check_key_pair(key, cert)


def create_ca(
    common_name: str = "SecureLabBLE Root CA",
    *,
    validity_days: int = 3650,
    now: datetime | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Create a self-signed root CA. Its private key should be kept offline."""
    _validate_validity_days(validity_days, maximum=7300)
    if not isinstance(common_name, str) or not common_name.strip() or len(common_name) > 64:
        raise AuthorityError("CA common name must contain 1 to 64 characters.")
    key = generate_private_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip())])
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        raise AuthorityError("Certificate creation time must include a timezone.")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        # Allow five minutes of clock skew when a freshly issued cert is checked.
        .not_valid_before(ref.astimezone(timezone.utc) - timedelta(minutes=5))
        .not_valid_after(ref.astimezone(timezone.utc) + timedelta(days=validity_days))
        # A path length of zero permits leaf certificates but no intermediate CAs.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


# --- Leaf certificate issuance -----------------------------------------------

def issue_certificate(
    issuer_cert: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    identity: str,
    profile: str,
    *,
    roles: tuple[str, ...] | list[str] = (),
    validity_days: int = 365,
    now: datetime | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Issue one profile-bound leaf certificate directly from the root CA."""
    _validate_validity_days(validity_days, maximum=825)
    issuer_key = _check_p256_key(issuer_key)
    _check_key_pair(issuer_key, issuer_cert)
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        raise AuthorityError("Certificate creation time must include a timezone.")
    # Only the configured self-signed root may issue certificates in this profile.
    _validate_ca_certificate(issuer_cert, key=issuer_key, now=ref)
    if profile not in CERTIFICATE_PROFILES:
        raise AuthorityError(f"Unsupported certificate profile: {profile!r}.")
    if not isinstance(identity, str) or not identity.strip() or len(identity) > 128:
        raise AuthorityError("Certificate identity must contain 1 to 128 characters.")
    identity = identity.strip().lower()
    if profile in IDENTIFIED_PROFILES and not HEX128_RE.fullmatch(identity):
        raise AuthorityError(
            f"{profile} identity must be a lowercase 128-bit hexadecimal identifier."
        )
    if not isinstance(roles, (list, tuple)) or any(not isinstance(role, str) for role in roles):
        raise AuthorityError("Certificate roles must be a list of strings.")
    normalized_roles = tuple(dict.fromkeys(roles))
    if profile == "user-client":
        if not normalized_roles or any(role not in KNOWN_ROLES for role in normalized_roles):
            raise AuthorityError("A user-client certificate needs one or more recognized roles.")
    elif normalized_roles:
        raise AuthorityError("Roles may only be assigned to user-client certificates.")

    # The handshake reads IDs from CN/SAN and roles from OU attributes.
    subject_attributes = [x509.NameAttribute(NameOID.COMMON_NAME, identity)]
    subject_attributes.extend(
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"role:{role}")
        for role in normalized_roles
    )
    key = generate_private_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(subject_attributes))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ref.astimezone(timezone.utc) - timedelta(minutes=5))
        .not_valid_after(ref.astimezone(timezone.utc) + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(list(CERTIFICATE_PROFILES[profile])),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(f"urn:securelabble:{profile}/{identity}")]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )
    return key, cert


# --- Certificate identity and role extraction --------------------------------

def certificate_identity(cert: x509.Certificate) -> str:
    """Extract the single 128-bit identity from a user/device/gateway certificate."""
    values = [
        attribute.value.lower()
        for attribute in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ]
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        values.extend(
            value.lower()
            for value in san.get_values_for_type(x509.UniformResourceIdentifier)
        )
        values.extend(
            value.lower() for value in san.get_values_for_type(x509.DNSName)
        )
    except x509.ExtensionNotFound:
        pass
    # Accept the final ID component of the supported CN/SAN naming forms.
    identities = {
        value.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        for value in values
        if HEX128_RE.fullmatch(value.rsplit("/", 1)[-1].rsplit(":", 1)[-1])
    }
    if len(identities) != 1:
        raise AuthorityError("Certificate must contain exactly one 128-bit identity.")
    return next(iter(identities))


def certificate_roles(cert: x509.Certificate) -> tuple[str, ...]:
    """Extract roles encoded in the provisional OU=role:<role> profile."""
    ous = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    roles = [attribute.value[5:] for attribute in ous if attribute.value.startswith("role:")]
    if len(roles) != len(ous) or any(role not in KNOWN_ROLES for role in roles):
        raise AuthorityError("Certificate has malformed or unrecognized role attributes.")
    return tuple(dict.fromkeys(roles))


# --- Leaf certificate validation ---------------------------------------------

def validate_certificate(
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    profile: str,
    *,
    identity: str | None = None,
    now: datetime | None = None,
) -> None:
    """Validate a directly-issued certificate, profile, identity, dates and key usage."""
    if profile not in CERTIFICATE_PROFILES:
        raise AuthorityError(f"Unsupported certificate profile: {profile!r}.")
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        raise AuthorityError("Validation time must include a timezone.")
    ref = ref.astimezone(timezone.utc)
    for label, candidate in (("certificate", cert), ("issuer", issuer_cert)):
        if not candidate.not_valid_before_utc <= ref <= candidate.not_valid_after_utc:
            raise AuthorityError(f"{label.capitalize()} is outside its validity period.")
    # Verify the pinned root before using it to validate the leaf.
    _validate_ca_certificate(issuer_cert, now=ref)
    if cert.issuer != issuer_cert.subject:
        raise AuthorityError("Certificate issuer does not match the configured CA.")
    try:
        leaf_constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        leaf_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise AuthorityError("Certificate is missing a required X.509 extension.") from exc
    if leaf_constraints.ca or not leaf_usage.digital_signature:
        raise AuthorityError("Leaf certificate has invalid CA constraints or key usage.")
    # Reject extra as well as missing EKUs so each certificate has one clear profile.
    if set(CERTIFICATE_PROFILES[profile]) != set(eku):
        raise AuthorityError(f"Certificate does not have the {profile!r} extended key usage.")
    _check_public_key(cert)
    issuer_key = _check_public_key(issuer_cert)
    try:
        issuer_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    except InvalidSignature as exc:
        raise AuthorityError("Certificate signature is invalid.") from exc

    # Bind the verified certificate to the requested ID and certified roles.
    if profile in IDENTIFIED_PROFILES:
        if identity is not None and not HEX128_RE.fullmatch(identity.strip().lower()):
            raise AuthorityError("Expected identity must be a 128-bit hexadecimal identifier.")
        actual_identity = certificate_identity(cert)
        expected = identity.strip().lower() if identity is not None else actual_identity
        if actual_identity != expected:
            raise AuthorityError("Certificate identity does not match the requested identity.")

    if profile == "user-client":
        if not certificate_roles(cert):
            raise AuthorityError("User certificate has missing or unrecognized roles.")
    elif certificate_roles(cert):
        raise AuthorityError("Only user-client certificates may contain role attributes.")


def certificate_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


# --- Encrypted private-key file handling -------------------------------------

def write_private_key(
    path: str | Path,
    key: ec.EllipticCurvePrivateKey,
    passphrase: bytes,
) -> None:
    """Create an encrypted PEM private key without overwriting an existing file."""
    key = _check_p256_key(key)
    if not isinstance(passphrase, bytes) or len(passphrase) < 12:
        raise AuthorityError("Private-key passphrase must contain at least 12 bytes.")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    try:
        # Exclusive creation prevents replacing an already provisioned private key.
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise AuthorityError(f"Refusing to overwrite existing private key '{destination}'.") from exc
    try:
        with os.fdopen(descriptor, "wb") as key_file:
            key_file.write(pem)
        os.chmod(destination, 0o600)
    except OSError:
        try:
            destination.unlink()
        except FileNotFoundError:
            pass
        raise


def load_encrypted_private_key(path: str | Path, passphrase: bytes) -> ec.EllipticCurvePrivateKey:
    try:
        key = load_private_key_pem(Path(path).read_bytes(), password=passphrase)
    except (OSError, CryptoError) as exc:
        raise AuthorityError(f"Cannot load private key '{path}': {exc}") from exc
    return key
