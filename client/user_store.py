"""Local user and role management store for SecureLabBLE Client (§3, §7.1, §7.3, §8)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto_storage import (
    CryptoStorageError,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    read_json_file,
    verify_password,
    write_private_bytes,
    write_private_json,
    zeroize,
)
from .models import (
    ROLES_RECOMMENDING_TOTP,
    ROLES_REQUIRING_TOTP,
    Role,
    UserRecord,
    generate_128bit_id,
    parse_role,
    utc_now_iso,
    validate_128bit_id,
)
from .totp_manager import (
    build_provisioning_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
)


STORE_VERSION = 1
DEFAULT_DATA_DIR = Path.home() / ".securelabble"


def _private_key_aad(user_id: str) -> bytes:
    return f"securelabble:user-private-key:{user_id}".encode("utf-8")


class UserStoreError(Exception):
    """Raised on invalid user or role management operations."""


@dataclass
class ProvisionedUserResult:
    """Returned once when creating a user or enabling TOTP."""

    user: UserRecord
    totp_provisioning_uri: str | None = None
    warnings: tuple[str, ...] = ()


class UserStore:
    """Persistent store for local SecureLabBLE user accounts.

    Stores files outside the Git repository by default (`~/.securelabble/`).
    Passwords are stored only as Scrypt hashes with per-user salts.
    TOTP seeds and user private keys are stored encrypted at rest (AES-256-GCM).
    """

    def __init__(self, store_path: str | Path | None = None) -> None:
        self.store_path = (
            Path(store_path) if store_path is not None else DEFAULT_DATA_DIR / "users.json"
        )
        self.keys_dir = self.store_path.parent / "keys"
        self._users: dict[str, UserRecord] = {}
        self.load()

    def load(self) -> None:
        if not self.store_path.exists():
            self._users = {}
            return
        data = read_json_file(self.store_path)
        if data.get("version") != STORE_VERSION:
            raise UserStoreError("Unsupported user store version.")
        raw_users = data.get("users", {})
        if not isinstance(raw_users, dict):
            raise UserStoreError("Malformed user store file.")
        loaded: dict[str, UserRecord] = {}
        for username, record_data in raw_users.items():
            rec = UserRecord.from_dict(record_data)
            if rec.username != username:
                raise UserStoreError("User store username mismatch.")
            loaded[username] = rec
        self._users = loaded

    def save(self) -> None:
        payload = {
            "version": STORE_VERSION,
            "updated_at": utc_now_iso(),
            "users": {name: rec.to_dict() for name, rec in self._users.items()},
        }
        write_private_json(self.store_path, payload)

    def get_user(self, username: str) -> UserRecord | None:
        return self._users.get(username.strip())

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        target = validate_128bit_id(user_id)
        for rec in self._users.values():
            if rec.user_id == target:
                return rec
        return None

    def list_users(self) -> list[dict[str, Any]]:
        """List sanitized user records (no secrets/hashes)."""
        return [self._users[name].to_public_dict() for name in sorted(self._users)]

    def create_user(
        self,
        username: str,
        password: str,
        roles: list[str | Role],
        *,
        user_id: str | None = None,
        enable_totp: bool = False,
        cert_path: str | None = None,
        private_key_pem: bytes | None = None,
        grant_paths: list[str] | None = None,
    ) -> ProvisionedUserResult:
        """Create a new local user with a stable 128-bit ID and validated role policy."""
        clean_name = username.strip()
        if not clean_name or len(clean_name) > 64:
            raise UserStoreError("Username must be between 1 and 64 characters.")
        if clean_name in self._users:
            raise UserStoreError(f"User '{clean_name}' already exists.")
        if not roles:
            raise UserStoreError("At least one role must be assigned.")

        parsed_roles = sorted({parse_role(r).value for r in roles})
        role_enums = {Role(r) for r in parsed_roles}

        resolved_id = (
            validate_128bit_id(user_id) if user_id is not None else generate_128bit_id()
        )
        if self.get_user_by_id(resolved_id) is not None:
            raise UserStoreError("A user with this 128-bit identifier already exists.")

        must_have_totp = bool(role_enums & ROLES_REQUIRING_TOTP)
        should_have_totp = bool(role_enums & ROLES_RECOMMENDING_TOTP)
        use_totp = enable_totp or must_have_totp

        warnings: list[str] = []
        if should_have_totp and not use_totp:
            warnings.append(
                "TOTP second factor is strongly recommended for the incident-responder role."
            )

        pw_hash, pw_salt, kdf_params = hash_password(password)

        totp_encrypted: dict[str, Any] | None = None
        provisioning_uri: str | None = None
        if use_totp:
            secret = generate_totp_secret()
            totp_encrypted = encrypt_totp_secret(secret, password, resolved_id)
            provisioning_uri = build_provisioning_uri(secret, clean_name)
            del secret

        encrypted_key_path: str | None = None
        if private_key_pem is not None:
            encrypted_key_path = str(
                self._store_encrypted_private_key(resolved_id, private_key_pem, password)
            )

        record = UserRecord(
            user_id=resolved_id,
            username=clean_name,
            roles=parsed_roles,
            password_hash=pw_hash,
            password_salt=pw_salt,
            kdf_params=kdf_params,
            totp_enabled=use_totp,
            totp_secret_encrypted=totp_encrypted,
            cert_path=str(cert_path) if cert_path else None,
            encrypted_key_path=encrypted_key_path,
            grant_paths=list(grant_paths or []),
        )
        self._users[clean_name] = record
        self.save()
        return ProvisionedUserResult(
            user=record,
            totp_provisioning_uri=provisioning_uri,
            warnings=tuple(warnings),
        )

    def _store_encrypted_private_key(
        self,
        user_id: str,
        private_key_pem: bytes,
        password: str,
    ) -> Path:
        envelope = encrypt_secret(
            private_key_pem,
            password,
            aad=_private_key_aad(user_id),
        )
        target = self.keys_dir / f"{user_id}.enc.json"
        write_private_json(target, envelope)
        return target

    def import_private_key(
        self,
        username: str,
        password: str,
        private_key_path: str | Path,
        *,
        private_key_passphrase: bytes | None = None,
        remove_source: bool = False,
    ) -> str:
        """Encrypt a user's private key at rest and link it to the user record (§7.3)."""
        record = self._require_verified_user(username, password)
        if not record.cert_path:
            raise UserStoreError("Attach the user's certificate before importing its private key.")
        raw_key = bytearray()
        normalized_key = bytearray()
        try:
            raw_key.extend(Path(private_key_path).read_bytes())
            key = serialization.load_pem_private_key(
                bytes(raw_key), password=private_key_passphrase
            )
            if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
                key.curve, ec.SECP256R1
            ):
                raise UserStoreError("User private key must be ECDSA P-256.")
            cert = x509.load_pem_x509_certificate(Path(record.cert_path).read_bytes())
            key_public = key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            cert_public = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if key_public != cert_public:
                raise UserStoreError("User private key does not match the attached certificate.")
            subject_ids = {
                attr.value.lower()
                for attr in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            }
            if record.user_id not in subject_ids:
                raise UserStoreError("Attached certificate identity does not match the local user.")
            cert_roles = {
                attr.value.removeprefix("role:")
                for attr in cert.subject.get_attributes_for_oid(
                    x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME
                )
                if attr.value.startswith("role:")
            }
            if not set(record.roles).issubset(cert_roles):
                raise UserStoreError("Attached certificate does not certify all local user roles.")

            normalized_key.extend(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            enc_path = self._store_encrypted_private_key(
                record.user_id, normalized_key, password
            )
        except (OSError, TypeError, ValueError) as exc:
            raise UserStoreError(f"Cannot import user private key: {exc}") from exc
        finally:
            zeroize(raw_key)
            zeroize(normalized_key)
        record.encrypted_key_path = str(enc_path)
        record.updated_at = utc_now_iso()
        self.save()
        if remove_source:
            try:
                Path(private_key_path).unlink()
            except FileNotFoundError:
                pass
        return str(enc_path)

    def decrypt_private_key(self, record: UserRecord, password: str) -> bytearray | None:
        """Decrypt the user's private key into a mutable bytearray (caller must zeroize)."""
        if not record.encrypted_key_path:
            return None
        envelope = read_json_file(record.encrypted_key_path)
        return decrypt_secret(envelope, password, aad=_private_key_aad(record.user_id))

    def enable_totp(self, username: str, password: str) -> str:
        """Enable TOTP for an existing user and return the otpauth:// URI once."""
        record = self._require_verified_user(username, password)
        if record.totp_enabled and record.totp_secret_encrypted is not None:
            raise UserStoreError("TOTP is already enabled for this user.")
        secret = generate_totp_secret()
        record.totp_secret_encrypted = encrypt_totp_secret(secret, password, record.user_id)
        record.totp_enabled = True
        record.last_totp_step = None
        record.updated_at = utc_now_iso()
        uri = build_provisioning_uri(secret, record.username)
        del secret
        self.save()
        return uri

    def add_role(
        self,
        username: str,
        role: str | Role,
        *,
        password_for_totp_setup: str | None = None,
    ) -> str | None:
        """Assign a role to a user. Enforces TOTP requirement for `technician`."""
        record = self._require_user(username)
        parsed = parse_role(role)
        if parsed.value in record.roles:
            return None
        provisioning_uri: str | None = None
        if parsed in ROLES_REQUIRING_TOTP and not record.totp_enabled:
            if not password_for_totp_setup:
                raise UserStoreError(
                    f"Role '{parsed.value}' requires TOTP. Provide the user's password to enroll TOTP."
                )
            provisioning_uri = self.enable_totp(username, password_for_totp_setup)
        record.roles = sorted(set(record.roles) | {parsed.value})
        record.updated_at = utc_now_iso()
        self.save()
        return provisioning_uri

    def remove_role(self, username: str, role: str | Role) -> None:
        """Remove a role from a user (keeps at least one role)."""
        record = self._require_user(username)
        parsed = parse_role(role)
        if parsed.value not in record.roles:
            raise UserStoreError(f"User '{username}' does not have role '{parsed.value}'.")
        if len(record.roles) == 1:
            raise UserStoreError("Cannot remove the user's last remaining role.")
        record.roles = [r for r in record.roles if r != parsed.value]
        record.updated_at = utc_now_iso()
        self.save()

    def set_active(self, username: str, active: bool) -> None:
        """Activate or deactivate a local user account."""
        record = self._require_user(username)
        record.active = bool(active)
        record.updated_at = utc_now_iso()
        self.save()

    def attach_certificate(self, username: str, cert_path: str | Path) -> None:
        """Associate an X.509 certificate file path with a user."""
        record = self._require_user(username)
        record.cert_path = str(cert_path)
        record.updated_at = utc_now_iso()
        self.save()

    def attach_grant(self, username: str, grant_path: str | Path) -> None:
        """Associate a signed authorization grant file path with a user."""
        record = self._require_user(username)
        path_str = str(grant_path)
        if path_str not in record.grant_paths:
            record.grant_paths.append(path_str)
            record.updated_at = utc_now_iso()
            self.save()

    def rotate_password(self, username: str, old_password: str, new_password: str) -> None:
        """Change a user's password and re-encrypt their TOTP secret and private key."""
        record = self._require_verified_user(username, old_password)
        new_hash, new_salt, new_params = hash_password(new_password)

        totp_buf: bytearray | None = None
        key_buf: bytearray | None = None
        try:
            new_totp_env = None
            if record.totp_enabled and record.totp_secret_encrypted is not None:
                totp_buf = decrypt_totp_secret(
                    record.totp_secret_encrypted, old_password, record.user_id
                )
                new_totp_env = encrypt_totp_secret(
                    totp_buf.decode("ascii"), new_password, record.user_id
                )

            if record.encrypted_key_path:
                key_buf = self.decrypt_private_key(record, old_password)
                if key_buf is not None:
                    self._store_encrypted_private_key(record.user_id, bytes(key_buf), new_password)

            record.password_hash = new_hash
            record.password_salt = new_salt
            record.kdf_params = new_params
            if new_totp_env is not None:
                record.totp_secret_encrypted = new_totp_env
            record.updated_at = utc_now_iso()
            self.save()
        finally:
            zeroize(totp_buf)
            zeroize(key_buf)

    def update_record(self, record: UserRecord) -> None:
        """Persist mutations to an existing user record (e.g., failed attempt counters)."""
        record.updated_at = utc_now_iso()
        self._users[record.username] = record
        self.save()

    def _require_user(self, username: str) -> UserRecord:
        record = self.get_user(username)
        if record is None:
            raise UserStoreError(f"User '{username}' not found.")
        return record

    def _require_verified_user(self, username: str, password: str) -> UserRecord:
        record = self._require_user(username)
        if not verify_password(
            password, record.password_hash, record.password_salt, record.kdf_params
        ):
            raise CryptoStorageError("Invalid credentials.")
        return record

    def save_raw_bytes_check(self, path: str | Path, data: bytes) -> None:
        """Utility helper reserved for atomic protected writes."""
        write_private_bytes(path, data)
