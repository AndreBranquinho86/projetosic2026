"""Local user authentication with bounded retries, exponential backoff, lockout,
TOTP enforcement, and explicit logout / zeroization (§8).
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import Callable

from .crypto_storage import CryptoStorageError, verify_password, zeroize
from .models import ROLES_REQUIRING_TOTP, AuthSession, Role, UserRecord, parse_role
from .totp_manager import decrypt_totp_secret, verify_totp_code
from .user_store import UserStore


logger = logging.getLogger("securelabble.client.auth")


class AuthenticationError(Exception):
    """Raised when local authentication fails (fail-closed, never leaks secrets)."""

    def __init__(self, message: str, reason_code: str, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.retry_after = retry_after


class LocalAuthenticator:
    """Authenticates local users before granting access to private keys or BLE sessions."""

    def __init__(
        self,
        user_store: UserStore,
        *,
        max_retries: int = 5,
        backoff_start: int = 2,
        base_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 30.0,
        lockout_seconds: float = 60.0,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self.user_store = user_store
        self.max_retries = max_retries
        self.backoff_start = backoff_start
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.lockout_seconds = lockout_seconds
        self._time = time.time if time_fn is None else time_fn

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        active_role: str | Role | None = None,
        totp_code: str | None = None,
        unlock_private_key: bool = True,
    ) -> AuthSession:
        """Authenticate a local user and return an AuthSession.

        Enforces:
        - Active account check
        - Lockout and exponential backoff checks
        - Constant-time Scrypt password verification
        - Mandatory TOTP verification for `technician` (and whenever TOTP is enabled)
        - No logging of passwords or TOTP codes
        """
        now = float(self._time())
        record = self.user_store.get_user(username)
        if record is None:
            logger.warning("Local authentication failed: unknown account.")
            raise AuthenticationError("Invalid credentials.", "AUTH_INVALID_CREDENTIALS")

        if not record.active:
            logger.warning("Local authentication denied for disabled user_id=%s.", record.user_id)
            raise AuthenticationError("Account is disabled.", "AUTH_USER_INACTIVE")

        if record.lockout_until > now:
            remaining = record.lockout_until - now
            logger.warning("Local authentication blocked by lockout for user_id=%s.", record.user_id)
            raise AuthenticationError(
                f"Account temporarily locked. Retry in {remaining:.1f}s.",
                "AUTH_LOCKED_OUT",
                retry_after=remaining,
            )

        if record.backoff_until > now:
            remaining = record.backoff_until - now
            raise AuthenticationError(
                f"Too many failed attempts. Retry in {remaining:.1f}s.",
                "AUTH_BACKOFF_ACTIVE",
                retry_after=remaining,
            )

        if not verify_password(
            password, record.password_hash, record.password_salt, record.kdf_params
        ):
            self._record_failure(record, now)

        # Resolve target active role.
        available_roles = tuple(parse_role(r) for r in record.roles)
        if not available_roles:
            raise AuthenticationError("Account has no assigned roles.", "AUTH_ROLE_NOT_ASSIGNED")

        if active_role is None:
            selected_role = available_roles[0]
        else:
            try:
                selected_role = parse_role(active_role)
            except ValueError as exc:
                raise AuthenticationError(str(exc), "AUTH_ROLE_NOT_ASSIGNED") from exc
            if selected_role not in available_roles:
                raise AuthenticationError(
                    f"Role '{selected_role.value}' is not assigned to this user.",
                    "AUTH_ROLE_NOT_ASSIGNED",
                )

        # Enforce second factor: mandatory for technician (§8) and enforced whenever enabled.
        totp_required = (selected_role in ROLES_REQUIRING_TOTP) or record.totp_enabled
        totp_verified = False
        if totp_required:
            if not record.totp_enabled or record.totp_secret_encrypted is None:
                raise AuthenticationError(
                    "Second factor (TOTP) is required for this role but not enrolled.",
                    "AUTH_TOTP_REQUIRED",
                )
            if not totp_code:
                raise AuthenticationError(
                    "A TOTP verification code is required.",
                    "AUTH_TOTP_REQUIRED",
                )
            totp_secret_buf: bytearray | None = None
            try:
                totp_secret_buf = decrypt_totp_secret(
                    record.totp_secret_encrypted, password, record.user_id
                )
                ok, new_step, reason = verify_totp_code(
                    totp_secret_buf,
                    totp_code,
                    last_used_step=record.last_totp_step,
                    now=now,
                )
            except CryptoStorageError as exc:
                raise AuthenticationError(
                    "Unable to unlock second-factor material.",
                    "AUTH_TOTP_INVALID",
                ) from exc
            finally:
                zeroize(totp_secret_buf)

            if not ok:
                self._record_failure(record, now, override_reason=reason)
            record.last_totp_step = new_step
            totp_verified = True

        # Optional: unlock encrypted user private key into a mutable bytearray.
        private_key_buf: bytearray | None = None
        if unlock_private_key and record.encrypted_key_path:
            try:
                private_key_buf = self.user_store.decrypt_private_key(record, password)
            except CryptoStorageError as exc:
                raise AuthenticationError(
                    "Failed to decrypt user private key.",
                    "AUTH_KEY_DECRYPT_FAILED",
                ) from exc

        # Successful authentication resets retry counters (keeps last_totp_step for anti-replay).
        record.failed_attempts = 0
        record.backoff_until = 0.0
        record.lockout_until = 0.0
        self.user_store.update_record(record)

        logger.info(
            "Local authentication succeeded for user_id=%s role=%s totp=%s.",
            record.user_id,
            selected_role.value,
            totp_verified,
        )
        return AuthSession(
            session_id=secrets.token_hex(16),
            user_id=record.user_id,
            username=record.username,
            active_role=selected_role,
            available_roles=available_roles,
            totp_verified=totp_verified,
            authenticated_at=now,
            cert_path=record.cert_path,
            grant_paths=tuple(record.grant_paths),
            private_key_material=private_key_buf,
            active=True,
        )

    def logout(self, session: AuthSession) -> None:
        """Explicitly log out and zeroize in-memory sensitive session material (§8)."""
        if session.private_key_material is not None:
            zeroize(session.private_key_material)
            session.private_key_material = None
        session.active = False
        logger.info("Local session terminated for user_id=%s.", session.user_id)

    def _record_failure(
        self,
        record: UserRecord,
        now: float,
        override_reason: str = "AUTH_INVALID_CREDENTIALS",
    ) -> None:
        record.failed_attempts += 1
        retry_after = 0.0
        reason = override_reason
        message = "Invalid credentials." if override_reason == "AUTH_INVALID_CREDENTIALS" else "Invalid or replayed second-factor code."

        if record.failed_attempts >= self.max_retries:
            record.lockout_until = now + self.lockout_seconds
            record.backoff_until = 0.0
            retry_after = self.lockout_seconds
            reason = "AUTH_LOCKED_OUT"
            message = f"Maximum retries reached. Account locked for {self.lockout_seconds:.0f}s."
            logger.warning(
                "Account locked for user_id=%s after %d failures.",
                record.user_id,
                record.failed_attempts,
            )
        elif record.failed_attempts >= self.backoff_start:
            exponent = record.failed_attempts - self.backoff_start
            delay = min(
                self.base_backoff_seconds * (2**exponent),
                self.max_backoff_seconds,
            )
            record.backoff_until = now + delay
            retry_after = delay
            logger.warning(
                "Authentication failed for user_id=%s (attempt %d/%d, backoff %.1fs).",
                record.user_id,
                record.failed_attempts,
                self.max_retries,
                delay,
            )
        else:
            logger.warning(
                "Authentication failed for user_id=%s (attempt %d/%d).",
                record.user_id,
                record.failed_attempts,
                self.max_retries,
            )

        self.user_store.update_record(record)
        raise AuthenticationError(message, reason, retry_after=retry_after)
