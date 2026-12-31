"""HKDF key schedule with identity, nonce, suite and transcript binding."""
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .constants import AES_KEY_SIZE, CIPHER_SUITE, PROTOCOL_VERSION
from .crypto import canonical_json, sha256


def derive_session_material(
    shared_secret: bytes,
    *,
    client_id: str,
    device_id: str,
    client_nonce: bytes,
    device_nonce: bytes,
    transcript_hash: bytes,
) -> dict[str, bytes]:
    if len(shared_secret) != 32 or len(client_nonce) != 32 or len(device_nonce) != 32:
        raise ValueError("Unexpected ECDH secret or handshake nonce length.")
    if len(transcript_hash) != 32:
        raise ValueError("Transcript hash must be SHA-256.")
    context = canonical_json({
        "version": PROTOCOL_VERSION,
        "suite": CIPHER_SUITE,
        "client_id": client_id,
        "device_id": device_id,
        "client_nonce": client_nonce.hex(),
        "device_nonce": device_nonce.hex(),
        "transcript_hash": transcript_hash.hex(),
    })
    salt = sha256(b"SecureLabBLE-v1 salt|" + client_nonce + device_nonce)
    material = HKDF(
        algorithm=hashes.SHA256(), length=2 * AES_KEY_SIZE, salt=salt,
        info=b"SecureLabBLE-v1 key schedule|" + context,
    ).derive(shared_secret)
    return {
        "client_to_device": material[:AES_KEY_SIZE],
        "device_to_client": material[AES_KEY_SIZE:2 * AES_KEY_SIZE],
        "exporter": sha256(b"SecureLabBLE-v1 exporter|" + material),
    }


def derive_finished_key(exporter: bytes, role: str) -> bytes:
    if role not in {"client", "device"}:
        raise ValueError("Invalid handshake role.")
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=f"SecureLabBLE-v1 finished|{role}".encode("ascii"),
    ).derive(exporter)


def finished_verify_data(exporter: bytes, role: str, transcript_hash: bytes) -> str:
    """Return a transcript-bound HMAC key-confirmation value for one endpoint role."""
    if role not in {"client", "device"}:
        raise ValueError("Invalid handshake role.")
    if len(exporter) != 32 or len(transcript_hash) != 32:
        raise ValueError("Finished inputs must be 32-byte SHA-256 values.")
    key = derive_finished_key(exporter, role)
    context = b"SecureLabBLE-v1 finished verify|" + role.encode("ascii") + b"|" + transcript_hash
    return hmac.new(key, context, hashlib.sha256).hexdigest()
