"""Protocol constants, GATT UUIDs, limits and stable reason codes for the Protected Device.

GATT UUIDs and the fragment header MUST match `client/ble_client.py` (Member 3).
`tests/test_device_integration.py` asserts that both sides stay aligned.
"""

from __future__ import annotations

# --- BLE GATT layout (§9.1) -------------------------------------------------
SERVICE_UUID = "9b1f0001-4a7e-4c92-b5f1-202600000000"
CHAR_HANDSHAKE_UUID = "9b1f0002-4a7e-4c92-b5f1-202600000000"
CHAR_SECURE_RECORD_UUID = "9b1f0003-4a7e-4c92-b5f1-202600000000"
CHAR_PUBLIC_STATUS_UUID = "9b1f0004-4a7e-4c92-b5f1-202600000000"
CHAR_MANAGEMENT_UUID = "9b1f0005-4a7e-4c92-b5f1-202600000000"

# protocol version advertised in Public Status 
PROTOCOL_VERSION = "1.0"

# --- fagmentation limits (§9.1, §19) ---------------------------------------
FRAG_HEADER_FORMAT = "!HHHH"  # msg_id, frag_idx, total_frags, payload_len
MIN_ATT_PAYLOAD = 20  # ATT_MTU 23 - 3 bytes of ATT header
MAX_NOTIFY_CHUNK = 244  # upper cap for notification fragments (BLE 4.2+ DLE)
MAX_FRAGMENTS = 256
REASSEMBLY_TIMEOUT_S = 10.0

# per-characteristic maximum reassembled message sizes (bytes).
MAX_HANDSHAKE_MESSAGE = 16 * 1024
MAX_RECORD_MESSAGE = 8 * 1024
MAX_MANAGEMENT_MESSAGE = 16 * 1024
MAX_PUBLIC_STATUS = 1024  # client rejects anything larger

# --- application request limits (§12, §19) ----------------------------------
MAX_REQUEST_PLAINTEXT = 4096
MAX_ID_FIELD_LEN = 128
MAX_PARAMS = 16
REQUEST_FRESHNESS_WINDOW_S = 300  # ha mais de 5 minutos nao da
REQUEST_ID_CACHE_SIZE = 4096

# --- session lifecycle (§10.3) ----------------------------------------------
DEFAULT_IDLE_TIMEOUT_S = 120.0
DEFAULT_MAX_SESSION_LIFETIME_S = 30 * 60.0
DEFAULT_HANDSHAKE_TIMEOUT_S = 15.0
RECENT_DECISIONS_KEPT = 20

# --- device modes (§5, §18.2) -----------------------------------------------
MODE_NORMAL = "normal"
MODE_MAINTENANCE = "maintenance"
DEVICE_MODES = frozenset({MODE_NORMAL, MODE_MAINTENANCE})

# --- roles (§3) — must match the certificate/grant profile from authority/ ---
ROLE_LAB_OPERATOR = "lab-operator"
ROLE_TECHNICIAN = "technician"
ROLE_AUDITOR = "auditor"
ROLE_INCIDENT_RESPONDER = "incident-responder"
KNOWN_ROLES = frozenset(
    {ROLE_LAB_OPERATOR, ROLE_TECHNICIAN, ROLE_AUDITOR, ROLE_INCIDENT_RESPONDER}
)

# --- device types and operations (§3, §12) ----------------------------------
DEVICE_TYPE_CABINET = "storage-cabinet"
DEVICE_TYPE_SENSOR = "environmental-sensor"
DEVICE_TYPE_CONTROLLER = "equipment-controller"

# device-level action available on every device type: switches normal <-> maintenance.
ACTION_MAINTENANCE_MODE = "maintenance-mode"

# high-risk operations MUST be explicitly listed in policy rules and grants;
# a "*" wildcard never matches them (§12).
HIGH_RISK_ACTIONS = frozenset(
    {"unlock", "start", ACTION_MAINTENANCE_MODE, "configure-thresholds"}
)
WILDCARD = "*"

# --- Response decisions (§12) -----------------------------------------------
DECISION_ALLOWED = "allowed"
DECISION_DENIED = "denied"
DECISION_FAILED = "failed"


class Reason:
    """Stable reason codes returned to clients and shown in the device UI (§12)."""

    OK = "OK"

    # Request framing / validation
    MALFORMED_REQUEST = "MALFORMED_REQUEST"
    REQUEST_TOO_LARGE = "REQUEST_TOO_LARGE"
    REQUEST_STALE = "REQUEST_STALE"
    REQUEST_REPLAYED = "REQUEST_REPLAYED"
    RESOURCE_MISMATCH = "RESOURCE_MISMATCH"
    UNKNOWN_ACTION = "UNKNOWN_ACTION"
    INVALID_PARAMS = "INVALID_PARAMS"

    # Identity / certificate
    PEER_REVOKED = "PEER_REVOKED"
    PEER_CERT_REVOKED = "PEER_CERT_REVOKED"
    ROLE_NOT_CERTIFIED = "ROLE_NOT_CERTIFIED"

    # Grants
    GRANT_NOT_PRESENTED = "GRANT_NOT_PRESENTED"
    GRANT_INVALID = "GRANT_INVALID"
    GRANT_SIGNATURE_INVALID = "GRANT_SIGNATURE_INVALID"
    GRANT_SUBJECT_MISMATCH = "GRANT_SUBJECT_MISMATCH"
    GRANT_NOT_YET_VALID = "GRANT_NOT_YET_VALID"
    GRANT_EXPIRED = "GRANT_EXPIRED"
    GRANT_REVOKED = "GRANT_REVOKED"
    GRANT_DEVICE_NOT_COVERED = "GRANT_DEVICE_NOT_COVERED"
    GRANT_ACTION_NOT_COVERED = "GRANT_ACTION_NOT_COVERED"
    GRANT_POLICY_VERSION_INVALID = "GRANT_POLICY_VERSION_INVALID"
    GRANT_CONTEXT_ZONE = "GRANT_CONTEXT_ZONE"
    GRANT_CONTEXT_TIME = "GRANT_CONTEXT_TIME"

    # Policy
    NO_POLICY = "NO_POLICY"
    POLICY_EXPIRED = "POLICY_EXPIRED"
    REVOCATION_STALE = "REVOCATION_STALE"
    POLICY_DENY = "POLICY_DENY"
    POLICY_MODE = "POLICY_MODE"
    POLICY_TIME_WINDOW = "POLICY_TIME_WINDOW"

    # Resource execution
    INVALID_STATE = "INVALID_STATE"
    RESOURCE_ERROR = "RESOURCE_ERROR"

    # Session / transport
    SESSION_NOT_ESTABLISHED = "SESSION_NOT_ESTABLISHED"
    SESSION_PROTOCOL_NOT_CONFIGURED = "SESSION_PROTOCOL_NOT_CONFIGURED"
    HANDSHAKE_FAILED = "HANDSHAKE_FAILED"
    RECORD_REJECTED = "RECORD_REJECTED"

    # Management (signed bundles)
    BUNDLE_ACCEPTED = "BUNDLE_ACCEPTED"
    BUNDLE_MALFORMED = "BUNDLE_MALFORMED"
    BUNDLE_SIGNATURE_INVALID = "BUNDLE_SIGNATURE_INVALID"
    BUNDLE_ROLLBACK_REJECTED = "BUNDLE_ROLLBACK_REJECTED"
    BUNDLE_EXPIRED = "BUNDLE_EXPIRED"
    BUNDLE_NOT_YET_VALID = "BUNDLE_NOT_YET_VALID"
    BUNDLE_TYPE_UNSUPPORTED = "BUNDLE_TYPE_UNSUPPORTED"
    BUNDLE_ISSUER_UNTRUSTED = "BUNDLE_ISSUER_UNTRUSTED"
