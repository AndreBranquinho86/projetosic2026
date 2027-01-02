# Protocol Specification — SecureLabBLE v1.0

## 1. Cryptographic Profile

Defined in `common/constants.py`:

| Primitive | Choice |
|---|---|
| Protocol version | `"1.0"` |
| Cipher suite identifier | `"ECDHE-P256_ECDSA-P256_AES-128-GCM_HKDF-SHA256"` |
| Digital signatures | ECDSA with P-256 (`secp256r1`) and SHA-256 |
| Ephemeral key agreement | ECDH with P-256 (`secp256r1`) |
| Key derivation | HKDF-SHA-256 |
| Authenticated encryption | AES-128-GCM (12-byte nonce, 16-byte tag) |
| Key confirmation | Role-separated HMAC-SHA-256 over transcript hash |
| Fingerprints / digests | SHA-256 |
| Local password hashing | Scrypt (`n=16384, r=8, p=1, dklen=32`, 16-byte per-user salt) |
| Local secret encryption | AES-256-GCM with Scrypt-derived key and identity-bound AAD |

All cryptographic operations use the established `cryptography` library (`>=42`). No custom cryptographic algorithms are implemented.

## 2. BLE GATT Transport and Fragmentation

### GATT Service and Characteristics (§9.1)

Shared identically between `client/ble_client.py` and `device/constants.py`:

| Characteristic | UUID | Purpose |
|---|---|---|
| Service | `9b1f0001-4a7e-4c92-b5f1-202600000000` | Custom SecureLabBLE service advertised by devices |
| `Handshake` | `9b1f0002-4a7e-4c92-b5f1-202600000000` | Bidirectional pre-session handshake exchange |
| `Secure Record` | `9b1f0003-4a7e-4c92-b5f1-202600000000` | Client write requests & device notifications carrying protected records |
| `Public Status` | `9b1f0004-4a7e-4c92-b5f1-202600000000` | Non-sensitive JSON (`device_type`, `protocol_version`, `truncated_id`, max 1024 B) |
| `Management` | `9b1f0005-4a7e-4c92-b5f1-202600000000` | Signed policy and revocation bundle delivery + JSON ack |

### Fragment Header (`!HHHH`, 8 bytes)

```text
+---------+----------+-------------+-------------+-------------------+
| msg_id  | frag_idx | total_frags | payload_len | payload bytes     |
| uint16  | uint16   | uint16      | uint16      | payload_len bytes |
+---------+----------+-------------+-------------+-------------------+
```

Rules enforced symmetrically by `client/ble_client.py` and `device/framing.py`:
- `total_frags` must be in `1..256`; `frag_idx` must arrive strictly sequentially `0..total_frags-1`.
- `payload_len` must be non-zero and exactly match the remaining chunk length.
- Interleaved `msg_id`, duplicate indices, out-of-order chunks, oversized messages (`>16 KiB` handshake/management, `>8 KiB` record on device), or stale partials (`>10 s`) abort and discard the partial buffer (fail-closed).
- Advertised names follow `SLB1-CAB-<8 hex>`, `SLB1-ENV-<8 hex>`, `SLB1-EQC-<8 hex>` (no confidential data).

## 3. Mutually Authenticated Handshake (5 Messages)

```mermaid
sequenceDiagram
    participant C as User Client
    participant D as Protected Device
    C->>D: 1. client_hello (version, suite, client_nonce, client_ephemeral, client_cert, chain, client_id)
    Note over D: Validate client cert chain, profile,<br/>revocation callback, version & suite
    D->>C: 2. device_hello (version, suite, device_nonce, device_ephemeral, device_cert, session_id, signature)
    Note over C: Verify device cert, revocation &<br/>ECDSA signature over transcript_1
    C->>D: 3. client_auth (client_signature over transcript_2 + grant_data, grant_data)
    Note over D: Verify client signature over transcript_2 + grant_data;<br/>derive keys via ECDHE + HKDF-SHA-256
    D->>C: 4. device_finished (HMAC-SHA-256 verify_data, role="device")
    Note over C: Verify device_finished; derive keys
    C->>D: 5. client_finished (HMAC-SHA-256 verify_data, role="client")
    Note over D: Session established! Hand back SecureSession + presented_grants
```

### Downgrade Resistance and Key Schedule

- Only version `"1.0"` and suite `ECDHE-P256_ECDSA-P256_AES-128-GCM_HKDF-SHA256` are accepted. Any mismatch aborts with `NEGOTIATION_FAILED`.
- Strict JSON decoding (`common/message_codec.py`) rejects duplicate keys, unknown message types, missing fields, and unexpected fields.
- `ClientAuth` binds the client signature to `transcript_2 + b"\x00SecureLabBLE-v1 client-auth grant\x00" + canonical_json({"grant_data": grant_data})`, preventing grant substitution.
- `HKDF-SHA-256` binds the ECDHE shared secret to `client_id`, `device_id`, `client_nonce`, `device_nonce`, selected suite/version, and `transcript_hash` to derive distinct `client_to_device`, `device_to_client`, and `exporter` keys.
- `key_fingerprint` is the truncated SHA-256 digest (first 16 hex chars) of `client_to_device || device_to_client`, shown in both UIs without exposing key bytes.
- Every handshake generates fresh ephemeral P-256 keys, ensuring **forward secrecy** and distinct session keys across repeated sessions.

## 4. Secure Record Layer

Binary record header (`!BB16sQI`, 30 bytes) followed by AES-128-GCM ciphertext and 16-byte authentication tag (46 bytes total overhead per record):

```text
+---------+------+------------+----------+----------------+------------------+---------+
| version | type | session_id | sequence | ciphertext_len | AES-GCM          | GCM tag |
| uint8=1 | u8   | 16 bytes   | uint64   | uint32         | ciphertext       | 16 B    |
+---------+------+------------+----------+----------------+------------------+---------+
```

- `type = 1` (application record), `type = 2` (authenticated close record).
- Nonce: `b"\x00"*4 + seq.to_bytes(8, "big")`, unique per direction because `client_to_device` and `device_to_client` use distinct keys.
- The full 30-byte header is passed as **AAD** to `AESGCM`.
- Sequence numbers start at `0` and are strictly ordered per direction (`ReplayWindow`).
- Per-direction usage cap: `MAX_RECORDS_PER_KEY = 2^20` (enforced independently for send and receive). Reaching the cap triggers `needs_rekey()` and session termination requiring a new handshake.

## 5. Session State Machine and Lifecycle

```mermaid
stateDiagram-v2
    [*] --> disconnected
    disconnected --> handshaking: client_hello
    handshaking --> established: client_finished verified
    handshaking --> failed: cert/sig/version/revocation/timeout error
    established --> closed: close record, idle timeout, max lifetime, rekey, revocation
    established --> failed: AEAD integrity failure or malformed record
    closed --> [*]
    failed --> [*]
```

- **Timeouts:** Handshake timeout 15 s (device) / 10 s (client); idle timeout 120 s (device) / 300 s (record layer); max session lifetime 1800 s (device).
- **Error behavior:**
  - Replay (`REPLAY_DETECTED`) on the device: record is dropped and counted; session stays open to avoid trivial DoS.
  - Integrity / format failure (`INTEGRITY_FAILURE`): session is terminated immediately on both sides (fail-closed).
  - Unsolicited peer `close` record (`SESSION_CLOSED_BY_PEER`): client drains queued records before every `send_operation()`, closes the session, and disconnects.

## 6. Application Operation Messages (§12)

Request JSON inside `Secure Record`:
```json
{
  "resource": "storage-cabinet",
  "action": "unlock",
  "request_id": "<unique uuid4>",
  "grant_id": "<grant_id>",
  "params": {},
  "timestamp": "2027-01-02T14:00:00+00:00"
}
```

Response JSON inside `Secure Record`:
```json
{
  "request_id": "<matching uuid4>",
  "decision": "allowed | denied | failed",
  "reason_code": "OK | POLICY_DENY | GRANT_NOT_PRESENTED | REQUEST_REPLAYED | ...",
  "result_data": {}
}
```

- `timestamp` must be within ±300 s of device clock (`REQUEST_STALE`).
- `request_id` cannot repeat within the 4096-entry / 10-minute cache (`REQUEST_REPLAYED`).
- Control characters in identifier fields are rejected.
