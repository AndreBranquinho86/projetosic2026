# Member 3 Integration Contracts (Client & Gateway)

Este documento resume os contratos que o código de `client/` e `gateway/` já implementa para facilitar a integração com os outros 3 membros do grupo.

## 1. Para o Membro 1 (`authority/` — PKI, Grants, Políticas e Revogações)

- **Identificadores (§7.1):** hex de 128 bits (32 caracteres hexadecimais, ex.: `11112222333344445555666677778888`). Endereços MAC BLE são explicitamente rejeitados.
- **Chave de assinatura da Authority:** ECDSA P-256 (`secp256r1`) com SHA-256.
- **Formato de Policy Bundle e Revocation Bundle** (`gateway/models.py` → `SignedBundle`):
  ```json
  {
    "bundle_type": "policy",
    "version": 1,
    "issued_at": "2026-12-18T19:00:00+00:00",
    "expires_at": "2027-01-18T19:00:00+00:00",
    "issuer_id": "authority-01",
    "payload": { "...": "..." },
    "signature": "<base64 DER ECDSA-SHA256 sobre JSON canonico sem 'signature'>"
  }
  ```
  - JSON canónico: `json.dumps(body_sem_signature, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")`.
  - Para `bundle_type == "revocation"`, o `gateway/` reconhece automaticamente estas chaves em `payload`:
    - `revoked_ids`: lista de IDs 128-bit (dispositivos/utilizadores)
    - `revoked_cert_fingerprints`: lista de SHA-256 hex dos certificados
    - `revoked_cert_serials`: lista de números de série hex
    - `revoked_grant_ids`: lista de IDs de grants revogados
  - Versões têm de ser inteiros positivos estritamente crescentes (**anti-rollback**).

## 2. Para o Membro 2 (`device/` — GATT Server & Recursos)

- **UUIDs GATT por defeito** (`client/ble_client.py`):
  - Service: `9b1f0001-4a7e-4c92-b5f1-202600000000`
  - Handshake: `9b1f0002-4a7e-4c92-b5f1-202600000000`
  - Secure Record: `9b1f0003-4a7e-4c92-b5f1-202600000000`
  - Public Status: `9b1f0004-4a7e-4c92-b5f1-202600000000`
  - Management: `9b1f0005-4a7e-4c92-b5f1-202600000000`
  *(Se escolherem outros UUIDs, basta passá-los no construtor de `SecureLabBleClient` ou atualizar estas 5 constantes.)*
- **Public Status** (JSON não sensível, máx. 1024 bytes):
  ```json
  {
    "protocol_version": "1.0",
    "device_type": "storage-cabinet",
    "truncated_id": "11112222",
    "quarantined": false
  }
  ```
- **Framing / Fragmentação BLE:** cabeçalho de 8 bytes `!HHHH` (`msg_id`, `frag_idx`, `total_frags`, `payload_len`) seguido do chunk de dados. Ordem sequencial estrita (`0..total_frags-1`).
- **Operation Request / Response (§12)** enviados dentro de `Secure Record`:
  - Request: `{resource, action, request_id, grant_id, params, timestamp}`
  - Response: `{request_id, decision ("allowed"|"denied"|"failed"), reason_code, result_data?, audit_seq?}`
- **Management ack:** após receber um `SignedBundle` via característica `Management`, o dispositivo devolve JSON `{ "accepted": true/false, "reason_code": "..." }`.

## 3. Para o Membro 4 (`common/` — Protocolo Seguro)

Para ligar o handshake mútuo e a encriptação AEAD ao `SecureLabBleClient`, basta implementar a interface `SecureSessionAdapter` (`client/ble_client.py`):

- `async establish_session(*, auth_session, peer_address, send_handshake, recv_handshake, grant_data) -> BleSessionInfo`
- `protect_record(session, plaintext: bytes) -> bytes`
- `unprotect_record(session, record: bytes) -> bytes`
- `async close_session(session, send_record) -> None`

O `auth_session.private_key_material` contém a chave privada PEM desencriptada do utilizador num `bytearray` mutável (zerado automaticamente no `logout()`). Enquanto nenhum adapter real for passado ao `SecureLabBleClient`, o cliente falha de forma fechada (`SESSION_PROTOCOL_NOT_CONFIGURED`).
