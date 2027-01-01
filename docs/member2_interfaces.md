# Membro 2: contratos de integração (Protected Device)

Este documento descreve o que o `device/` espera dos outros componentes e o que lhes oferece.
Tudo o que aqui está é verificado por testes automáticos (`tests/test_device_*.py`, `tests/test_authorization.py`).

## 0. Resumo da arquitetura do device

```
 BLE (bless/BlueZ)  ──►  ble_server.DeviceGattServer   (fragmentação, 1 reassembler por característica)
                                   │ mensagens completas
                                   ▼
                        device_manager.ProtectedDevice  (sans-IO: bytes in → bytes out)
                         │            │              │
           session_interface     access_control   state_manager ── device_state.json (0600, bundles assinados)
           (common/, Membro 4)   (PDP/PEP local)   (anti-rollback persistente)
                                       │
                                  resources/ (cabinet, environmental_sensor, equipment_controller)
```

* O device é **PEP e PDP final** (§11.2): nada do gateway ou do cliente é aceite sem verificação local.
* **Default deny** e **fail-closed** em todo o lado: sem política → `NO_POLICY`; sem protocolo de sessão → handshake recusado; estado em disco adulterado → o device recusa arrancar.

---

## 1. Para o Membro 1 (`authority/`)

### 1.1 Certificados que o device carrega (`config/devices.example.json`)

| Campo | Conteúdo | Verificações feitas pelo device ao arrancar |
|---|---|---|
| `ca_cert` | Root CA (trust anchor) | `BasicConstraints.ca = True`, validade |
| `cert` | Certificado do device (perfil `device`) | assinado pela CA (ou pela cadeia `intermediate_certs`), validade, **o `device_id` (32 hex) tem de aparecer no subject (ex.: CN ou UID) ou num SAN URI/DNS** |
| `key` | Chave privada P-256 do device (PEM, PKCS8) | permissões `0600` (recusa se group/others tiverem acesso), tem de corresponder ao certificado; pode estar cifrada (passphrase em `SLB_DEVICE_KEY_PASSPHRASE`) |
| `policy_authority_cert` | Certificado de quem assina **políticas, revogações e grants** (perfil `policy-authority`) | assinado pela CA, chave ECDSA P-256 |

> **Decidido pelo Membro 1** (`authority/README.md`): identidade (128 bits hex) no CN e no SAN `urn:securelabble:<perfil>/<id>`; papéis em `OU=role:<papel>`, **obrigatórios** nos certificados de utilizador; EKU `clientAuth` (utilizador), `serverAuth` (device), ambos (gateway) e `codeSigning` (policy authority). O handshake (Membro 4) extrai `subject_id` e `roles` **do certificado verificado**.

### 1.2 Formato do grant (proposta, §11.1)

JSON assinado com ECDSA P-256/SHA-256, assinatura Base64 DER sobre o JSON canónico de todos os campos exceto `signature`
(`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, o mesmo esquema dos bundles do gateway).

```json
{
  "grant_format": 1,
  "grant_id": "<128-bit hex minúsculo>",
  "subject_id": "<user_id 128-bit hex minúsculo, igual ao do certificado>",
  "issuer_id": "policy-authority",
  "role": "lab-operator | technician | auditor | incident-responder",
  "device_types": ["storage-cabinet"],
  "device_ids": ["<device_id>"],
  "actions": ["status", "unlock", "lock"],
  "not_before": "2026-12-20T08:00:00+00:00",
  "not_after":  "2026-12-20T20:00:00+00:00",
  "policy_version": 1,
  "context": {"zone": "lab-1", "time_window": {"start": "08:00", "end": "20:00"}},
  "signature": "<base64>"
}
```

Regras aplicadas pelo device:
* Campos desconhecidos → `GRANT_INVALID`. Pelo menos um de `device_types` / `device_ids` e pelo menos uma ação.
* `"*"` em `actions` **nunca** cobre ações de alto risco (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`).
* `subject_id` tem de ser igual ao do peer autenticado (grant roubado → `GRANT_SUBJECT_MISMATCH`).
* `role` tem de estar entre os papéis do certificado verificado. Um certificado sem papéis é negado (`ROLE_NOT_CERTIFIED`, fail-closed).
* `min_grant_policy_version ≤ policy_version ≤ versão da política instalada`.

### 1.3 Política (payload do `SignedBundle` com `bundle_type = "policy"`)

Ver `config/policies.example.json` (é a matriz de referência usada nos testes). Cada regra:
`{role, device_types, actions, modes ["normal"|"maintenance"], time_window?}`.

### 1.4 Revogação (payload do `SignedBundle` com `bundle_type = "revocation"`)

Iguais às chaves já usadas pelo gateway: `revoked_ids`, `revoked_cert_fingerprints` (SHA-256 hex do DER),
`revoked_cert_serials` (hex, zeros à esquerda ignorados), `revoked_grant_ids`.

* Versão estritamente crescente, persistida no device, também depois de reiniciar (`BUNDLE_ROLLBACK_REJECTED`).
* Se o bundle tiver `expires_at` e expirar, o device nega tudo (`POLICY_EXPIRED` / `REVOCATION_STALE`). Escolham validades compatíveis com o funcionamento offline (§3).

### 1.5 Provisioning

O device precisa de: `device_id` aleatório de 128 bits (nunca derivado do MAC), certificado + chave, CA, certificado da policy-authority e uma política inicial assinada (`initial_policy`). Nada disto vai para o Git.

---

## 2. Para o Membro 3 (`client/`, `gateway/`)

Compatibilidade testada em `tests/test_device_integration.py`, usando o `SecureLabBleClient` e o `MockBleTransport` reais.

* UUIDs GATT e cabeçalho de fragmentação `!HHHH`: idênticos aos de `client/ble_client.py`.
* **Public Status** (leitura sem sessão): `{"device_type","protocol_version","truncated_id"}`. Não incluímos `quarantined` porque a quarentena (opcional) não está implementada.
* **Nome anunciado:** `SLB1-CAB-<8 hex>` / `SLB1-ENV-…` / `SLB1-EQC-…`.
* **Pedido (§12)**: `resource` tem de ser o `device_type` **ou** o `device_id` do device (senão `RESOURCE_MISMATCH`). `timestamp` é obrigatório e tem de estar a ±5 min (`REQUEST_STALE`); `request_id` não se pode repetir (`REQUEST_REPLAYED`).
* **Ação de modo**: `maintenance-mode` com `params: {"enable": true|false}`, disponível em todos os tipos de device.
* **Grant**: o device só conhece os grants apresentados **no handshake** (`grant_data` → `presented_grants`). Um `grant_id` não apresentado dá `GRANT_NOT_PRESENTED`.
* **Management ack**: `{"accepted": bool, "reason_code": str, "bundle_type"?: str, "version"?: int}`. O `DistributionService.distribute_to_devices` funciona tal como está (testado).

### Observações sobre o código do Membro 3

1. ~~Records não pedidos~~ **Resolvido** (commit `ece17da`): o cliente trata agora o *close record* que o device envia quando há idle timeout, tempo de vida máximo, rekey ou revogação do peer, em vez de o ler como resposta ao pedido seguinte.
2. Com o MTU mínimo (fragmentos de 20 B, ou seja 12 B úteis) e `DEFAULT_MAX_FRAGMENTS = 256`, nenhuma mensagem passa de 3072 B. Um handshake com a cadeia de certificados tem de caber nisto, ou o MTU tem de ser negociado acima de 23 (o BlueZ normalmente negocia). Medido com o protocolo real do Membro 4: a maior mensagem de handshake tem 1198 B, por isso cabe mesmo com o MTU mínimo, desde que não haja certificados intermédios.
3. `requirements.txt`: o código usa `not_valid_before_utc`, que só existe a partir de `cryptography>=42`. O Python do sistema (Ubuntu 22.04) traz a 3.4.8. Pus o mínimo de versões no ficheiro.
4. ~~`technician` como admin do gateway~~ **Resolvido** (commit `ece17da`): `AUTHORIZED_GATEWAY_ADMIN_ROLES` passou a ser só `gateway-admin` e `incident-responder` (separação de funções, §11.3).
5. Em aberto: `BleakTransport` em `client/ble_client.py` usa sempre o adaptador BLE por omissão. Numa máquina com dois
   adaptadores (interno + dongle) o cliente pode ficar no errado. Sugestão: um parâmetro `adapter` passado ao bleak
   (`bluez={"adapter": "hci1"}` no `BleakScanner` e no `BleakClient`, resolvendo o dispositivo nesse adaptador antes de
   ligar). O laboratório de ataques já faz isto em `tests/_lab_env.py` (`AdapterBleakTransport`). Nota: device e
   cliente no **mesmo** PC (dois adaptadores) não funciona com o BlueZ (descobre, mas não liga); a demonstração
   precisa de duas máquinas.

---

## 3. Para o Membro 4 (`common/`)

O device chama o protocolo seguro através de `device/session_interface.py` (*sans-IO*, sem I/O BLE):

```python
class DeviceSessionProtocol(Protocol):
    def new_handshake(self, ctx: HandshakeContext) -> ServerHandshake: ...

class ServerHandshake(Protocol):
    def receive(self, message: bytes) -> HandshakeResult: ...   # HandshakeResult(outgoing=[bytes...], session=SecureSession|None)

class SecureSession(Protocol):
    session_id: str; peer: PeerIdentity; cipher_suite: str; protocol_version: str
    key_fingerprint: str                  # fingerprint não-secreta das chaves (demo §23.5)
    presented_grants: list[dict]          # grants enviados pelo cliente no handshake (crus)
    def unprotect(self, record: bytes) -> bytes   # RecordError("REPLAY_DETECTED" | "INTEGRITY_FAILURE" | ...), SessionClosedByPeer
    def protect(self, plaintext: bytes) -> bytes
    def needs_rekey(self) -> bool
    def counters(self) -> dict[str, int]
    def close(self) -> bytes | None       # devolve o close record e apaga as chaves
```

* `HandshakeContext` traz o certificado e a chave do device, a `trust_anchor` (CA) e `is_certificate_revoked(cert) -> reason | None`. **O handshake tem de chamar esta função antes de aceitar a sessão** (§10.2.6).
* `PeerIdentity(subject_id, cert_fingerprint, cert_serial, roles, profile)` tem de vir **do certificado verificado**.
* Configuração: `"session_protocol": "common.handshake:create_device_protocol"` no JSON do device (factory sem argumentos). Sem isto, o device recusa todos os handshakes.
* Comportamento do device: `RecordError` com motivo de replay é descartado e contado, e a sessão continua (para não dar um DoS fácil). Qualquer outro `RecordError` termina a sessão. Rekey = novo handshake completo (o device fecha a sessão quando `needs_rekey()` passa a verdadeiro).
* A fragmentação (`device/framing.py`) é compatível byte a byte com a do cliente. Se criarem `common/message_codec.py`, migramos os dois lados para lá.

---

## 4. Limitações conhecidas (para `docs/limitations.md`)

* **Um central BLE de cada vez.** O `bless` não expõe que central escreveu, nem o MTU negociado. A identidade de segurança vem sempre do certificado e nunca do endereço BLE. Uma nova sessão autenticada substitui a anterior.
* O tamanho dos fragmentos de notificação é inferido a partir do maior fragmento escrito pelo cliente (≤ ATT_MTU−3).
* O `bless` ignora o `offset` em leituras longas. O Public Status (≤ 89 B) cabe num único ATT read assim que o MTU for ≥ 90 (o BlueZ negocia até 517).
* O 2.º fator (TOTP) é verificado localmente no cliente. O device não o consegue verificar, por isso a garantia é: só um técnico desbloqueia a chave privada que o autentica.
* A cache de `request_id` é limitada (4096 entradas em 10 min). A defesa primária contra replay são os números de sequência do record layer.
* Quarentena, auditoria, rate limiting e NIDS (opcionais): não implementados.
