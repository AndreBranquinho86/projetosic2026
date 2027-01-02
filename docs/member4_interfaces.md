# Membro 4 — contratos de integração (`common/`)

Este documento descreve as interfaces disponibilizadas pelo protocolo seguro e o contrato do lado do dispositivo. O objetivo é permitir que `client/` e `device/` integrem o protocolo sem depender dos detalhes internos da criptografia.

## 1. Interface do cliente (Membro 3)

`common.handshake.SecureSessionAdapterImpl` implementa `client.ble_client.SecureSessionAdapter`.

```python
adapter = SecureSessionAdapterImpl(
    certificate_pem=client_certificate_pem,
    trust_peer=trust_peer,
)

session = await adapter.establish_session(
    auth_session=auth_session,
    peer_address=peer_address,
    send_handshake=send_handshake,
    recv_handshake=recv_handshake,
    grant_data=grant_data,
)

record = adapter.protect_record(session, plaintext)
plaintext = adapter.unprotect_record(session, record)
await adapter.close_session(session, send_record)
```

`trust_peer(cert, role)` é uma dependência de integração: tem de validar a cadeia X.509, validade, perfil/EKU, ligação da identidade ao certificado e revogação. A função devolve o identificador estável extraído do certificado. Não se deve usar o endereço BLE como identidade.

O cliente atual apresenta um grant por handshake (`grant_data: dict | None`). O dispositivo guarda-o em `session.presented_grants` como lista com zero ou um elemento; a autorização e a assinatura do grant são verificadas localmente pelo `device/`.

## 2. Interface do dispositivo (Membro 2)

`common.handshake:create_device_protocol` é a factory sem argumentos configurada em `config/devices.example.json`:

```json
{
  "session_protocol": "common.handshake:create_device_protocol"
}
```

A factory devolve um objeto que implementa `device.session_interface.DeviceSessionProtocol`:

```python
protocol = create_device_protocol()
handshake = protocol.new_handshake(ctx)
result = handshake.receive(message)
```

`ctx` é um `HandshakeContext` fornecido pelo `ProtectedDevice`. O handshake do servidor tem de:
- validar o certificado do cliente e a cadeia até `ctx.trust_anchor`;
- chamar `ctx.is_certificate_revoked(cert)` para cada certificado apresentado antes de aceitar a sessão;
- obter `subject_id` e papéis do certificado validado, nunca do JSON do ClientHello;
- verificar que `client_id` do ClientHello corresponde ao identificador do certificado;
- autenticar a assinatura do cliente sobre o transcript e `grant_data`;
- concluir a confirmação de chaves antes de devolver `HandshakeResult(session=...)`.

A implementação atual suporta certificados de cliente emitidos diretamente pela CA configurada ou com uma cadeia intermédia enviada em `client_certificate_chain`. O certificado do dispositivo é enviado como certificado folha no DeviceHello; a distribuição de intermediários para o cliente depende da definição final da PKI do Membro 1.

## 3. Fluxo de handshake (v1)

1. `ClientHello`: versão, suite, nonce aleatório, chave ECDH efémera P-256, certificado e `client_id`.
2. `DeviceHello`: versão/suite selecionadas, nonce, chave ECDH efémera, certificado do dispositivo e `session_id`; assinatura ECDSA do transcript.
3. `ClientAuth`: assinatura ECDSA do transcript, incluindo a representação JSON canónica de `grant_data`.
4. `DeviceFinished`: confirmação HMAC-SHA-256, com chave derivada por HKDF e domínio separado para o papel `device`, sobre o hash do transcript.
5. `ClientFinished`: confirmação HMAC-SHA-256 equivalente, com domínio separado para o papel `client`. Só depois desta mensagem o dispositivo devolve a sessão ao `ProtectedDevice`.

Perfil criptográfico: ECDSA P-256/SHA-256, ECDH efémero P-256, HKDF-SHA-256 e AES-128-GCM. As chaves de envio e receção são independentes.

## 4. Secure records

O `SecureRecordLayer` protege mensagens completas; a fragmentação BLE pertence ao transporte (`client/ble_client.py` e `device/framing.py`).

Cada record contém versão, tipo, `session_id`, número de sequência, comprimento e ciphertext/tag AES-GCM. Os números de sequência começam em zero e são estritamente ordenados em cada direção. O limite de utilização é de 2^20 records por chave/direção; ao aproximar-se desse limite, o dispositivo deve encerrar a sessão e exigir novo handshake. Um record de close é autenticado e provoca encerramento da sessão. Erros de autenticação/formato invalidam a sessão no cliente e no dispositivo.

No dispositivo:
- `RecordError` com sequência repetida/fora de ordem usa `REPLAY_DETECTED` e é descartado/contabilizado pelo `ProtectedDevice`;
- erros de integridade ou de formato terminam a sessão;
- `SecureSession.close()` devolve um close record (quando possível) e limpa o estado das chaves;
- `needs_rekey()` sinaliza que deve ser iniciado um novo handshake completo.

## 5. Identidade, papéis e integração com a PKI do Membro 1

A integração com `authority/pki.py` confirmou o seguinte perfil X.509:

- Identificadores de utilizador/dispositivo: 128 bits, 32 caracteres hexadecimais minúsculos, presentes no `CN` e no SAN URI (`urn:securelabble:<profile>/<id>`). Os valores de identidade encontrados têm de resolver para um único ID consistente.
- Roles de utilizador: atributos `OU=role:<role>`. Todos os atributos OU têm de seguir esta convenção e conter roles reconhecidas; certificados de utilizador sem roles são rejeitados.
- Certificados `user-client`: `BasicConstraints CA=False`, `KeyUsage digitalSignature` e EKU exatamente `clientAuth`.
- Certificados `device`: EKU exatamente `serverAuth`; o cliente valida o certificado do dispositivo através do callback `trust_peer` ligado a `authority.pki.validate_certificate()`.
- A CA atual é uma root P-256 autoassinada, com `keyCertSign` e `path_length=0`; os certificados finais são emitidos diretamente pela root, sem intermediários.

O lado do dispositivo em `common.handshake` foi atualizado para validar a root CA, a validade, as assinaturas da cadeia, a curva P-256, as extensões obrigatórias do certificado de cliente, o EKU exato, a identidade única e as roles OU. As roles e a identidade são sempre extraídas do certificado verificado; não são aceites como atributos declarados pelo cliente no handshake.

## 6. Limites e dependências

- O cliente atual fornece um único `grant_data` por handshake; múltiplos grants exigem alteração coordenada da interface do Membro 3.
- O `DeviceHello` transporta atualmente o certificado leaf do dispositivo. Isto é compatível com o perfil atual, porque a Authority emite certificados diretamente da root CA. Uma futura hierarquia com intermediários exigirá transportar/obter a cadeia completa.
- A validação criptográfica do grant e a autorização de operações continuam a ser responsabilidade local do `device/`, não do adapter criptográfico.
- A fragmentação BLE não é implementada em `common/message_codec.py`; os transportes existentes já tratam dessa camada.
- A integração com a PKI do Membro 1 está implementada e coberta por testes; continua a ser necessário validar a operação com hardware BLE físico.
