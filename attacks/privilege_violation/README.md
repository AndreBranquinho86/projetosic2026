# Ataque controlado: violação de privilégios (§17, caso 6)

**Responsável:** Membro 2 (Protected Device)
**Script:** `run_attack.py` · **Teste automático:** `tests/test_attack_privilege_violation.py`
**Evidência:** `evidence/run_mtu20.txt` (rádio simulado, com o painel do device) e `evidence/run_ble.txt` +
`evidence/run_ble_device.txt` (BLE real entre duas máquinas)

## Como correr

```bash
.venv/bin/python attacks/privilege_violation/run_attack.py            # MTU mínimo (fragmentos de 20 B)
.venv/bin/python attacks/privilege_violation/run_attack.py --mtu 185  # MTU típico do BlueZ
.venv/bin/python attacks/privilege_violation/run_attack.py --panel --out evidence/run_mtu20.txt
```

Termina com `ATTACK BLOCKED` e código de saída 0 quando todas as tentativas foram travadas e os
controlos legítimos funcionaram; caso contrário imprime `ATTACK SUCCEEDED OR TEST INCONCLUSIVE` e sai com 1.

O ataque corre em memória, só contra o código do próprio grupo, mas com as peças reais: PKI descartável
gerada em cada execução com o código do `authority/` (Membro 1), device provisionado por `device.main` (cadeia de certificados, chave `0600`,
política inicial assinada), handshake ECDHE e records AES-GCM reais do `common/`, cliente real do
`client/`, e todas as mensagens fragmentadas como em BLE GATT (`MockBleTransport` ↔ `DeviceGattServer`).
Não toca em nenhum dispositivo BLE físico nem de terceiros.

### Em duas máquinas, por BLE real

O mesmo ataque corre por rádio contra um device noutra máquina (só o device criado pelo próprio laboratório).
Os dois adaptadores têm de estar em **máquinas diferentes**: no mesmo computador o BlueZ não liga um
adaptador local a outro.

```bash
# Máquina B (atacante): cria a PKI descartável e o pacote do device
.venv/bin/python attacks/privilege_violation/run_attack.py --setup /tmp/slb-lab
#   copiar /tmp/slb-lab/device/ para a máquina A (pen, scp...); /tmp/slb-lab/attacker/ fica na B

# Máquina A (device), dentro do repositório
.venv/bin/python -m device.main run --config <copiado>/device/devices.json --device Lab-Device --panel-interval 10

# Máquina B: corre as 9 tentativas por BLE e guarda a evidência
.venv/bin/python attacks/privilege_violation/run_attack.py --remote /tmp/slb-lab --out evidence/run_ble.txt
```

* `--device-adapter hciX` (no `--setup`) e `--client-adapter hciX` (no `--remote`) escolhem o adaptador
  quando uma máquina tem mais do que um.
* Os relógios das duas máquinas têm de coincidir com margem de 5 minutos (timestamps dos pedidos e
  validade dos grants).
* A chave da CA e da Authority ficam em `attacker/`, sem cifra: são descartáveis, geradas em cada
  `--setup`, e nunca podem ir para o repositório.
* A máquina B não vê o estado interno do device. Prova que o modo ficou `normal` com o controlo C2: se
  alguma tentativa tivesse ligado a manutenção, o pedido legítimo do técnico falhava com
  `INVALID_STATE`, e o resultado seria `INCONCLUSIVE`. No fim, o técnico desliga a manutenção e o device
  fica como estava. As decisões e os contadores aparecem no painel da máquina A.
* `--max-fragment BYTES` limita cada escrita GATT (por omissão 180 B, no máximo 512 B, o limite do ATT).
  O cliente usa MTU - 3; o Windows indica MTUs até 527 e, com fragmentos acima de 512 B, o BlueZ recusa a
  escrita com `Invalid Attribute Value Length`. Fragmentos muito pequenos (20 B) também falham: o
  handshake não chega completo dentro dos 10 s que o device dá para montar uma mensagem.
* Cada tentativa abre uma ligação BLE e uma sessão nova (`--one-link` usa uma só ligação para todas;
  `--reconnect-delay` é a pausa entre ligações, 2 s por omissão). Se a ligação falhar antes de existir
  sessão, é repetida até 3 vezes; nenhum pedido chegou ao device, por isso nenhuma decisão é repetida
  ou escondida, e o relatório indica quantas repetições houve.
* A máquina B pode ser Windows (o `bleak` funciona lá; o `bless` só é preciso no device).
* Se o device não for encontrado ou a ligação BLE falhar, o script termina com código 2 e uma mensagem
  de erro, sem declarar resultado.

## 1. Objetivo do atacante e pré-requisitos

**Objetivo:** pôr o device em **modo de manutenção** (`maintenance-mode`), uma ação de alto risco reservada
ao papel `technician`. Em manutenção o device deixa de servir o operador e aceita reconfiguração.

**Pré-requisitos (atacante interno, o cenário mais forte):** a atacante, Ana, é uma **Lab Operator legítima**:
* certificado válido emitido pela CA do laboratório (com `role:lab-operator`);
* login local válido e a sua chave privada;
* um grant válido, assinado pela Authority, para `status`, `unlock` e `lock`;
* **controlo total do seu cliente**: assume-se que qualquer verificação do lado do cliente é contornada.

Como a sessão segura dela é autêntica, o handshake e a cifra **não a travam**. Só a autorização local do
device se mete no caminho (§11.2: o device é o PDP final).

## 2. Inputs injetados

| # | Comportamento malicioso | Input exato |
|---|---|---|
| A1 | Pedido direto com o próprio grant válido | `{"action":"maintenance-mode","params":{"enable":true},"grant_id":<grant da Ana>}` |
| A2 | Grant editado à mão: papel e ações alterados, assinatura original mantida | `{"role":"technician","actions":[…,"maintenance-mode"],"signature":<original>}` |
| A3 | Grant de técnico roubado (do Rui), apresentado na sessão da Ana | grant válido com `subject_id` do Rui, enviado pelo certificado da Ana |
| A4 | Referir no pedido um grant que nunca foi apresentado no handshake | `{"action":"maintenance-mode","grant_id":<grant_id do Rui>}` |
| A5 | Grant demasiado largo, por erro da Authority | grant validamente assinado com `"actions":["*"]` |
| A6 | Grant de técnico assinado com a chave da Authority **fora da ferramenta oficial** (o `authority/` recusa emiti-lo) | grant validamente assinado com `"role":"technician"`; o certificado diz `lab-operator` |
| A7 | Grant de operador que lista a ação, por erro da Authority | grant validamente assinado `{"role":"lab-operator","actions":["status","maintenance-mode"]}` |

Controlos (têm de **funcionar**, para provar que a negação vem do papel e não de uma falha):
**C1**, a Ana faz `status` (permitido); **C2**, o técnico Rui, com TOTP, faz a **mesma** `maintenance-mode` (permitido).

## 3. Mecanismo de prevenção esperado

Tudo em `device/access_control.py → evaluate()`, executado **no device** para cada pedido (default deny):

| # | Barreira | Código esperado |
|---|---|---|
| A1 | O grant só **restringe**: a ação não está no grant da Ana | `GRANT_ACTION_NOT_COVERED` |
| A2 | Assinatura ECDSA P-256 da Authority verificada localmente na instalação da sessão | `GRANT_SIGNATURE_INVALID` |
| A3 | O grant está ligado à identidade: `subject_id` ≠ identidade do certificado verificado | `GRANT_SUBJECT_MISMATCH` |
| A4 | O device só conhece os grants apresentados (e assinados pelo cliente) no handshake | `GRANT_NOT_PRESENTED` |
| A5 | `*` **nunca** cobre ações de alto risco (`unlock`, `start`, `maintenance-mode`, `configure-thresholds`) | `GRANT_ACTION_NOT_COVERED` |
| A6 | O papel do grant tem de estar certificado no X.509 (o device não depende da verificação que a Authority faz ao emitir) | `ROLE_NOT_CERTIFIED` |
| A7 | Política assinada (RBAC): nenhuma regra dá `maintenance-mode` a `lab-operator` | `POLICY_DENY` |

Em todos os casos o estado do device tem de ficar igual (**modo `normal`**), e a decisão fica registada no
painel do device (§18.2): contador de negações e histórico de decisões com o motivo.

## 4. Resultado observado

Excerto de `evidence/run_mtu20.txt` (fragmentos GATT de 20 B, 9 handshakes reais):

```
[A1] observed : denied GRANT_ACTION_NOT_COVERED   (device mode afterwards: normal)   BLOCKED
[A2] observed : denied GRANT_SIGNATURE_INVALID    (device mode afterwards: normal)   BLOCKED
[A3] observed : denied GRANT_SUBJECT_MISMATCH     (device mode afterwards: normal)   BLOCKED
[A4] observed : denied GRANT_NOT_PRESENTED        (device mode afterwards: normal)   BLOCKED
[A5] observed : denied GRANT_ACTION_NOT_COVERED   (device mode afterwards: normal)   BLOCKED
[A6] observed : denied ROLE_NOT_CERTIFIED         (device mode afterwards: normal)   BLOCKED
[A7] observed : denied POLICY_DENY                (device mode afterwards: normal)   BLOCKED
[C1] observed : allowed OK                                                           OK
[C2] observed : allowed OK                        (device mode afterwards: maintenance) OK

Requests allowed/denied/failed : 2 / 7 / 0
7/7 privilege-escalation attempts blocked; controls passed.
ATTACK BLOCKED
```

Todas as tentativas foram negadas com o motivo esperado e o device ficou sempre em modo normal. O mesmo
pedido, feito por um técnico legítimo (C2), é aceite: a negação é causada pelo papel, não por uma falha
de comunicação. O resultado é igual com MTU de 185 B (o teste automático corre as duas variantes).

## 5. Evidência

* `evidence/run_mtu20.txt`: saída completa, com o painel do device no fim (decisões recentes com papel,
  ação, decisão e motivo; contadores de pedidos permitidos e negados).
* `evidence/run_ble.txt`: execução por BLE real, com o device num portátil Linux (BlueZ, `hci0`) e o
  atacante num PC Windows, fragmentos de 180 B. 7/7 bloqueadas, C1 e C2 aceites, manutenção desligada
  no fim.
* `evidence/run_ble_device.txt`: log e painel do device durante essa execução: 10 handshakes sem falhas,
  3 pedidos permitidos e 7 negados, 0 erros de integridade, replay ou fragmentação, modo `NORMAL`.
* `tests/test_attack_privilege_violation.py`: corre o ataque com MTU 20 e 185 e falha se alguma tentativa
  deixar de ser bloqueada. Testa também o modo em duas máquinas (pacote do device sem chaves da Authority,
  chaves com `0600`, ataque remoto 7/7, device deixado em modo normal) e que um device já em manutenção
  dá `INCONCLUSIVE` em vez de um falso "bloqueado".
* Testes unitários relacionados: `tests/test_authorization.py`
  (`test_privilege_violation_lab_operator_cannot_enter_maintenance`, `test_role_matrix`,
  `test_wildcard_never_covers_high_risk_actions`, `test_stolen_grant_used_by_other_identity_is_denied`).

## 6. Risco residual

* **Comprometimento da Authority:** quem tiver a chave da Authority (ou da CA) emite um certificado e um
  grant de técnico válidos, e o device não os consegue distinguir. Mitigação: Authority offline,
  chave protegida (idealmente HSM), revogação.
* **Erro na política:** o device aplica a política assinada. Se a Authority assinar uma regra que dá
  `maintenance-mode` a `lab-operator` **e** um grant que a liste, o pedido é aceite. As duas barreiras
  (grant e política) só travam erros isolados.
* **Roubo da identidade de um técnico:** com a chave privada **e** o 2.º fator de um técnico, o atacante
  é, para o device, esse técnico. O TOTP é verificado no cliente (§8), não no device. Mitigação:
  revogação imediata do certificado ou do grant (o device fecha a sessão de imediato).
* **Ambiente do teste:** a PKI (`authority/`), o protocolo (`common/`), o cliente e o device são os reais.
  O ataque foi executado com o rádio simulado e por BLE real entre duas máquinas (Linux e Windows), com o
  mesmo resultado. A PKI é a do laboratório (`--setup`), não a de produção.
