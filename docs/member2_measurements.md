# Medições do Protected Device (Membro 2)

Geradas por `tests/measure_device_performance.py` em 2027-01-01 17:46.
Ambiente: x86_64, AMD Ryzen 7 5800H with Radeon Graphics, Python 3.10.12, cryptography 51.0.1. 50 repetições; valores em ms: mediana (p95, mín., máx.).

Cliente, protocolo (`common/`) e device reais na mesma máquina, com fragmentação GATT de 20 B por fragmento mas **sem rádio**: os tempos medem só processamento. O tempo real por BLE soma a latência do rádio (ver a secção BLE).

## Tempos (processamento)

| Medição | Valor (ms) |
|---|---|
| Handshake seguro completo (cliente + device, 5 mensagens) | 3.01 (p95 3.23, mín. 2.86, máx. 3.97) |
| Tempo de CPU do device num handshake | 1.35 (p95 1.48, mín. 1.29, máx. 2.17) |
| Tempo de relógio do device num handshake | 1.33 (p95 1.47, mín. 1.27, máx. 2.14) |
| Ida e volta de um comando protegido (`status`) | 0.31 (p95 0.40, mín. 0.30, máx. 1.31) |
| Tempo de CPU do device num comando (decifrar, validar, autorizar, executar, cifrar) | 0.16 (p95 0.20, mín. 0.15, máx. 0.55) |

Sessões repetidas: 50 handshakes deram **50 impressões digitais de chave diferentes** (chaves novas em cada sessão).

## Overhead de um comando representativo (`status` no armário)

| | Texto claro | Record AES-GCM | Overhead do record |
|---|---|---|---|
| Pedido | 205 B | 251 B | 46 B (cabeçalho 30 B + tag 16 B) |
| Resposta | 123 B | 169 B | 46 B |

Com a fragmentação GATT (cabeçalho de 8 B por fragmento):

| Payload por fragmento | Fragmentos do pedido | Bytes do pedido no ar | Overhead total vs texto claro |
|---|---|---|---|
| 20 B | 21 | 419 B | 214 B (104 %) |
| 64 B | 5 | 291 B | 86 B (42 %) |
| 182 B | 2 | 267 B | 62 B (30 %) |
| 244 B | 2 | 267 B | 62 B (30 %) |

## Memória do estado da sessão no device

Estimativa (soma de `sys.getsizeof` sobre tudo o que é alcançável a partir da sessão ativa: chaves, estado do record layer, identidade do peer e grant verificado): **~6.4 KiB** por sessão (mín. 6.4, máx. 6.4). O device tem no máximo uma sessão de cada vez; a cache de `request_id` é limitada a 4096 entradas.
