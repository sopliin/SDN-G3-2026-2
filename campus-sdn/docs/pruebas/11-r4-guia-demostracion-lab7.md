# R4 en vivo: guía de demostración del LAB7 (G3)

**Requerimiento:** R4. Detectar y mitigar ataques DDoS *brute-force* volumétricos en la intranet
**Sesión:** LAB7, pre-sustentación técnica (20 min de exposición del grupo; **R4 ≈ 10 min**, a cargo de Rodrigo)
**Estado actual:** ajustada al slice del **2026-11-27 22:15 UTC**: `srv3` es maestro de los 6 switches, la VIP está en `srv2` y la cadena R4 sigue en `srv2`. La validación de las 08:05 UTC se conserva como referencia histórica; después del failover de prueba la mastership cambió.

**Validación de referencia:** 2026-11-27, 07:45–08:05 UTC, con la configuración y el código definitivos (8 pruebas reales). La evidencia original (`evidencias-2026-11-27/validacion-final/`) no está incluida en este repositorio; las cifras de §9 se citan como referencia y la demo actual genera su propia evidencia.

> **Todo corre dentro del slice.** Cada comando de esta guía se ejecuta en una VM (h1–h4, gateway, SW3, srv2). La laptop solo abre las sesiones SSH (y, si quieres, el navegador con la interfaz de ONOS por túnel). No se usa Docker local, ni scripts propios, ni archivos de la laptop durante la demo.

---

## Índice

1. [Qué pide el LAB7 para R4 y dónde se ve cada punto](#1-qué-pide-el-lab7-para-r4-y-dónde-se-ve-cada-punto)
2. [Estado de la cancha (qué se corrigió el 27-11)](#2-estado-de-la-cancha-qué-se-corrigió-el-27-11)
3. [Explicación técnica](#3-explicación-técnica)
4. [Datos del escenario](#4-datos-del-escenario)
5. [Verificación previa (15 min antes, en las VMs)](#5-verificación-previa-15-min-antes-en-las-vms)
6. [Terminales y comandos](#6-terminales-y-comandos)
7. [Guion de 10 minutos](#7-guion-de-10-minutos)
8. [Cómo se demuestra que nada está «hardcodeado»](#8-cómo-se-demuestra-que-nada-está-hardcodeado)
9. [Valores esperados (medidos)](#9-valores-esperados-medidos)
10. [Preguntas probables y respuestas](#10-preguntas-probables-y-respuestas)
11. [Si algo falla en vivo](#11-si-algo-falla-en-vivo)
12. [Al terminar](#12-al-terminar)
13. [Evidencias de referencia](#13-evidencias-de-referencia)

---

## 1. Qué pide el LAB7 para R4 y dónde se ve cada punto

El enunciado exige además: *«generar el ataque desde un equipo de su topología y evidenciar la alerta, la regla instalada en el switch y el registro del incidente»*, conforme al diseño y a las 6 pruebas unitarias del informe previo (R4-01…R4-06).

| # | Mínimo del LAB7 | Min. del guion | Evidencia en pantalla | Observador independiente de nuestro software |
|---|---|---|---|---|
| 1 | Servidores a proteger definidos | 0:00 | `MONITOR_TARGETS=10.0.0.104` en el contenedor `s2-monitor` | `docker inspect` en srv2 |
| 2 | Monitoreo de tráfico (bps o pps) | 0:00 y siempre | `MetricSample` cada 2 s: `pps`, `Mb/s`, orígenes | contador del kernel de h4 (`/sys/class/net/ens4/statistics/rx_packets`) |
| 3 | Umbrales definidos por el grupo | 0:00 | `DETECTION_SIGMA=5`, `DETECTION_MIN_PPS=30000`, `DETECTION_CONSECUTIVE=2`, `DETECTION_CLEAR=5`, `RATE_LIMIT_PPS=1000`, `MITIGATION_TTL_S=60`, `SAMPLE_INTERVAL_S=2`; atribución ≥ max(50 pps, 20 %) (`monitor/main.py:147`) | `docker inspect` |
| 4 | Detección del servidor atacado y de los atacantes | 3:30 | `AnomalyDetected`: `target.ip=10.0.0.104`, `origins=[MAC de h1, of:…03, puerto 3]` | `ip link` en h1 (MAC) y `/onos/v1/hosts` (puerto) |
| 5 | Mitigación mediante meters o drop | 3:30 | `priority=1000,ip,in_port=3,dl_src=<MAC h1>,nw_dst=10.0.0.104 actions=meter:N,NORMAL` + banda `drop rate=1000 pktps` | `ovs-ofctl` y `meter-stats` **en el propio SW3** |
| 6 | Retiro de la mitigación al terminar el ataque | 6:00–8:00 | la regla 1000 **y su meter** desaparecen ≈60 s después del Ctrl+C; `MitigationExpired`; incidente `closed` | `ovs-ofctl` en SW3 |
| 7 | Logs de incidentes | 5:00 y 6:15 | `GET /incidents` (apertura, orígenes, verificación, liberación, `duration_s`) y la cadena de 6 eventos en Auditoría | Auditoría: dos instancias leídas por separado |
| 8 | Flujo completo ataque → mitigación → recuperación | 1:00–9:00 | todo lo anterior, en orden, con h2 haciendo ping y HTTP todo el tiempo | ping de h2 (0 % de pérdida) |
| 9 | Tráfico legítimo masivo sin bloqueo («publicación de notas») | 2:00 | 30 descargas simultáneas del PDF de notas (h1, h2, gateway): **sin regla 1000, sin incidente**, todas HTTP 200 | contador del kernel de h4 + `ovs-ofctl` |

**Pruebas unitarias:** las 6 del informe previo (19 casos, `campus-sdn/tests/unit/test_ip7_r4_ddos.py`) más 7 de las correcciones del 27-11 (`test_r4_release_and_attribution.py`). Suite completa: **520 passed, 1 skipped**. Se citan al cierre; en el laboratorio no se ejecutan (la demo es en el slice).

---

## 2. Estado de la cancha (qué se corrigió el 27-11)

### 2.1 Problemas encontrados en el ensayo y cómo quedaron

| # | Problema medido | Causa | Corrección aplicada | Verificado |
|---|---|---|---|---|
| D1 | **ARP caído** en la red de datos desde las 07:14:57 UTC (afectaba también a R1/R2) | SW3 envió a ONOS una extensión ONF (`experimenter 0x4F4E4600`) que ONOS no decodifica y cortó los canales OpenFlow; la mastership pasó a srv1/srv3. El 27-11 se devolvió a srv2, pero **después del failover de prueba quedó en srv3**. En el estado actual `proxyarp` está `ACTIVE` en los tres nodos y el portal/ARP funcionan con srv3 como maestro; la dependencia de que «solo srv2 contesta ARP» no se reproduce hoy | `proxyarp` reactivado en los tres nodos; si se cambia la maestría, ejecutar `reconcile_mastership.py` para alinear el rol de OVS | h1 resuelve VIP/h2/h4/gw; **srv3 maestro de los 6** al 22:15 UTC |
| D2 | **Meters huérfanos**: 38 en los 6 switches | al vencer la regla 1000, nadie borraba su meter | se borraron los 38; **código**: el Monitor, al liberar, ordena `WITHDRAW` por I2 y el adaptador retira los meters a los que ya no apunta ninguna regla | 0 meters en los 6 switches después de cada una de las 7 liberaciones |
| D3a | **Atribución intermitente** (1 de 5 ataques sin atacante → meter por destino en todos los switches; h2 perdió 17 % de pings) | contadores de puerto y de regla sondeados por separado; con ventana de 1 s el de la regla de h1 a veces no se refrescaba, y la Detección tomaba los orígenes solo de la ventana que dispara | ventana del Monitor de **2 s** y, en el **código**, la Detección **une los orígenes de toda la racha** | 7/7 ataques atribuidos al atacante correcto |
| D3b | **Falso positivo con la publicación de notas** (INC-0015 del ensayo: h1 y h2 limitados) | piso de 1000 pps; las descargas legítimas llegan a ~18 k pps | piso `DETECTION_MIN_PPS` **30 000** pps (el pico legítimo medido fue 18 190 pps en ventanas de 2 s; un flood de un equipo da 65–115 k pps) | carga de notas: 0 reglas, 0 incidentes, 4 463 descargas HTTP 200 |

**Configuración vigente** (`campus-sdn/deploy/compose/r4-campaign.yml`, aplicada con `make r4-campaign-on`): cadena R4 en srv2 mientras la VIP está en srv2 (`chain_ha.sh` la mueve con la VIP); Monitor `SAMPLE_INTERVAL_S=2`, `MONITOR_TARGETS=10.0.0.104`; Detección `DETECTION_MIN_PPS=30000`, σ 5, 2 ventanas, rearme 5; Políticas `MITIGATION_TTL_S=60`, meter 1000 pps; ONOS sondea puertos y reglas cada 1 s.

**Código (commit `b2c662d`):** `services/monitor/main.py` (`_withdraw_released`), `services/detection/main.py` (orígenes de la racha), `services/controller_adapter/main.py` (`sweep_unused_meters`, retiro de un incidente de la otra instancia), `tests/unit/test_r4_release_and_attribution.py`, `deploy/compose/r4-campaign.yml`.

**Cómo se desplegó (dentro del slice):** en srv2 y srv3 se construyeron las imágenes `campus-sdn-{monitor,detection,controller_adapter}:latest` **encima de las imágenes ya cargadas**, copiando solo el `main.py` corregido (`/opt/campus-sdn/r4fix/Dockerfile.*`). No hace falta internet ni Docker local. Las imágenes anteriores quedaron como `:pre-r4fix` para revertir (§12). Para el despliegue formal, el siguiente `make build` + `make deploy` desde el repo produce el mismo código.

### 2.2 Limitaciones que siguen (y qué decir si preguntan)

| Hecho | Detalle | Qué decir |
|---|---|---|
| Un ataque < 30 000 pps no se detecta | es el precio de no castigar la publicación de notas (pico legítimo medido 18 k pps) | «El umbral está dimensionado entre el pico legítimo que medimos y el flood; un ataque más lento que el pico legítimo de un día de notas no lo distinguimos por volumen.» |
| El TTL es por **inactividad** | ONOS retira la regla cuando su contador no cambia en 60 s (en OVS no hay `hard_timeout`); medido: liberación a 72–86 s con 15 s de ataque | «La mitigación dura lo que dura el ataque y se retira sola 60 s después del último paquete.» |
| ARP y maestría | `proxyarp` está `ACTIVE` en los tres nodos y el portal/ARP funcionan con `srv3` como maestro; la dependencia de `srv2` no se reproduce en el estado actual. Si se cambia la maestría, el rol OpenFlow de OVS puede quedar desalineado | Verificar el maestro por dispositivo y ejecutar `reconcile_mastership.py` tras cualquier cambio; no forzar `srv2` sin reconciliar (§11). |
| Estado en memoria | Incidentes, Monitor, Detección y el registro de órdenes del adaptador se pierden al reiniciar: un incidente con mitigación activa queda `open`; **una sesión abierta antes de reiniciar el adaptador no se retira con el logout** (404) | No reiniciar nada durante la demo. Mejora: persistir en PostgreSQL. Avisa a R1/R2: no reiniciar `onos-adapter` con sesiones abiertas. |
| Auditoría y Consola: dos instancias | cada una guarda la mitad de los eventos (misma cola) | Por eso la cadena se lee de las dos (T6, comando (e)). |
| `MitigationVerified.rates_after` ≈ 1–15 k pps | promedia las 3 ventanas tras la orden, incluida la de transición | «El objetivo es caer a ≤ 50 % del pico y se cumple; el contador de h4 muestra el valor estable.» |
| `PUT /thresholds` no cambia la Detección | los umbrales se leen del entorno del contenedor | No prometerlo en vivo. |
| Ataque distribuido | un origen con < 20 % del total no se atribuye | Límite declarado del diseño. |
| En reposo, el Monitor lista como «orígenes» a srv2/srv3 en SW1 | sus reglas de confianza 60 no tienen destino y cuentan todo su tráfico | «Son candidatos, no atacantes: sin anomalía no hay alerta ni mitigación.» |
| El atacante pierde también su tráfico legítimo hacia la víctima | en la prueba mixta, 8 descargas de h1 fallaron: su tráfico hacia h4 pasa por el meter | Es lo esperado: se limita al equipo atacante, no a los demás. |

---

## 3. Explicación técnica

### 3.1 La cadena

```
 h1 (atacante, sesión académica)                         h4 = servidor web de la intranet (10.0.0.104)
   │ hping3 --flood                                        ▲
   ▼                                                       │
 SW3 ──► SW2 ──► SW1 ──► SW4 ──► SW5 ──► SW6 ──────────────┘   (OVS, OpenFlow 1.3, fail_mode secure)
   ▲                                       │
   │ (5) regla 1000 + meter en el puerto   │ contadores de puerto y de regla (ONOS los sondea cada 1 s)
   │     de ingreso del atacante           ▼
 ONOS ×3 (Atomix) ◄── REST ── Adaptador I2 (srv2:8090) ◄── GET /counters, /rules, /associations
                                   ▲                                │
                     (4) POST /orders APPLY_MITIGATION              ▼
                                   │                      (1) Monitor (8003): MetricSample cada 2 s
                              Políticas (8006)                       │   bus RabbitMQ (srv1)
                                   ▲                                 ▼
                       IncidentOpened (3)                 (2) Detección (8004): línea base + umbrales
                                   │                                 │
                              Incidentes (8005) ◄──── AnomalyDetected
                                   │
     Monitor: MitigationVerified (6); al desaparecer la regla, MitigationExpired + WITHDRAW por I2 (7) → meter retirado, incidente closed
     Auditoría (8007) consume todos los eventos
```

Regla del diseño: **el evento informa (bus), el comando ejecuta (API I2)**. Todo flujo entra por la REST de ONOS.

### 3.2 Paso a paso

| # | Módulo | Qué hace | Código (`campus-sdn/services/`) |
|---|---|---|---|
| 1 | **Monitor (M4)** | Cada 2 s lee por I2 los contadores. **Tasa hacia la víctima:** `pps = Δ packetsSent del puerto donde ONOS ubica a 10.0.0.104 / Δt` (SW6 puerto 4). **Orígenes:** por cada regla `IN_PORT + ETH_SRC` (sesión 200, confianza 60) cuyo destino cubre a la víctima, `tasa = Δ paquetes / Δt`; es atacante si `tasa ≥ max(50 pps, 20 % de pps)` | `monitor/main.py:97` `compute_samples`, `:147` |
| 2 | **Detección (M5)** | Línea base por destino (Welford: media y σ, solo con ventanas normales). Ventana anómala si `(pps − media)/σ ≥ 5` **y** `pps ≥ 30 000`. Alerta tras **2 ventanas anómalas seguidas**, con los orígenes de **toda la racha**; no repite; se rearma tras 5 normales; la anomalía no contamina la línea base | `detection/main.py` `handle_event` |
| 3 | **Incidentes (M7)** | Abre `INC-NNNN` (secuencial) con destino, orígenes, tasas, severidad; publica `IncidentOpened` | `incidents/main.py:47` |
| 4 | **Políticas (M6)** | `flood` con orígenes y severidad crítica → `BLOCK_SOURCE` (DROP); si no → `RATE_LIMIT` (meter). Con `DETECTION_CRITICAL_PPS=0` siempre es meter. Ordena `APPLY_MITIGATION` (`rate_pps=1000`, `ttl_s=60`) | `policies/main.py:67`, `:80–83` |
| 5 | **Adaptador I2 (M3)** | Por atacante: meter en **su** switch (`PKTS_PER_SEC`, banda `DROP 1000`) y regla **1000** `IN_PORT + ETH_SRC + IPV4_DST=víctima/32 → meter, NORMAL`, `timeout 60`. Sin orígenes: meter por destino en todos los bordes (nunca bloquea a ciegas) | `controller_adapter/main.py` `apply_mitigation` |
| — | Prioridades | mitigación **1000** > denegación de perfil 210 > sesión 200 > esqueleto 150/100 > confianza 60 > 10. El tráfico de h1 hacia h4 deja de coincidir con su sesión y pasa por el meter; el resto de su tráfico sigue normal | LLD `06_reglas.md` |
| 6 | **Verificación** | compara la tasa antes (máx. de las 5 últimas ventanas) con el promedio de las 3 siguientes: `meets_objective` si cae a ≤ 50 % | `monitor/main.py` `_verify` |
| 7 | **Liberación** | la regla 1000 estaba y ya no está → `MitigationExpired` + `WITHDRAW` por I2 (el adaptador retira los meters que ya no usa ninguna regla) → incidente `closed` con `duration_s` | `monitor/main.py` `release_mitigation`, `_withdraw_released`; `controller_adapter/main.py` `sweep_unused_meters`; `incidents/main.py` `record_release` |

### 3.3 Por qué estas decisiones

- **Contadores OpenFlow y no Suricata:** la VNRT no entrega la NIC de espejo que Suricata necesita; los contadores existen siempre y además dicen **por qué puerto entró** el atacante.
- **Meter y no DROP:** el atacante es un usuario autenticado (quizá con el equipo comprometido); se corta el volumen hacia la víctima sin dejarlo sin red. El DROP queda para severidad crítica.
- **En el ingreso (SW3), no en la víctima (SW6):** el ataque no recorre el núcleo.
- **2 ventanas de 2 s + piso absoluto:** en reposo σ ≈ 1 pps y cualquier ping «se desviaría» 5σ; el piso, dimensionado sobre el pico legítimo medido, evita castigar la publicación de notas; dos ventanas evitan alertar por un pico; 2 s garantizan que cada ventana incluya un sondeo de las reglas.
- **TCP legítimo está autorregulado:** los clientes envían en proporción a lo que el servidor responde (ACK); con el servidor saturado medimos ≤ 18 k pps hacia h4. Un flood no espera respuesta: 65–115 k pps desde un solo equipo.
- **Una sola instancia de la cadena (el nodo de la VIP; hoy srv2):** con dos consumidores en la misma cola, cada detector vería la mitad de las ventanas.

---

## 4. Datos del escenario

Verificados el 2026-11-27 (cambian si se recrea el slice).

| Papel | Equipo | IP datos | MAC (ens4) | Switch / puerto | Cuenta |
|---|---|---|---|---|---|
| Atacante | h1 | 10.0.0.101 | `fa:16:3e:79:48:f0` | SW3 (`of:0000000000000003`) / 3 | `USR-0003` / `user_0003` (académico) |
| Cliente legítimo | h2 | 10.0.0.102 | `fa:16:3e:6e:90:ee` | SW3 / 4 | `USR-0004` / `user_0004` (académico) |
| Víctima: servidor web de la intranet | h4 | 10.0.0.104 | `fa:16:3e:2c:c9:01` | SW6 / 4 (confianza 60) | — |
| Operador | h3 | 10.0.0.103 | `fa:16:3e:0b:3a:f4` | SW6 / 3 | `ADM-BENCH` (`network_admin`, contraseña + TOTP) |
| Observador y tercer cliente | gateway | 10.0.0.1 (`ens5`) | `fa:16:3e:91:bb:a5` | SW1 / 8 | — |

- `USR-0003`/`USR-0004` no chocan con las cuentas de R1/R2 (`USR-0001`, `USR-0002`, `USR-0005`).
- **Operador:** la guía usa `ADM-BENCH`; existe en PostgreSQL y es el operador formal de la demo. Si el `bench/slice.env` local define `ADM-LAB` (operador temporal de campañas), usa ese usuario y su TOTP en T5/T6; no mezcles credenciales.
- Puertos: portal 8080 (VIP 10.0.0.10), Monitor 8003, Detección 8004, Incidentes 8005, Auditoría 8007, adaptador I2 8090. Cadena R4 en el nodo de la VIP (**hoy srv2, 10.0.0.12**); Auditoría en srv2 **y** srv3 (10.0.0.13). El gateway las alcanza por el plano de datos.
- SSH: gateway `ssh ubuntu@10.20.12.185`; h1–h4 `-p 5001…5004`; srv1–3 `-p 5011…5013`; sw1–6 `-p 5021…5026`. `sudo` pide la contraseña del slice.
- **Incidentes:** el servicio está en memoria y se reinició a las 19:16 UTC; al 22:15 UTC `/incidents` en srv2 devuelve **0**. El próximo incidente será `INC-0001`; no fijes IDs de una validación anterior.

---

## 5. Verificación previa (15 min antes, en las VMs)

### Acceso SSH a los equipos

Desde la laptop, con la VPN conectada (`utun`, 10.8.0.0/24). Todas las VMs se alcanzan por DNAT del gateway `10.20.12.185`, usuario `ubuntu`; `sudo` pide la contraseña del slice.

| Equipo | Comando | Gestión (`ens3`) | Datos |
|---|---|---|---|
| gateway | `ssh -t ubuntu@10.20.12.185` | 192.168.0.1 | 10.0.0.1 (`ens5`) |
| srv1 | `ssh -t -p 5011 ubuntu@10.20.12.185` | 192.168.0.11 | 10.0.0.11 |
| srv2 | `ssh -t -p 5012 ubuntu@10.20.12.185` | 192.168.0.12 | 10.0.0.12 |
| srv3 | `ssh -t -p 5013 ubuntu@10.20.12.185` | 192.168.0.13 | 10.0.0.13 |
| SW1 (núcleo) | `ssh -t -p 5021 ubuntu@10.20.12.185` | 192.168.0.21 | — |
| SW2 (distribución) | `ssh -t -p 5022 ubuntu@10.20.12.185` | 192.168.0.22 | — |
| SW3 (acceso h1/h2) | `ssh -t -p 5023 ubuntu@10.20.12.185` | 192.168.0.23 | — |
| SW4 (núcleo) | `ssh -t -p 5024 ubuntu@10.20.12.185` | 192.168.0.24 | — |
| SW5 (distribución) | `ssh -t -p 5025 ubuntu@10.20.12.185` | 192.168.0.25 | — |
| SW6 (acceso h3/h4) | `ssh -t -p 5026 ubuntu@10.20.12.185` | 192.168.0.26 | — |
| h1 (atacante) | `ssh -t -p 5001 ubuntu@10.20.12.185` | 192.168.0.101 | 10.0.0.101 |
| h2 (legítimo) | `ssh -t -p 5002 ubuntu@10.20.12.185` | 192.168.0.102 | 10.0.0.102 |
| h3 (operador) | `ssh -t -p 5003 ubuntu@10.20.12.185` | 192.168.0.103 | 10.0.0.103 |
| h4 (víctima) | `ssh -t -p 5004 ubuntu@10.20.12.185` | 192.168.0.104 | 10.0.0.104 |

### Verificación

Hazla **después** de que R1/R2 terminen. Todo es lectura salvo los pasos marcados.

| # | Dónde | Comando | Esperado | Si no |
|---|---|---|---|---|
| 1 | gateway | `curl -s -u karaf:karaf http://192.168.0.12:8181/onos/v1/devices \| grep -o '"available":true' \| wc -l` | `6` | `08-demostracion-en-vivo.md` §6 |
| 2 | gateway | `for n in 1 2 3 4 5 6; do curl -s -u karaf:karaf "http://192.168.0.12:8181/onos/v1/mastership/of:000000000000000$n/master"; echo; done` | 6 líneas con `nodeId` no vacío; al 22:15 UTC, `srv3` en las 6 | §11, fila «ARP» |
| 3 | h1 | `sudo arping -c 2 -w 3 -I ens4 10.0.0.104` y `sudo arping -c 2 -w 3 -I ens4 10.0.0.10` | `2 packets received` en ambos | §11, fila «ARP» |
| 4 | srv2 | `sudo docker inspect -f '{{.Name}}{{range .Config.Env}}{{println}}  {{.}}{{end}}' s2-monitor s2-detection s3-policies \| grep -E '^/\|TARGETS\|SAMPLE\|DETECTION_\|RATE_LIMIT\|TTL'` | `SAMPLE_INTERVAL_S=2`, `DETECTION_MIN_PPS=30000`, `MITIGATION_TTL_S=60` | (escritura) en srv2: `cd /opt/campus-sdn/deploy/compose && sudo docker compose -p campus-sdn -f srv2-platform.yml -f r4-campaign.yml up -d --no-build --no-deps monitor detection policies`; en srv3: `… -f srv3-platform.yml -f r4-campaign.yml up -d --no-build --no-deps policies && sudo docker stop s2-monitor s2-detection s3-incidents` (lo mismo que `make r4-campaign-on`); esperar 1 min |
| 5 | srv3 | `sudo docker ps --format '{{.Names}}' \| grep -cE 's2-monitor\|s2-detection\|s3-incidents'` | `0` (la cadena vive en el nodo de la VIP; hoy srv2) | ídem paso 4 |
| 6 | gateway | `curl -s -u karaf:karaf http://192.168.0.12:8181/onos/v1/configuration/org.onosproject.provider.of.flow.impl.OpenFlowRuleProvider` | `"flowPollFrequency":"1"` | `07-campanas-en-el-slice.md` §2 |
| 7 | SW3 | `sudo ovs-ofctl -O OpenFlow13 dump-flows br0 \| grep -cE 'priority=(200\|1000)'` y `sudo ovs-ofctl -O OpenFlow13 dump-meters br0` | `0` y ningún meter | si hay reglas 200 de otra persona: pedir logout; reglas 1000: esperar 60 s |
| 8 | h1, h2, h4, gateway | `sudo arping -c 2 -I ens4 10.0.0.1 >/dev/null` (en el gw: `-I ens5 10.0.0.104`) | — | hace que ONOS conozca a todos |
| 9 | gateway | `curl -s -u karaf:karaf http://192.168.0.12:8181/onos/v1/hosts \| python3 -m json.tool \| grep -E '"mac"\|"elementId"\|"port"'` | h1 → `…03`/3, h2 → `…03`/4, h4 → `…06`/4 | arping de nuevo |
| 10 | h4 | crear el PDF y levantar el servidor (T2, §6); detalle y verificación abajo | `LISTEN … :8000` | abajo |

Si el `nodeId` de ONOS no coincide con el rol `master` de OVS, ejecutar `deploy/scripts/reconcile_mastership.py` en los seis switches (runbook 03 §6). No cambies la maestría solo para que diga `srv2`: el maestro actual es `srv3` y el portal/ARP funcionan con él.

**Paso 10 en detalle.** El «PDF» no es un PDF real: son 2 MB de bytes aleatorios con el nombre `notas-2026-2.pdf`. h4 hace de servidor web de la intranet que publica las notas; h2 y el gateway lo descargan en bucle como tráfico legítimo, y lo que se mide es si siguen recibiendo `200` durante el ataque. Solo importan el tamaño y el nombre. `/tmp` se borra si h4 se reinicia: repetir este paso antes de cada demo.

```bash
# en h4: crear el archivo y levantar el servidor
mkdir -p /tmp/notas && cd /tmp/notas && head -c 2000000 /dev/urandom > notas-2026-2.pdf
python3 -m http.server 8000 >/tmp/web.log 2>&1 &
```

```bash
# 10.1 · en h4: el puerto escucha      → LISTEN 0 5 0.0.0.0:8000 0.0.0.0:*
ss -ltn | grep :8000
# 10.2 · en h4: el archivo existe      → tamaño 2000000
ls -l /tmp/notas/notas-2026-2.pdf
# 10.3 · en el gateway o h2 (atraviesa la red SDN) → 200 2000000B 0.0xs
curl -s -o /dev/null -w '%{http_code} %{size_download}B %{time_total}s\n' http://10.0.0.104:8000/notas-2026-2.pdf
```

Copiar los comandos desde este bloque: si la vista previa de Markdown convierte la URL en enlace, al pegarla aparece entre `< >` y bash responde `syntax error near unexpected token 'newline'`.

- 10.1 vacío: el servidor no arrancó; ver `cat /tmp/web.log`. `Address already in use` significa que ya había uno corriendo y sirve igual.
- 10.1 bien pero 10.3 falla: es la red, no el servidor; repetir el `arping` del paso 8 en h4.

**Línea base:** la Detección necesita al menos 3 ventanas normales tras su último reinicio: si el paso 4 recreó algo, espera **1 minuto**.

---

## 6. Terminales y comandos

Seis terminales SSH desde la laptop (fuente grande, fondo oscuro). Cada comando corre **en la VM** de su terminal.

| Terminal | Abrir con | Para qué |
|---|---|---|
| **T1 · SW3** | `ssh -t -p 5023 ubuntu@10.20.12.185` | reglas 200/1000 del switch de acceso de h1/h2 y su meter |
| **T2 · h4 (víctima)** | `ssh -t -p 5004 ubuntu@10.20.12.185` | servidor web y contador del kernel |
| **T3 · h1 (atacante)** | `ssh -t -p 5001 ubuntu@10.20.12.185` | login, descargas y `hping3` |
| **T4 · h2 (legítimo)** | `ssh -t -p 5002 ubuntu@10.20.12.185` | login, descargas, ping y HTTP continuos |
| **T5 · h3 (operador)** | `ssh -t -p 5003 ubuntu@10.20.12.185` | login de ADM-BENCH (contraseña + TOTP) → token. Si el `bench/slice.env` local define `ADM-LAB`, usa ese usuario y su TOTP; no mezcles credenciales |
| **T6 · gateway (observador)** | `ssh -t ubuntu@10.20.12.185` | APIs de Monitor, Detección, Incidentes y Auditoría; tercer cliente de las notas |
| T7 · srv2 (solo al inicio) | `ssh -t -p 5012 ubuntu@10.20.12.185` | `docker inspect` de la configuración |
| Navegador (opcional) | túnel `ssh -N -L 8181:192.168.0.12:8181 ubuntu@10.20.12.185` → `http://localhost:8181/onos/ui` (karaf/karaf) | topología y *Flows* de `of:…03` |

### T1 · SW3
```bash
sudo watch -n1 'ovs-ofctl -O OpenFlow13 dump-flows br0 | grep -E "priority=(200|1000)" | sed -E "s/cookie=[^,]*, //"'
# en otra pestaña de SW3, cuando aparezca actions=meter:N
sudo ovs-ofctl -O OpenFlow13 dump-meters br0              # banda: type=drop rate=1000 (pktps)
sudo ovs-ofctl -O OpenFlow13 meter-stats br0              # band 0: packet_count = paquetes DESCARTADOS por el meter
```

### T2 · h4 (víctima)
```bash
mkdir -p /tmp/notas && cd /tmp/notas && head -c 2000000 /dev/urandom > notas-2026-2.pdf
python3 -m http.server 8000 >/tmp/web.log 2>&1 &
p=$(cat /sys/class/net/ens4/statistics/rx_packets); while sleep 1; do c=$(cat /sys/class/net/ens4/statistics/rx_packets); echo "$(date -u +%T)  $((c-p)) pps recibidos por h4"; p=$c; done
```

### T3 · h1 (atacante) y T4 · h2 (legítimo)
```bash
ip -br link show ens4                                      # MAC del equipo
# login (en h1: USR-0003/user_0003; en h2: USR-0004/user_0004)
curl -s -X POST http://10.0.0.10:8080/login -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0003","password":"user_0003"}' | tee /tmp/sesion.json; echo
```
```bash
# solo en h1: el ataque (Ctrl+C para detener)
sudo hping3 --flood --udp -p 9999 -d 64 10.0.0.104
# variantes si el profesor elige: sudo hping3 --flood -S -p 8000 10.0.0.104 (SYN) | sudo hping3 --flood --icmp 10.0.0.104
```
```bash
# solo en h2: el usuario legítimo durante el ataque (dos pestañas)
ping -i 0.2 10.0.0.104
while sleep 1; do echo "$(date -u +%T) HTTP $(curl -s -m2 -o /dev/null -w '%{http_code} %{time_total}s' http://10.0.0.104:8000/)"; done
```

### Carga de «publicación de notas» (T3, T4 y T6 a la vez, 30 s)
```bash
rm -f /tmp/notas.log; for j in $(seq 10); do (while :; do curl -s -m10 -o /dev/null -w "%{http_code}\n" http://10.0.0.104:8000/notas-2026-2.pdf; done >> /tmp/notas.log) & done; sleep 30; kill $(jobs -p); sleep 1; echo "descargas:"; sort /tmp/notas.log | uniq -c
```

### T5 · h3 (operador): token para leer las APIs de seguridad
```bash
OP=ADM-BENCH   # cámbialo a ADM-LAB si usas el operador temporal de campañas
read -r -p "Clave de $OP: " -s PW; echo
B='{"population":"operations","username":"'"$OP"'","password":"'"$PW"'"'
curl -s -X POST http://10.0.0.10:8080/login -H 'Content-Type: application/json' -d "$B}"; echo     # → totp_required
read -r -p "Código TOTP (app autenticadora): " T
curl -s -X POST http://10.0.0.10:8080/login -H 'Content-Type: application/json' -d "$B,\"totp\":\"$T\"}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["profile_or_role"]); print("TOKEN:", d["session"])'
unset PW
```
Si no tienes el secreto en una app autenticadora, el código se calcula **en h3** sin guardar el secreto (lo escribes oculto):
```bash
read -r -s -p "Secreto TOTP: " S; echo; S="$S" python3 -c 'import os,base64,hmac,hashlib,struct,time; s=os.environ["S"]; k=base64.b32decode(s.upper()+"="*(-len(s)%8)); h=hmac.new(k,struct.pack(">Q",int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15; print(str((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000).zfill(6))'; unset S
```
El token vence a los **900 s de inactividad**: hazlo al empezar tu bloque. Cópialo a T6.

### T6 · gateway (observador)
```bash
ADM=<pega aquí el TOKEN de T5>

# (b) Línea base que aprendió la Detección
curl -s -H "X-Session: $ADM" http://10.0.0.12:8004/baselines | python3 -m json.tool

# (c) Monitoreo en vivo (las 2 últimas ventanas, cada 2 s)
while sleep 2; do curl -s -H "X-Session: $ADM" 'http://10.0.0.12:8003/metrics?destination=10.0.0.104' | python3 -c 'import json,sys,time
for s in json.load(sys.stdin)["metrics"][-2:]: print(time.strftime("%H:%M:%S", time.gmtime(s["at"])), "ventana", s["window"], "pps", s["pps"], "Mb/s", round(s["bps"]/1e6,1), "origenes", [o["mac"]+" "+o["switch"][-2:]+"/"+o["port"] for o in s["origins"]])'; done

# (d) Incidentes (cuántos y el último completo)
curl -s -H "X-Session: $ADM" http://10.0.0.12:8005/incidents | python3 -c 'import json,sys; i=json.load(sys.stdin)["incidents"]; print(len(i), "incidentes; último:"); print(json.dumps(i[-1] if i else {}, indent=1, ensure_ascii=False))'

# (e) Cadena en Auditoría, leyendo LAS DOS instancias (srv2 y srv3), ordenada por hora
DESDE=$(date -u -d '-5 min' +%Y-%m-%dT%H:%M)
for h in 10.0.0.12 10.0.0.13; do curl -s -H "X-Session: $ADM" "http://$h:8007/events?since=$DESDE&limit=1000"; echo; done | python3 -c 'import json,sys
ev=[e for l in sys.stdin if l.strip() for e in json.loads(l)["data"] if e["type"]!="MetricSample"]
for e in sorted(ev, key=lambda e: e["timestamp"]):
    p=e["payload"]; print(e["timestamp"][11:23], e["type"].ljust(18), e["sender"].ljust(18), p.get("incident",""), p.get("action",""), [o.get("mac") for o in p.get("origins",[])] if "origins" in p else "", p.get("rates",""))'

# (f) Las APIs no son abiertas
curl -s -o /dev/null -w "incidentes sin sesión: %{http_code}\n" http://10.0.0.12:8005/incidents
```

### T7 · srv2 (configuración real)
```bash
sudo docker inspect -f '{{.Name}}{{range .Config.Env}}{{println}}  {{.}}{{end}}' s2-monitor s2-detection s3-policies | grep -E '^/|MONITOR_TARGETS|SAMPLE_INTERVAL|DETECTION_|RATE_LIMIT|MITIGATION_TTL|I2_URL'
```

---

## 7. Guion de 10 minutos

Antes de empezar: T2 muestra el contador de h4 (≈5 pps), T1 el `watch` de SW3 vacío, `ADM` cargado en T6. **No** lances nada hasta que el profesor mire.

### 0:00–1:00 · Qué protegemos y con qué umbrales (puntos 1, 2, 3)
**Haces:** T7 `docker inspect`; T6 (b).
> «R4 protege el servidor web de la intranet, h4, 10.0.0.104. No está en el código: es la variable `MONITOR_TARGETS` del contenedor del Monitor, que ven con `docker inspect`. El Monitor mide paquetes y bits por segundo hacia ese servidor cada dos segundos, con los contadores OpenFlow que ONOS lee de los switches. Los umbrales los fijamos nosotros: una ventana es anómala si se aleja 5 sigmas de la línea base **y** supera 30 000 pps, y hacen falta dos ventanas seguidas para alertar. Al atacante se le limita a 1000 pps hacia la víctima con un meter, hasta 60 s después de su último paquete. El piso de 30 000 sale de medir la publicación de notas: con el servidor saturado llegamos a 18 000 pps legítimos. Esta es la línea base que aprendió la Detección.»

### 1:00–2:00 · Dos estudiantes con sesión (punto 8, inicio)
**Haces:** login en T3 (h1, `USR-0003`) y T4 (h2, `USR-0004`): aparecen sus reglas **200** en T1. En T3, `ip -br link show ens4`. En T6, (d).
> «h1 y h2 son estudiantes autenticados por el portal; sus sesiones son estas reglas de prioridad 200 en SW3, atadas a su puerto y su MAC; sin sesión no llegan a h4. Esta es la MAC de h1: anótenla. El último incidente registrado es el que aparece en T6 (d); al 22:15 UTC no hay ninguno, así que el próximo será INC-0001.»
>
> «Más adelante, si prefiere, elija usted quién ataca, h1 o h2, y con qué: UDP, SYN o ICMP.»

### 2:00–3:30 · Publicación de notas: tráfico legítimo masivo (punto 9)
**Haces:** la carga de 30 s en **T3, T4 y T6 a la vez**. Mira T2, T1 y, en otra pestaña de T6, (c).
**Se ve:** h4 sube a 15–20 k pps; el Monitor lo mide; **no aparece regla 1000** en T1; cada cliente imprime ~1 400 `200`. Luego T6 (d): el último sigue siendo el mismo (no se abrió ninguno).
> «Tres equipos con diez descargas simultáneas cada uno del PDF de notas. El contador del kernel de h4, que no es nuestro software, marca unos 18 000 paquetes por segundo. El Monitor lo ve, pero el detector no alerta: el TCP legítimo está autorregulado por los ACK y no pasa del pico que medimos, por debajo del umbral. Ninguna regla de mitigación, todas las descargas respondieron 200 y no se abrió ningún incidente.»

**Luego en T4:** arranca el `ping -i 0.2` y el bucle HTTP (h2 legítimo).

### 3:30–5:00 · Ataque, detección y mitigación (puntos 4, 5)
**Haces:** T3 `sudo hping3 --flood --udp -p 9999 -d 64 10.0.0.104`. Señala T2 → T6 (c) → T1.
**Se ve (≈4–5 s):**
1. T2: h4 salta de ~5 a **80–110 k pps**.
2. T6 (c): ventanas de ~80 k pps con `origenes ['fa:16:3e:79:48:f0 03/3']`.
3. T1: `priority=1000,ip,in_port=3,dl_src=fa:16:3e:79:48:f0,nw_dst=10.0.0.104 actions=meter:N,NORMAL`.
4. T2: h4 cae a **≈1013 pps** y se queda ahí mientras dure el ataque.
5. T4: el ping de h2 sigue sin pérdidas, HTTP 200.

**Haces:** en la otra pestaña de SW3, `dump-meters` y `meter-stats` dos veces (el contador de descartes sube).
> «Ataque: hping3 en modo flood desde h1. En dos ventanas el detector lo confirma; el Monitor atribuye el exceso a la MAC de h1 en el puerto 3 de SW3, la misma de `ip link`. Políticas decide limitar y el adaptador instala por la REST de ONOS esta regla de prioridad 1000 en el switch **de ingreso del atacante**: coincide con su puerto, su MAC y el destino h4, y manda el tráfico a un meter con banda de descarte de 1000 pps. Por prioridad gana a la sesión de h1. El contador de h4 cae a mil por segundo: es la tasa del meter. Estas son las estadísticas del meter en el propio switch: los paquetes que descarta. h2, en el mismo switch, no tiene regla 1000 y su ping sigue intacto.»

### 5:00–6:00 · Alerta e incidente (puntos 4, 7)
**Haces:** T6 (d).
> «El nuevo incidente (el primero de esta sesión será INC-0001 si la cadena está limpia): tipo flood, destino 10.0.0.104, origen la MAC de h1 con su switch y puerto, la tasa al detectar y la verificación: el Monitor midió antes y después y confirmó el objetivo.»

### 6:00–6:15 · Fin del ataque (punto 6)
**Haces:** Ctrl+C en T3. T2 vuelve a ~5 pps.
> «Detengo el ataque. ONOS retira la regla cuando lleva 60 segundos sin tráfico. Mientras tanto, la traza.»

### 6:15–8:00 · Trazabilidad (punto 7)
**Haces:** T6 (e). Opcional: navegador → ONOS → *Devices* → `of:0000000000000003` → *Flows*.
> «Cada paso deja un evento con hora: `AnomalyDetected` de detección, `IncidentOpened` de incidentes, `MitigationRequired` de políticas, `MitigationApplied` del adaptador y `MitigationVerified` del monitor. De la detección a la regla aplicada pasan entre 120 y 320 ms; léanlo en las horas. Leemos las dos instancias de Auditoría porque comparten la cola: cada una guarda la mitad.»

### 8:00–9:00 · Recuperación (puntos 6, 8)
**Se ve:** ≈60 s después del Ctrl+C la regla 1000 desaparece de T1 (queda la 200 de h1). En SW3, `dump-meters`: **el meter también se fue**. T6 (d): `closed`, `released_at`, `release_reason: timeout`, `duration_s` (≈ ataque + 60 s). T6 (e): `MitigationExpired`.
> «La regla y su meter desaparecieron solos del switch; el Monitor publicó `MitigationExpired`, pidió el retiro del meter y el incidente quedó cerrado con su duración. h1 conserva su sesión: se le limitó solo mientras atacó.»

### 9:00–10:00 · Cierre
> «Esto corresponde a las seis pruebas unitarias del informe previo (cálculo de tasa, pico frente a exceso sostenido, identificación de atacantes, multitud legítima, construcción del meter y liberación) más siete de las correcciones de esta semana; la suite tiene 520 pruebas en verde. En el slice validamos siete ataques UDP, SYN e ICMP, con h1 o h2 como atacante, también en plena publicación de notas: siete de siete atribuidos y mitigados en el switch de ingreso y cero falsos positivos. Límites: un ataque por debajo de 30 000 pps no se distingue por volumen de un día de notas, un atacante con menos del 20 % de un ataque distribuido no se atribuye, y el estado de incidentes está en memoria.»

**Si sobra tiempo (pedido del profesor):** repite 3:30–8:00 con **h2** atacando y h1 de legítimo (la regla sale con `in_port=4,dl_src=fa:16:3e:6e:90:ee`), o con `-S -p 8000` / `--icmp`, o **durante** la carga de notas (solo se atribuye al atacante). Entre dos ataques espera a que desaparezca la regla anterior (~60 s).

**Al salir de tu bloque:** §12.

---

## 8. Cómo se demuestra que nada está «hardcodeado»

| Sospecha | Cómo se descarta en vivo |
|---|---|
| «La tasa la inventa su sistema» | el contador lo lee el **kernel de h4**, en la víctima; coincide con el `pps` del Monitor |
| «La regla ya estaba» | T1 muestra SW3 sin regla 1000 (paso 7 de §5); aparece con `duration=0.x s` segundos después del `hping3` |
| «La regla es para cualquiera» | lleva `in_port` y `dl_src` del atacante: la MAC sale de `ip link` en el equipo y el puerto de `/onos/v1/hosts`; el legítimo del mismo switch no es tocado |
| «El meter no hace nada» | `meter-stats` en el switch: la banda cuenta paquetes descartados; h4 baja exactamente a la tasa del meter |
| «El atacante está fijado» | el profesor **elige** atacante (h1 o h2) y protocolo; la configuración solo nombra al **servidor protegido** |
| «Los umbrales son trucos» | se ven en `docker inspect` y en el código; cada uno con su medición (§2.1, §9) |
| «El incidente es una plantilla» | `INC-NNNN` es secuencial; las horas coinciden con la del `hping3` (T2 imprime la hora UTC); las tasas cambian en cada corrida |
| «El retiro es manual» | nadie toca el switch tras el Ctrl+C: regla y meter se van solos; `MitigationExpired` lo emite el Monitor |
| «Lo hace un script» | no hay script: cada paso es una orden visible de una línea en la VM correspondiente |
| «Las APIs son abiertas» | T6 (f): sin sesión → `401` |

---

## 9. Valores esperados (medidos)

**Validación de referencia, 2026-11-27 07:45–08:05 UTC, configuración y código definitivos.** Fuente original: `evidencias-2026-11-27/validacion-final/resumen.csv`, carpetas por prueba y `auditoria-cadena-r4.json` (los 42 eventos de la cadena); **esos archivos no están incluidos en este repositorio**. Ataques de 15 s; legítimo haciendo ping cada 0,2 s. «Orden → regla» incluye ~1 s de arranque de SSH/sudo del lanzador (en vivo, escribiendo en h1, es menor).

**Nota de estado:** en esa validación `srv2` era maestro; después del failover de prueba el maestro actual es `srv3`. Los valores de R4 se conservan como referencia, pero los IDs de incidente de una demo nueva empiezan en `INC-0001` si la cadena está limpia.

| Prueba | Atacante | Tipo | Incidente | Orden → regla en SW3 | Detección → regla aplicada | Regla | Pico en h4 | h4 mitigado | Ping legítimo | Liberación (desde la detección) |
|---|---|---|---|---|---|---|---|---|---|---|
| v2-udp | h1 | UDP flood | INC-0001 | 5,99 s | 315 ms | `in_port=3,dl_src=…48:f0` | 89 155 pps | 1014 pps | 0 % | 71,8 s |
| v2-syn | h1 | SYN flood | INC-0002 | 5,81 s | 221 ms | `in_port=3,dl_src=…48:f0` | 81 723 | 1013 | 0 % | 78,0 s |
| v2-icmp | h1 | ICMP flood | INC-0003 | 6,15 s | 245 ms | `in_port=3,dl_src=…48:f0` | 83 841 | 1014 | 1,1 % (2 de 180) | 74,0 s |
| v4-h2 | **h2** | UDP flood | INC-0004 | 4,63 s | 175 ms | `in_port=4,dl_src=…90:ee` | 113 284 | 1013 | 0 % (h1) | 76,2 s |
| v3-mixto | h1 | UDP flood **durante la carga de notas** | INC-0005 | 4,83 s | 276 ms | `in_port=3,dl_src=…48:f0` (solo h1) | 65 105 | ~15 k (carga legítima que sigue) | 0 % | 86,0 s |
| v5-a | h1 | UDP flood | INC-0006 | 6,02 s | 120 ms | `in_port=3,dl_src=…48:f0` | 95 134 | 1016 | 0 % | 74,0 s |
| v5-b | h1 | UDP flood | INC-0007 | 5,69 s | 137 ms | `in_port=3,dl_src=…48:f0` | 95 705 | 1010 | 0 % | 74,1 s |

Cadena (desde `AnomalyDetected`): `IncidentOpened` +7–42 ms, `MitigationRequired` +9–79 ms, `MitigationApplied` +120–315 ms, `MitigationVerified` ≈ +6 s, `MitigationExpired` +72–86 s. Después de cada liberación: **0 meters** en los 6 switches; en esa validación el maestro era `srv2`, hoy es `srv3`.

**Publicación de notas sola (v1-legit):** 30 descargas simultáneas de 2 MB durante 30 s: h1 1 520, h2 1 590 y gateway 1 353 descargas, **todas HTTP 200**; pico de 20 049 pps en el kernel de h4 (el Monitor midió hasta 18 190 pps en ventanas de 2 s); **0 reglas 1000, 0 incidentes**; ping de h2 0 %. En la prueba mixta, h2 y el gateway completaron 3 535 descargas (todas 200); las 8 que fallaron fueron de h1, el atacante limitado.

**Lo que debes ver en pantalla:** h4 en reposo 0–15 pps · carga de notas 15–20 k pps sin regla · flood 65–115 k pps · mitigado 1010–1020 pps · regla 4–6 s después de lanzar `hping3` · liberación ≈60 s después del Ctrl+C · `duration_s` ≈ ataque + 60 s.

**Cifras históricas** (24-11, ventana 1 s, piso 1000, TTL 300; `campus-sdn/bench/results/20261124-024008-r4/`): sirven para el informe, pero no son de esta configuración.

---

## 10. Preguntas probables y respuestas

| Pregunta | Respuesta |
|---|---|
| ¿Por qué meter y no DROP? | El atacante es un usuario autenticado, quizá con el equipo comprometido: se corta su volumen hacia la víctima (1000 pps) sin dejarlo sin red. `BLOCK_SOURCE` (DROP) existe para severidad crítica (`DETECTION_CRITICAL_PPS`, hoy desactivado). |
| ¿Por qué en SW3 y no en SW6? | Para que el ataque no recorra el núcleo (SW2→SW1→SW4→SW5). El Monitor conoce el puerto de ingreso porque la sesión es una regla `IN_PORT + ETH_SRC`. |
| ¿Cómo sabe quién ataca? | Por los contadores de las reglas de sesión: la que aporta ≥ 20 % del total (y ≥ 50 pps) es atacante, sumando los orígenes de las dos ventanas que disparan la alerta. Sin sesión el equipo ni siquiera llega a h4. |
| ¿Y si falsifica la IP? | La atribución es por puerto físico y MAC; la VNRT además descarta MAC desconocidas. |
| ¿Y con tráfico legítimo masivo? | Lo mostramos: 18 k pps legítimos (servidor saturado) no alertan, porque el piso está en 30 k. Y si hay un ataque en plena publicación, solo se limita al atacante (prueba v3). |
| ¿Y un ataque de 10 000 pps? | No se detecta, por diseño: queda por debajo del pico legítimo medido. Es el compromiso de un detector volumétrico; la mejora sería distinguir por tipo de tráfico (p. ej., SYN sin completar, UDP sin respuesta). |
| ¿Ataque distribuido? | Cada origen con ≥ 20 % recibe su propio meter. Con ≥ 5 orígenes pequeños nadie pasa el 20 % y se limita por destino en todos los bordes. Límite declarado. |
| ¿Por qué 2 ventanas de 2 s? | Una ventana sola puede ser un pico; y con ventanas de 1 s el contador de la regla del atacante a veces no se refrescaba (lo medimos: 1 de 5 sin atribución). Con 2 s fue 7 de 7. |
| ¿La línea base se envenena? | No: solo aprende de ventanas normales; tras un ataque tampoco aprende de la cola (rearme tras 5 normales). |
| ¿Tiempos? | Detección: dos ventanas de 2 s; de la detección a la regla aplicada, 120–315 ms; liberación 60 s después del último paquete. |
| ¿Por qué quedaba el meter? | ONOS no borra el meter al vencer la regla. Lo corregimos: al liberar, el Monitor pide el retiro por I2 y el adaptador quita los meters a los que no apunta ninguna regla (no confiamos en `referenceCount` de ONOS: lo vimos en 0 con el meter en uso). |
| ¿Qué pasa si cae ONOS? | Los switches conservan sus reglas (`fail_mode: secure`); no se instalan mitigaciones nuevas sin quórum (2 de 3). |
| ¿Por qué no Suricata? | La VNRT no entrega la NIC de espejo. El adaptador de Suricata existe y se activa con el perfil `mirror`. |
| ¿Consumo de recursos? | Por atacante, 1 regla y 1 meter en un switch. La sobrecarga de CPU/RAM no está resumida: dilo así. |

---

## 11. Si algo falla en vivo

| Síntoma | Causa probable | Acción (en la VM indicada) |
|---|---|---|
| **ARP**: login o `curl` desde un host da `000`; `arping` sin respuesta | La maestría de ONOS y el rol OpenFlow de OVS no coinciden, o `proxyarp` no está activo | 1) gateway: consulta el maestro de cada dpid (`/mastership/<dpid>/master`). 2) En los seis switches: ejecutar `deploy/scripts/reconcile_mastership.py` (runbook 03 §6); si no está copiado, copiarlo antes de la demo. 3) Si sigue: reactivar `org.onosproject.proxyarp` (`DELETE` y `POST` de `/applications/org.onosproject.proxyarp/active`) y verificar `/hosts`. **No fuerces `srv2`**: el maestro actual es `srv3` y el portal/ARP funcionan con él. |
| El flood no sube en h4 | `hping3` sin `sudo`, o h1 sin sesión | `sudo`; login de h1 otra vez |
| No aparece la regla 1000 en 10 s | Detección recién reiniciada (sin línea base) o configuración perdida | §5 pasos 4–6; esperar 1 min y repetir |
| Regla 1000 **por destino** (`nw_dst=10.0.0.104` sin `dl_src`) | no se atribuyó (no ocurrió en 7/7 de la validación) | Decirlo tal cual: «sin atacante identificado, el diseño limita por destino en los bordes en vez de bloquear a ciegas». Esa regla vence cuando cesa todo el tráfico hacia h4 (detener el ping de h2) |
| La regla no vence | sigue habiendo tráfico del atacante | asegurarse de que el `hping3` terminó (`sudo pkill hping3` en h1) |
| `401 session expired` en T6 | token vencido (900 s) | repetir T5 y pegar el nuevo token |
| La Auditoría muestra la mitad | dos instancias | usar (e), que lee ambas |
| ONOS 503 «Service … not found» | Atomix sin memoria | [`08-demostracion-en-vivo.md`](08-demostracion-en-vivo.md) §6 (no cabe en 10 min: mostrar la evidencia de §9) |

---

## 12. Al terminar

```bash
# T3 y T4: logout (retira las reglas 200)
curl -s -X POST http://10.0.0.10:8080/logout -H 'Content-Type: application/json' \
  -d "{\"session\":\"$(python3 -c 'import json; print(json.load(open("/tmp/sesion.json"))["session"])')\"}"; echo; rm -f /tmp/sesion.json
# T2: detener el servidor de notas
kill %1; rm -rf /tmp/notas /tmp/web.log
```

Al cerrar la jornada (opcional): `make r4-campaign-off` devuelve monitor, detección, incidentes y políticas a su configuración base (TTL 300). El timer `chain_ha` vuelve a dejar la cadena activa solo en el nodo de la VIP; no esperes dos consumidores simultáneos.

**Revertir las imágenes corregidas** (solo si algo sale mal; en srv2 y srv3): `for s in monitor detection controller_adapter; do sudo docker tag campus-sdn-$s:pre-r4fix campus-sdn-$s:latest; done` y recrear con los mismos `docker compose … up -d --no-build --no-deps` de §5 (el adaptador: `cd /opt/campus-sdn/onos && sudo docker compose -p campus-sdn -f onos.yml --env-file /opt/campus-sdn/deploy/compose/.env up -d --no-build --no-deps controller_adapter`).

---

## 13. Evidencias de referencia

**No están incluidas en este repositorio.** Se conservan como referencia de la validación original; si se copian junto a esta guía, las rutas coinciden con las de la tabla.

| Archivo | Contenido |
|---|---|
| `TEL354_EXPERIENCIA_LAB7_2026-2.docx` | enunciado y rúbrica |
| `11-r4-guia-demostracion-lab7.md` | esta guía (versión detallada) |
| `evidencias-2026-11-27/validacion-final/resumen.csv` | las 7 pruebas de ataque de la validación final; **no incluida en este repositorio** |
| `evidencias-2026-11-27/validacion-final/<prueba>/` | crudo: `sw3.log` (reglas 1000 cada 0,5 s), `rx.log` (pps del kernel de h4), `ping.log` (legítimo), `hping.log`, `attack_start` (UTC), `load*.log` (descargas por cliente, en v1 y v3) |
| `evidencias-2026-11-27/validacion-final/auditoria-cadena-r4.json` | los 42 eventos de la cadena R4 (7 incidentes × 6 eventos) de las dos instancias de Auditoría |
| `evidencias-2026-11-27/ensayos-r4.csv`, `ensayo-N/`, `legitimo-masivo/` | ensayo inicial con la configuración anterior (1 s, piso 1000): muestra los dos problemas que se corrigieron (atribución fallida del ensayo 1 y falso positivo INC-0015). Hora de `attack_start` en hora de la laptop (UTC−5) |

**Estado actual del slice (22:15 UTC):** configuración de §2.1 desplegada; `srv3` maestro de los 6 switches; VIP y cadena R4 en `srv2` (`s3-policies` también en `srv3`); 0 meters y 0 reglas 200/1000 en los 6 switches; servidor de h4 detenido; sin incidentes en memoria (el próximo será `INC-0001`). La validación de las 08:05 UTC dejó el estado histórico descrito en §9, con `srv2` maestro e `INC-0001…0007` cerrados.
