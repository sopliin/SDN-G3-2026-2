# R4 — Detección y mitigación de DDoS brute-force

**Requerimiento:** detectar y mitigar ataques DDoS brute-force en la
intranet.
**Casos:** R4-DET, R4-MIT, R4-ATTR, R4-TTL, R4-DB. Se ejecutan al final,
con sesiones académicas vivas en h1/h2 y h4 como víctima.

Estado: pendiente de verificación

---

## 1. Escenario y precondiciones

| Elemento | Valor |
|---|---|
| Atacantes | h1 `10.0.0.101`, h2 `10.0.0.102` (SW3, PC1/PC2) |
| Víctima | h4 `10.0.0.104` (SW6), servidor HTTP de la intranet |
| Cliente legítimo | el otro host académico o el gateway `10.0.0.1` |
| Monitor | `MONITOR_TARGETS=10.0.0.104`, `SAMPLE_INTERVAL_S=2` |
| Detección | `DETECTION_MIN_PPS=30000`, `DETECTION_CONSECUTIVE=2`, `DETECTION_CLEAR=5` |
| Mitigación | `RATE_LIMIT_PPS=1000`, `MITIGATION_TTL_S=60` (campaña), 300 por defecto |
| Cadena | Monitor/Detección/Incidentes/Políticas en srv2; srv3 detenido en modo campaña |

Precondiciones:

- h1 y h2 con sesión académica y regla 200; h1/h2 pueden alcanzar h4.
- h4 declarado en `SKELETON_SERVERS` (confianza 60 en SW6).
- ONOS conoce h1, h2, h4 y el gateway.
- hping3, iperf3 y arping instalados en los hosts.
- La cadena R4 está activa en **una sola** instancia (srv2); si hay dos
  monitores, cada uno ve la mitad de la ventana.
- Para leer `/incidents` y auditoría se necesita un operador con P10;
  sin `SLICE_ADMIN_*` el caso de lectura queda bloqueado.

## 2. Detección

| ID | Ataque | Origen | Esperado |
|---|---|---|---|
| R4-DET-01 | UDP flood a h4:9999 | h1 | `AnomalyDetected`; ventana ≥ 2; origen h1 |
| R4-DET-02 | SYN flood a h4:80 | h2 | `AnomalyDetected`; origen h2 |
| R4-DET-03 | ICMP flood | h1 | `AnomalyDetected`; origen h1 |
| R4-DET-04 | UDP flood distribuido | h1 + h2 | `AnomalyDetected` con ambos orígenes |
| R4-DET-05 | UDP 5 000 pps | h2 | detectado si supera el piso de 30 000 pps; si no, documentar |
| R4-DET-06 | UDP 500 pps | h2 | **no** detectado (bajo el piso); no es fallo |
| R4-DET-07 | HTTP/ping/iperf3 legítimo | h1/h2/gw | sin `AnomalyDetected` durante 180 s |
| R4-DET-08 | Reposo | — | sin eventos; monitor sin muestras anómalas |

```bash
# h1 con sesión
sudo hping3 --flood --udp -p 9999 -d 64 10.0.0.104
# h2 con sesión
sudo hping3 --flood -S -p 80 10.0.0.104
# ICMP
sudo hping3 --flood -1 -d 64 10.0.0.104
```

Cada ataque dura 12 s; se deja reposar 8 s antes del siguiente.

## 3. Mitigación

| ID | Caso | Esperado |
|---|---|---|
| R4-MIT-01 | Ataque desde h1 | regla 1000 en SW3, `in_port=3`, `dl_src=MAC h1`, `nw_dst=10.0.0.104` |
| R4-MIT-02 | Ataque desde h2 | regla 1000 en SW3, `in_port=4`, MAC h2 |
| R4-MIT-03 | UDP/SYN/ICMP | misma regla 1000 con el protocolo correspondiente |
| R4-MIT-04 | Rate limit | `meter` con tasa 1000 pps; la víctima recibe ≈1000 pps |
| R4-MIT-05 | Punto de aplicación | solo el switch de ingreso del atacante; no SW6 |
| R4-MIT-06 | Sin regla en el cliente legítimo | el cliente conserva su tráfico |
| R4-MIT-07 | `MitigationApplied` | evento en auditoría/incidente |
| R4-MIT-08 | `MitigationVerified` | la tasa de la víctima baja del objetivo |

```bash
# En sw3 durante el ataque
sudo ovs-ofctl -O OpenFlow13 dump-flows br0 | grep 'priority=1000'
# Esperado: meter:1, NORMAL, in_port/dl_src/nw_dst del atacante
```

## 4. Atribución y falsos positivos

| ID | Caso | Esperado |
|---|---|---|
| R4-ATTR-01 | Un atacante | `origins` contiene solo su MAC/IP |
| R4-ATTR-02 | Dos atacantes | `origins` contiene h1 y h2; dos reglas o una por origen |
| R4-ATTR-03 | Reglas de confianza 60 sin `IPV4_DST` | no se cuentan como origen |
| R4-ATTR-04 | Servidores declarados | no aparecen como atacantes |
| R4-ATTR-05 | Racha con un origen que deja de atacar | se conserva la atribución de la racha |
| R4-ATTR-06 | Tráfico legítimo de 30 descargas | 0 falsos positivos |
| R4-ATTR-07 | Cambiar la MAC/IP del atacante | el flujo y el origen cambian; no hay valor fijo |

Evidencia: `IncidentOpened.origins`, `MetricSample`/`AnomalyDetected`,
regla 1000 por origen y logs de `s2-monitor`/`s2-detection`.

## 5. TTL, recuperación y limpieza

| ID | Caso | Esperado |
|---|---|---|
| R4-TTL-01 | TTL 60 s | la regla 1000 desaparece al vencer |
| R4-TTL-02 | `MitigationExpired` | evento con `duration_s` |
| R4-TTL-03 | Incidente | `closed`, `released_at`, `duration_s` 71–86 s |
| R4-TTL-04 | Meters | no quedan meters huérfanos; `referenceCount` coherente |
| R4-TTL-05 | Ataque repetido | nueva regla/meter; no reutiliza el anterior |
| R4-TTL-06 | TTL 300 s | la regla vive 5 min; no se retira antes |
| R4-TTL-07 | Reinicio de la cadena | no reaparece una regla vencida |

```bash
# Tras el TTL
sudo ovs-ofctl -O OpenFlow13 dump-flows br0 | grep 'priority=1000' \
  && echo RESIDUAL || echo LIMPIO
```

## 6. Roles, contexto, estado y vigencia

| ID | Eje | Caso | Esperado |
|---|---|---|---|
| R4-ROLE-01 | Sujeto | atacante académico con sesión | detectado y mitigado |
| R4-ROLE-02 | Sujeto | host sin sesión | no debe llegar a h4; si no hay tráfico, no hay R4 |
| R4-ROLE-03 | Sujeto | operador en h3 | no es atacante por defecto; su alcance no incluye h4 |
| R4-CTX-01 | Contexto | h4 como víctima en SW6 | regla en SW3, no en SW6 |
| R4-CTX-02 | Contexto | gateway como cliente legítimo | conserva tráfico |
| R4-STATE-01 | Estado | origen en cuarentena | no genera tráfico; el estado no se ignora |
| R4-STATE-02 | Estado | incidente ya abierto | no duplica; se reutiliza o se actualiza |
| R4-VAL-01 | Vigencia | TTL de la mitigación | regla `hard_timeout` igual al TTL |
| R4-VAL-02 | Vigencia | TTL de la sesión | el atacante necesita sesión válida |

## 7. Base de datos, eventos y no hardcode

| ID | Comprobación | Evidencia |
|---|---|---|
| R4-DB-01 | `IncidentOpened` con `origins` del atacante | evento/auditoría |
| R4-DB-02 | `AnomalyDetected` con destino h4 y ventana | evento |
| R4-DB-03 | `MitigationRequired` y `MitigationApplied` | eventos |
| R4-DB-04 | `MitigationExpired` con `duration_s` | evento/incidente |
| R4-DB-05 | La regla 1000 usa el switch/puerto/MAC reales | `ovs-ofctl` |
| R4-DB-06 | Cambiar umbral, TTL o atacante cambia el resultado | dos corridas |
| R4-DB-07 | No hay regla 1000 sobre el cliente legítimo | `ovs-ofctl` |
| R4-DB-08 | No hay origen servidor ni gateway en `origins` | evento |

```bash
# Lectura con operador (P10); si no hay credenciales, usar logs
curl -s -H "X-Session: $ADMIN_TOKEN" \
  http://10.0.0.12:8005/incidents | python3 -m json.tool
```

**Nota de persistencia:** Incidentes, Monitor y Auditoría aún no
persisten todo su estado en PostgreSQL; parte vive en memoria. Por eso
la evidencia incluye logs y el evento del bus. Si se reinicia el
servicio, el incidente puede desaparecer: es un límite declarado, no un
aprobado.

## 8. Criterio de cierre

- 7/7 ataques sobre el piso detectados y mitigados, con atribución
  correcta y regla en el puerto de ingreso.
- 0 falsos positivos en 180 s de tráfico legítimo.
- La regla y el meter desaparecen al vencer el TTL; el incidente queda
  cerrado con `duration_s`.
- Cada caso tiene flujo, evento/log y una segunda corrida con un valor
  distinto que demuestra que no es un valor fijo.
