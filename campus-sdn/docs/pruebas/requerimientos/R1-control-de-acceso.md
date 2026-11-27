# R1 — Control de acceso a la red

**Requerimiento:** perfil mínimo para todo dispositivo y privilegios
superiores solo mediante autenticación y autorización según rol y
contexto.
**Casos:** R1-BASE, R1-AUTH, R1-ROLE, R1-CTX, R1-STATE, R1-VAL,
R1-DB. Cada caso se ejecuta y se registra por separado.

---

## 1. Perfil BASE sin sesión

El dispositivo sin sesión no tiene regla 200. El esqueleto solo deja
portal, DHCP/DNS, confianza declarada y el ARP del controlador.

| ID | Origen | Acción | Esperado | Evidencia |
|---|---|---|---|---|
| R1-BASE-01 | h1, h2, h3, h4 | `curl http://10.0.0.10:8080/` | 200 | respuesta y flujo 150 en sw3/sw6 |
| R1-BASE-02 | h1 | `ping 10.0.0.102`, `.103`, `.104` | falla | `ping` y ausencia de regla 200/210 para h1 |
| R1-BASE-03 | h1 | `ping 10.0.0.11`, `.12`, `.13` | falla | `ping` y regla 100/ausencia de 200 |
| R1-BASE-04 | h1 | `ping 192.168.0.11` | falla | regla 100 en sw3 |
| R1-BASE-05 | h1 | obtener DHCP/DNS de `10.0.0.1` | funciona | reglas 10 y concesión DHCP |
| R1-BASE-06 | h1 | `ip neigh show dev ens4` tras ARP | el controlador responde ARP | `proxyarp`, flujo 40000 |

Comandos:

```bash
# En h1
ssh -p 5001 ubuntu@10.20.12.185
curl -s -o /dev/null -w '%{http_code}\n' http://10.0.0.10:8080/
ping -c1 -W1 10.0.0.102
ping -c1 -W1 192.168.0.11
ip neigh show dev ens4
```

En sw3:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows br0
# Debe haber 150 al portal, 100 a gestión, 10 DHCP/DNS y 40000 ARP;
# no debe haber 200/210 para la MAC de h1.
```

**Cierre:** los cuatro puestos llegan al portal sin sesión; ningún
puesto llega a otro puesto ni a gestión. Se guarda un `dump-flows` por
switch.

## 2. Autenticación y sesión

### 2.1 Comunidad (RADIUS → LDAP)

| ID | Caso | Pasos | Esperado | Evidencia |
|---|---|---|---|---|
| R1-AUTH-01 | Credencial válida | login `USR-0002`/`user_0002` desde h1 | 200; `profile_or_role=academic`; `device=MAC h1`; `network.status=applied` | respuesta, `iam_decisions`, regla 200 en sw3 |
| R1-AUTH-02 | Credencial inválida | misma cuenta con clave mala | 401 `invalid credentials` | respuesta y `iam_decisions` deny |
| R1-AUTH-03 | Usuario inexistente | `USR-9999` | 401 `invalid credentials` | misma forma que R1-AUTH-02 |
| R1-AUTH-04 | Rechazo uniforme | comparar R1-AUTH-02/03 | mismo cuerpo y código; no revela existencia | diff de respuestas |
| R1-AUTH-05 | Usuario inactivo | desactivar una cuenta en el IdP y repetir | 401; no se crea sesión | `iam_decisions` deny |
| R1-AUTH-06 | Sesión repetida | dos logins del mismo usuario desde h1 | la segunda reemplaza la primera; la primera deja de valer | `iam_sessions`, `/sessions/<token>` 401 |
| R1-AUTH-07 | IP de origen | usar el token de h1 desde h2 | 401/403; la sesión no se reutiliza | respuesta y log del IAM |
| R1-AUTH-08 | Dispositivo | mover el token a otro puesto/MAC | la sesión se cierra o se rechaza | `MAC_Moved`/`iam_decisions` |
| R1-AUTH-09 | Logout | `POST /logout` desde el mismo host | 200; regla 200 retirada; `SessionClosed` | flujo y evento |
| R1-AUTH-10 | Accounting | login y logout | RADIUS Start y Stop correlacionados | `docker logs s1-freeradius` |

Procedimiento:

```bash
# En h1
resp=$(curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0002","password":"user_0002"}')
token=$(printf '%s' "$resp" | python3 -c \
  'import json,sys; print(json.load(sys.stdin).get("session",""))')
curl -s -H "X-Session: $token" \
  http://10.0.0.10:8001/sessions/$token

# Logout desde el mismo host
curl -s -X POST http://10.0.0.10:8080/logout \
  -H 'Content-Type: application/json' -d "{\"session\":\"$token\"}"
```

Verificación de base:

```sql
select id, ts, data->>'subject' as subject,
       data->>'decision' as decision, data->>'reasons' as reasons
from iam_decisions order by id desc limit 5;
select token, data from iam_sessions order by created_at desc limit 5;
```

### 2.2 Operadores (bcrypt + TOTP)

| ID | Caso | Esperado |
|---|---|---|
| R1-AUTH-11 | Primer paso correcto | `totp_required=true`, sin sesión todavía |
| R1-AUTH-12 | TOTP correcto | 200; perfil `network_admin`/`super_admin`/`it_operator` |
| R1-AUTH-13 | TOTP incorrecto | 401; no se emite sesión |
| R1-AUTH-14 | TOTP de otra cuenta | 401 |
| R1-AUTH-15 | Puesto de operador | solo PC3/PC4; PC1/PC2 → 403 |
| R1-AUTH-16 | Operador inexistente | 401 uniforme |

El TOTP se calcula con el secreto de `bench/slice.env`; no se
documenta. Si no hay `SLICE_ADMIN_*`, el caso queda bloqueado.

### 2.3 Invitados

| ID | Caso | Esperado |
|---|---|---|
| R1-AUTH-17 | Autoregistro | 200; fila en `iam_guests` con `expires_at` |
| R1-AUTH-18 | Login de invitado | 200; perfil `guest`; TTL ≤ 24 h |
| R1-AUTH-19 | Invitado vencido | 401 y borrado de la fila |
| R1-AUTH-20 | Invitado en PC3/PC4 | 403 de contexto |

### 2.4 Cuarentena por fallos

| ID | Caso | Esperado |
|---|---|---|
| R1-AUTH-21 | 4 fallos y clave correcta | 200 (aún no bloquea) |
| R1-AUTH-22 | 5.º fallo | 401; `iam_lockouts` con `locked_until` |
| R1-AUTH-23 | Clave correcta durante el bloqueo | 401 `invalid credentials` |
| R1-AUTH-24 | Tras `IAM_LOCKOUT_S` | 200 y contador limpio |

```sql
select key, data from iam_lockouts;
```

La cuarentena de IAM es distinta del estado `quarantine` del motor
(R1-STATE-01); se prueban por separado.

## 3. Roles y permisos

Roles: `academic`, `it_specialist`, `network_admin`, `super_admin`.
La matriz completa está en
[`plan/implementation/10_catalogo_de_acciones_y_permisos.md`](../../../../plan/implementation/10_catalogo_de_acciones_y_permisos.md)
y el binding en [`policy/actions.yaml`](../../../policy/actions.yaml).

| ID | Rol | Acción/API | Esperado |
|---|---|---|---|
| R1-ROLE-01 | academic | `GET /thresholds` (P33) | 403 |
| R1-ROLE-02 | it_specialist | `GET /thresholds` (P33) | 200 |
| R1-ROLE-03 | network_admin | `GET /thresholds` (P33) | 200 |
| R1-ROLE-04 | super_admin | `GET /thresholds` (P33) | 200 |
| R1-ROLE-05 | academic | `GET /events` (P08) | 403 |
| R1-ROLE-06 | it_specialist | `GET /events` (P08) | 200 |
| R1-ROLE-07 | academic | `GET /metrics` (P07) | 403 |
| R1-ROLE-08 | it_specialist | `GET /metrics` (P07) | 200 |
| R1-ROLE-09 | academic | `GET /incidents` (P10) | 403 |
| R1-ROLE-10 | network_admin | `GET /incidents` (P10, `network_incident`) | 200 |
| R1-ROLE-11 | it_specialist | `GET /incidents` (P10, `incident`) | 200 |
| R1-ROLE-12 | academic | `POST /incidents/{id}/close` (P11) | 403 |
| R1-ROLE-13 | network_admin | `POST /incidents/{id}/close` (P11) | 200 |
| R1-ROLE-14 | academic | `POST /incidents/{id}/approve` (P32) | 403 |
| R1-ROLE-15 | network_admin | aprobar cuarentena (P32) | 200 |
| R1-ROLE-16 | it_specialist | `POST /rules` (P17) | 403 |
| R1-ROLE-17 | network_admin | `POST /rules` (P17) | 200/201 |
| R1-ROLE-18 | super_admin | crear operador (P24) | 200/201 |
| R1-ROLE-19 | network_admin | crear operador (P24) | 200/201 solo si la cadena lo permite; comprobar matriz |
| R1-ROLE-20 | super_admin | pedir elevación (P28) | 403 si el SA no tiene P28 |

**Importante:** los endpoints de `8003`–`8008` no se alcanzan desde h1
con sesión académica porque `PROFILE_DENY` bloquea `10.0.0.11–13` en el
plano de datos. Para probar la capa de autorización, la llamada se hace
desde el gateway o desde un servidor, con el token del rol; se anota que
la red y la API son dos controles distintos. El caso de red se prueba
en R2.

Cada llamada debe registrar el código y, si aplica, la fila en
`iam_decisions`/log de autorización; no se acepta solo «la consola
mostró 403».

## 4. Contexto de puesto

| ID | Población | Puesto | Esperado |
|---|---|---|---|
| R1-CTX-01 | comunidad | PC1/h1 | permit |
| R1-CTX-02 | comunidad | PC2/h2 | permit |
| R1-CTX-03 | comunidad | PC3/h3 | 403 `population not allowed at this workstation` |
| R1-CTX-04 | comunidad | PC4/h4 | 403 |
| R1-CTX-05 | operador | PC3/h3 | permit (tras TOTP) |
| R1-CTX-06 | operador | PC4/h4 | permit (tras TOTP) |
| R1-CTX-07 | operador | PC1/h1 | 403 |
| R1-CTX-08 | invitado | PC1/h1 | permit |
| R1-CTX-09 | invitado | PC3/h3 | 403 |
| R1-CTX-10 | cualquier | MAC desconocida | 403 o sesión sin dispositivo, según el caso; documentarlo |

Comando (h3):

```bash
curl -s -w '\nHTTP=%{http_code}\n' -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0002","password":"user_0002"}'
# Esperado: 403 population not allowed at this workstation
```

## 5. Estado de seguridad

Estos casos se prueban en el motor (no todos tienen una interfaz de
operador en el slice). El estado entra en la decisión, no en el login.

| ID | Estado | Acción | Esperado |
|---|---|---|---|
| R1-STATE-01 | subject=quarantine | login/acción distinta de respuesta | deny HC-01 |
| R1-STATE-02 | subject=compromised | acción de remediación | permit si la política lo permite; resto deny |
| R1-STATE-03 | subject=suspended | login | deny |
| R1-STATE-04 | environment=isolated_segment | recurso del segmento | deny HC-02 |
| R1-STATE-05 | normal | misma acción | permit/deny según regla, no por estado |

Evidencia: `policy_decisions.state`, `trace` con `hard_constraints`, y
la prueba `tests/unit/test_engine.py -k quarantine` para el caso base.
Si se inyecta el estado desde un servicio externo, se registra el
evento que lo cambió; no se edita la fila a mano sin anotarlo.

## 6. Vigencia

| ID | Caso | Cómo | Esperado |
|---|---|---|---|
| R1-VAL-01 | TTL académico | crear sesión; leer `expires_at` | 12 h (43200 s) |
| R1-VAL-02 | TTL operador | 8 h (28800 s) | ídem |
| R1-VAL-03 | TTL invitado | 24 h (86400 s) | ídem |
| R1-VAL-04 | idle | dejar de usar la sesión; revisar `idle_timeout_s` | 1800 s académico; 900 s operadores |
| R1-VAL-05 | sesión vencida | en laboratorio, forzar `expires_at` al pasado y llamar a `/sessions/<token>` | 401 y flujo retirado |
| R1-VAL-06 | elevación | TTL permitido 1/7/120/180 días | `policy_elevations` y `dir_resource_grants` con `valid_to` |
| R1-VAL-07 | regla vencida | regla con `valid_to` pasado | no se aplica; decisión default deny |
| R1-VAL-08 | directorio viejo | retrasar `directory:last_sync_at` > 300 s | recurso restringido → `directory_stale` |

No se espera 12 h reales para R1-VAL-01; se verifica el valor y, para
el vencimiento, se usa la manipulación de laboratorio de R1-VAL-05,
anotando el valor original y restaurándolo.

## 7. Base de datos, auditoría y no hardcode

| ID | Comprobación | Evidencia |
|---|---|---|
| R1-DB-01 | Cada login deja `iam_decisions` con sujeto, acción, recurso, contexto, estado, vigencia y decisión | fila JSON |
| R1-DB-02 | Un login válido y uno inválido dejan decisiones distintas y motivos distintos | dos filas |
| R1-DB-03 | `iam_sessions` contiene token, perfil, dispositivo, IP y expiración | fila |
| R1-DB-04 | `iam_lockouts` refleja los fallos y el bloqueo | fila |
| R1-DB-05 | `iam_operators` y `iam_guests` son tiendas separadas | tablas |
| R1-DB-06 | `iam_workstations` mapea PC1–PC4 | tabla |
| R1-DB-07 | RADIUS Start/Stop coincide con login/logout | logs |
| R1-DB-08 | Dos usuarios distintos no comparten token, cookie ni fila | comparación |
| R1-DB-09 | Repetir el caso tras reiniciar el IAM no reutiliza una sesión cerrada | 401 |
| R1-DB-10 | Cambiar el puesto o la MAC cambia la decisión | dos filas |

```sql
-- Resumen de decisiones por resultado
select data->>'decision' as decision, count(*)
from iam_decisions group by 1;

-- Sesiones y TTL
select token, data->>'identity' as identity,
       data->>'profile_or_role' as profile,
       data->>'expires_at' as expires_at
from iam_sessions order by created_at desc limit 10;
```

**Criterio de cierre:** cada caso tiene respuesta, flujo (si aplica),
fila o log, y una segunda ejecución con un valor distinto que demuestra
que la decisión no es constante.
