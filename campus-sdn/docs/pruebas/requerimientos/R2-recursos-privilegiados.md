# R2 — Recursos privilegiados solo para autorizados

**Requerimiento:** restringir el acceso a recursos privilegiados a los
usuarios autorizados.
**Casos:** R2-SCOPE, R2-API, R2-DIR, R2-RULE, R2-RES, R2-ELEV,
R2-STATE, R2-DB. Se ejecutan después de R1 y antes de R4.

---

## 1. Modelo que se está probando

El permiso efectivo es la conjunción:

```text
SUJETO × ACCIÓN × RECURSO × CONTEXTO × ESTADO × VIGENCIA
```

No es una suma de roles. R2 prueba, sobre todo, **recurso** y **contexto**:
el mismo sujeto debe obtener resultados distintos al cambiar de recurso o
de puesto. La base está en `policy/permissions.yaml`; las reglas
dinámicas viven en `policy_rules` y las concesiones en
`dir_resource_grants`.

## 2. Matriz de recursos y perfiles

| Recurso | Académico/invitado | TI | Admin/SA | Evidencia |
|---|---|---|---|---|
| VIP `10.0.0.10/32` (portal/consola) | 150 NORMAL | 150 NORMAL | 150 NORMAL | flujo 150 y HTTP (sin regla de sesión redundante) |
| Hosts `10.0.0.101–104` | 200 permit (si sesión) | fuera de alcance por defecto | fuera de alcance por defecto | flujo 200; sin 200 no hay acceso |
| Servidores `10.0.0.11–13` | fuera del alcance (lista blanca `10.0.0.96/27`): sin regla, se descarta | sin regla de sesión | sin regla de sesión | una sola regla 200 a `10.0.0.96/27`; ninguna concesión del motor los abre (`PROTECTED_DESTINATIONS`) |
| Gestión `192.168.0.0/24` | DROP 100 | 200 a `.11/32` y `.12/31` | 200 a `192.168.0.0/24` | flujo 100/200 |
| `lab-projects` (`192.168.0.12/32`, restricted) | solo regla R-PC-SDN o concesión | — | — | 200 con `R-PC-SDN`; `policy_decisions` |
| `intranet-web` (`10.0.0.104/32`, internal; h4) | base P03 y regla 200 del alcance; una regla `deny` del motor puede bloquear la decisión | — | — | `policy_decisions` (permit o deny según regla) |

**Decisión de arquitectura (2026-11-27, vigente con la lista blanca del
2026-11-29):** las IP de datos de los servidores son una **restricción
dura**. Quedan fuera del alcance académico (`10.0.0.96/27`) y el IAM no
instala ninguna concesión del motor (entitlement o elevación) que las
toque (`PROTECTED_DESTINATIONS`); para abrirlas habría que cambiar esa
lista y versionar la decisión. El portal y las APIs se sirven por
la VIP. Esto sostiene R2 al 100 % y evita que una regla mal escrita
exponga el bus, PostgreSQL, ONOS o OpenFlow.

**Límite conocido:** `lab-projects` usa `192.168.0.12/32` (gestión) como
CIDR de laboratorio. La prueba demuestra decisión, flujo y regla, pero
no un segmento restringido real del plano de datos; para eso hace falta
una VLAN/segmento restringido en `10.0.0.0/24`.

## 3. Alcance y DROP por perfil

| ID | Perfil | Destino | Esperado |
|---|---|---|---|
| R2-SCOPE-01 | academic | `10.0.0.10` | 150/200; portal 200 |
| R2-SCOPE-02 | academic | `10.0.0.11` | sin regla: se descarta |
| R2-SCOPE-03 | academic | `10.0.0.12` | sin regla: se descarta |
| R2-SCOPE-04 | academic | `10.0.0.13` | sin regla: se descarta |
| R2-SCOPE-05 | academic | `192.168.0.11` | DROP 100 (si no hay 200) |
| R2-SCOPE-06 | academic | `10.0.0.104` | 200; ping/HTTP permitido |
| R2-SCOPE-07 | academic | h2 sin sesión | sin 200; no hay acceso |
| R2-SCOPE-08 | guest | `10.0.0.11–13` | sin regla: se descarta |
| R2-SCOPE-09 | it_specialist | `192.168.0.11–13` (VIP por la 150) | 2 reglas 200 |
| R2-SCOPE-10 | network_admin | `192.168.0.0/24` (VIP por la 150) | 1 regla 200 |
| R2-SCOPE-11 | super_admin | igual que Admin | 200 |
| R2-SCOPE-12 | operador | `10.0.0.11–13` | sin 200 por defecto; documentar |
| R2-SCOPE-13 | cualquiera | cambiar el perfil o `PROFILE_SCOPES` | la siguiente sesión cambia; comparar flujos |

```bash
# h1 con sesión académica
curl -s -o /dev/null -w '10.0.0.12=%{http_code}\n' --max-time 3 \
  http://10.0.0.12:8001/health     # 000: bloqueado en el plano
curl -s -o /dev/null -w 'VIP=%{http_code}\n' --max-time 3 \
  http://10.0.0.10:8080/           # 200
```

En sw3:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows br0 | \
  grep -E 'priority=(100|200|210)'
# Esperado: 1 regla 200 (10.0.0.96/27) y la 100 (192.168.0.0/24) del
# esqueleto; ninguna 210.
```

## 4. APIs I7 por permiso

Se llaman desde el gateway o un servidor con el token del rol, porque
`PROFILE_DENY` bloquea el acceso de usuario a las IP de datos. Se anota
que la red y la API son controles distintos.

| ID | Endpoint | Permiso | Academic | TI | Admin | SA |
|---|---|---|---|---|---|---|
| R2-API-01 | `GET /metrics`, `/baselines` | P07 | 403 | 200 | 200 | 200 |
| R2-API-02 | `GET /events` | P08 | 403 | 200 | 200 | 200 |
| R2-API-03 | `GET /incidents`, `/{id}` | P10 | 403 | 200 (incident) | 200 (network_incident) | 200 |
| R2-API-04 | `POST /incidents/{id}/close` | P11 | 403 | 200 (incident) | 200 (network_incident) | 200 |
| R2-API-05 | `POST /incidents/{id}/approve` | P32 | 403 | 403 | 200 | 200 |
| R2-API-06 | `GET /thresholds` | P33 | 403 | 200 | 200 | 200 |
| R2-API-07 | `GET /rules`, `/directory` | P04 | 403 | 200 | 200 | 200 |
| R2-API-08 | `POST /rules`, validar, preview | P17 | 403 | 403 | 200 | 200 |
| R2-API-09 | `POST /elevations/{id}/approve` | P29 | 403 | 403 | 200 | 200 |
| R2-API-10 | `POST /operators` | P24 | 403 | 403 | 200 (cadena) | 200 |
| R2-API-11 | `PUT /workstations` | P30 | 403 | 403 | 200 | 200 |
| R2-API-12 | `DELETE /sessions/{id}` | P31 | 403 | solo propias (C8) | 200 | 200 |

Sin sesión, todos deben ser **401**; con sesión académica, **403** en los
permisos no asignados. Una respuesta 200 para académico es un fallo de
R2, no una excepción.

```bash
# Token académico obtenido en R1
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Session: $token" \
  http://10.0.0.12:8006/thresholds      # 403
```

## 5. Directorio

### 5.1 Sincronización

| ID | Caso | Esperado |
|---|---|---|
| R2-DIR-01 | Lote con `X-Sync-Token` e `Idempotency-Key` nuevo | 200, `duplicate=false`, `affected` |
| R2-DIR-02 | Repetir el mismo lote y la misma clave | `duplicate=true`, sin cambios |
| R2-DIR-03 | Subir `source_version` de una persona | upsert y nueva versión |
| R2-DIR-04 | Baja lógica de una inscripción | `active=false`, `valid_to`; siguiente decisión deniega |
| R2-DIR-05 | Frescura | `directory:last_sync_at`; > 300 s → `directory_stale` |
| R2-DIR-06 | PostgreSQL caído | `STORE_MODE=degraded`; escrituras 503; no concede |
| R2-DIR-07 | Consultar `USR-0056` | ciclo 8, curso SDN, PC1 en V/3 |
| R2-DIR-08 | Consultar `USR-0300` | sin SDN; no debe recibir la regla |

```bash
curl -s -X POST http://10.0.0.12:8006/directory/sync \
  -H 'Content-Type: application/json' \
  -H "X-Sync-Token: $POLICY_SYNC_TOKEN" \
  -H "Idempotency-Key: manual-$(date +%s)" \
  -d '{"source":"manual","upserts":{},"deletes":{}}'
```

```sql
select * from directory_sync_runs order by started_at desc limit 5;
select * from dir_people where identity_id='USR-0056';
select * from dir_enrollments where person_id='PER-0056';
select * from policy_meta where key='directory:last_sync_at';
```

### 5.2 Cambio real

Modificar el ciclo/curso/inscripción de `USR-0056` con un lote nuevo y
repetir la decisión. La regla `R-PC-SDN` debe dejar de aplicar si el
sujeto deja de cumplirla. Si la decisión no cambia, el motor está usando
un valor fijo o una caché no invalidada: **fallo**.

## 6. Reglas dinámicas

| ID | Caso | Esperado |
|---|---|---|
| R2-RULE-01 | DSL válido | `validate` 200; AST y errores por línea/columna |
| R2-RULE-02 | DSL inválido | 422 con ruta y posición; no se guarda |
| R2-RULE-03 | `preview` | `total`, `sample`, `blocked`, `sessions`, `warnings` |
| R2-RULE-04 | Crear regla | 201; `policy_rules` + `policy_rule_versions` versión 1 |
| R2-RULE-05 | Editar regla | versión 2; la anterior queda en historial |
| R2-RULE-06 | Prioridad | mayor prioridad gana |
| R2-RULE-07 | Empate permit/deny | deny gana |
| R2-RULE-08 | Sin candidatos | default deny |
| R2-RULE-09 | Recurso restringido sin regla/concesión | `restricted_resource_requires_grant` |
| R2-RULE-10 | Regla vencida | no se aplica |
| R2-RULE-11 | Regla deshabilitada | no se aplica |
| R2-RULE-12 | Regla `deny` sobre recurso permitido por la base | deny |

```bash
export POLICY_URL=http://10.0.0.12:8006
export POLICY_SESSION='<token Admin/SA>'
./.venv/bin/python tools/policyctl.py rules validate regla.dsl
./.venv/bin/python tools/policyctl.py rules preview regla.dsl
./.venv/bin/python tools/policyctl.py rules create regla.dsl --yes
./.venv/bin/python tools/policyctl.py rules versions R-PC-SDN
```

Evidencia: `policy_rules` (efecto, prioridad, expresión, vigencia),
`policy_rule_versions` y `policy_decisions` (regla aplicada, prioridad,
resultado, motivos).

## 7. Recursos restringidos y elevaciones

### 7.1 `R-PC-SDN`

`USR-0056` es estudiante de telecom, ciclo 8, inscrito en SDN, con PC1
en pabellón V/3. La regla permite `lab-projects` con prioridad 100 y
vigencia 2026-08-01..2026-12-31.

| ID | Sujeto | Esperado |
|---|---|---|
| R2-RES-01 | `USR-0056` en PC1 | permit; `lab-projects`; `matched_rule_id=R-PC-SDN` |
| R2-RES-02 | `USR-0056` en PC2 sin etiqueta | deny por contexto |
| R2-RES-03 | `USR-0300` (sin SDN) | deny |
| R2-RES-04 | `USR-0200` (excepción ENR-2) | permit si la regla lee la excepción |
| R2-RES-05 | `USR-0100` (posgrado telecom) | permit si la regla lee el posgrado |
| R2-RES-06 | `USR-0056` sin sesión | BASE; no hay 200 |

El login de `USR-0056` debe devolver `entitlements.status=applied` y una
cookie `:ent:R-PC-SDN`; el flujo 200 debe existir mientras la sesión
vive y desaparecer al logout.

### 7.2 Elevaciones P28/P29

| ID | Caso | Esperado |
|---|---|---|
| R2-ELEV-01 | Académico pide `lab-projects` TTL 86400 | `requested`; no concede |
| R2-ELEV-02 | Admin/SA aprueba | `approved`; `dir_resource_grants`; orden I2; flujo |
| R2-ELEV-03 | El mismo usuario aprueba su solicitud | 403/409 por C4 |
| R2-ELEV-04 | TTL no permitido | 400 |
| R2-ELEV-05 | Revocar | `revoked`; cookie retirada; flujo fuera |
| R2-ELEV-06 | Vencer | el motor deja de conceder; no queda flujo |
| R2-ELEV-07 | Solicitud sin motivo | 400 |
| R2-ELEV-08 | Recurso no restringido | 400 |

```bash
./.venv/bin/python tools/policyctl.py elevations list
./.venv/bin/python tools/policyctl.py elevations approve E-... \
  --ttl-s 86400 --reason "proyecto"
```

Evidencia: `policy_elevations` (`requested/approved/revoked`,
`order_cookies`), `dir_resource_grants` (`valid_to`, `approved_by`) y
flujo 200 con `hard_timeout` igual al TTL.

## 8. Estado y vigencia en R2

| ID | Caso | Esperado |
|---|---|---|
| R2-STATE-01 | Sujeto en `quarantine` | deny HC-01 aunque la regla coincida |
| R2-STATE-02 | Entorno `isolated_segment` y recurso del segmento | deny HC-02 |
| R2-STATE-03 | Directorio `stale` + recurso restringido | deny `directory_stale` |
| R2-STATE-04 | Población operador/invitado en el motor | deny `population_outside_engine` |
| R2-VAL-01 | Regla con `valid_to` vencido | no aplica |
| R2-VAL-02 | Concesión vencida | no aplica |
| R2-VAL-03 | Sesión vencida | no hay flujo 200/entitlement |

## 9. Base de datos, auditoría y no hardcode

| ID | Comprobación | Evidencia |
|---|---|---|
| R2-DB-01 | `policy_decisions` guarda sujeto, acción, recurso, contexto, estado, vigencia, regla/concesión, prioridad y resultado | fila JSON |
| R2-DB-02 | Dos sujetos distintos producen decisiones distintas | dos filas |
| R2-DB-03 | Cambiar ciclo/curso/contexto cambia la decisión | dos filas |
| R2-DB-04 | `policy_rules` y `policy_rule_versions` reflejan la regla | filas |
| R2-DB-05 | `dir_resource_grants` refleja la elevación | fila |
| R2-DB-06 | `policy_elevations.order_cookies` contiene la cookie I2 | fila |
| R2-DB-07 | Un recurso restringido sin regla/concesión queda denegado | decisión |
| R2-DB-08 | Repetir el caso con otro recurso cambia `resource_id` y flujo | comparación |

```sql
select decision_id, subject_id, resource_id, result, reasons,
       matched_rule_id, matched_grant_id, priority
from policy_decisions order by decision_id desc limit 10;

select rule_id, effect, priority, status, valid_from, valid_to
from policy_rules order by rule_id;

select elevation_id, identity_id, resource_id, ttl_s, state,
       approved_by, order_cookies
from policy_elevations order by requested_at desc limit 5;
```

**Criterio de cierre:** cada recurso de la matriz tiene un caso permitido
y uno denegado, con flujo, fila y log; y el cambio de un atributo del
sujeto o del contexto cambia la decisión.
