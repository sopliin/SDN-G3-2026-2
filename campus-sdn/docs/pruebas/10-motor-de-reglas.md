# Pruebas — Motor de reglas de contexto

**Alcance:** comunidad universitaria; operadores e invitados fuera.
**Base:** `bd_politicas` (SRV-2), réplica en SRV-3.
**Suite:** `cd campus-sdn && ./.venv/bin/pytest tests -q`
**Resultado:** **520 passed, 1 skipped** (la prueba real de PostgreSQL se
salta en el venv sin `psycopg`; se ejecuta en el despliegue).
**Proceso completo:** [guía general de pruebas](09-guia-general-de-pruebas.md).
**Operación:** [runbook 07](../runbooks/07-motor-de-reglas.md).

---

## 1. Casos de la especificación

| Caso | Prueba | Resultado |
|---|---|---|
| 8.º de telecom con SDN en PC1 | `test_engine.py::test_telecom_eighth_with_sdn_on_pc1_is_permitted` | permit; regla R-PC-SDN |
| PC2 sin etiqueta con regla `building=V` | `test_pc2_without_label_is_denied_by_context` | deny; motivo de contexto |
| Regla sin ubicación | `test_rule_without_location_permits_both_pcs` | ambas permit |
| Informática con SDN (excepción) | `test_informatics_exception_is_permitted` | permit; ENR-2 |
| Profesor con maestría en telecom | `test_professor_with_postgraduate_is_permitted_when_rule_reads_it` | permit |
| Recurso restringido solo con la base | `test_restricted_resource_requires_grant_even_with_base_permission` | deny con `restricted_resource_requires_grant` |
| Misma prioridad permit/deny | `test_same_priority_deny_wins` | deny |
| Permit de prioridad mayor | `test_higher_priority_permit_wins` | permit |
| Regla vencida | `test_expired_rule_is_ignored` | deny |
| Baja de inscripción por sync | `test_sync_removing_enrollment_changes_decision` | la siguiente decisión deniega |
| Directorio viejo | `test_stale_directory_denies_restricted` | deny con `directory_stale` |
| Operador en el motor | `test_operator_population_is_out_of_scope` | deny, sin datos de la tienda |
| Cuarentena | `test_quarantine_denies_even_if_rule_matches` | deny por HC-01 |
| `deny` sobre recurso que la base permite | `test_deny_blocks_a_base_permitted_non_restricted_resource` | deny |
| PC1/PC2 con sync y snapshot | `test_policies_directory.py` (21 pruebas) | sync, frescura, aislamiento |
| DSL inválido | `test_dsl.py` (19 pruebas) | 422/errores con ruta y posición |
| Evaluador de listas/fechas | `test_evaluator.py` (14 pruebas) | any-element, contains/in, fechas |
| Reglas: versiones y preview | `test_policies_rules.py` (9 pruebas) | versión 1, impacto, TI lectura |
| Elevación P28/P29 | `test_policies_elevations.py` (9 pruebas) | TTL, C4, perfil, revocación |
| Portal con sesión | `test_portal_service.py` (20 pruebas) | reenvío sin `requester` |
| Entitlements en login/logout | `test_iam_entitlements.py` (3 pruebas) | aplica y retira |
| Consola | `test_console_policy.py` (6 pruebas) | reenvío, permisos |
| CLI | `test_policyctl.py` (8 pruebas) | comandos, cuerpos, `--yes` |

## 2. Pruebas de almacén

`tests/unit/test_policy_store.py` (13 passed + 1 skip):

- migraciones `001`–`003` sentencia por sentencia y `schema_migrations`;
- `MemoryStore`/`PostgresStore` para upsert/append/meta/sessions;
- `get_store()` singleton y modo `degraded` vacío y fail-closed;
- `sessions_for` solo académicas explícitas;
- semilla idempotente.

La prueba real de PostgreSQL se ejecuta en el despliegue con
`psycopg[binary]` y `PGHOST`; en el venv local se salta.

## 3. Prueba de extremo a extremo en el slice

### 3.1 Antes de empezar

- Código desplegado en SRV-2/3 (`make build` + `make deploy TAGS=identity,platform`).
- Migraciones `001`–`003` aplicadas por Policies al arrancar; la base es
  `bd_politicas` de SRV-2.
- `POLICY_SERVICE_TOKEN` configurado en IAM y Policies;
  `POLICY_SYNC_TOKEN` para el webhook/CLI.
- Sesión de Admin/SA (login de operación en PC3 con TOTP) para las rutas
  P04/P17/P29.
- Las identidades del read model (`USR-0056`, `USR-0300`, …) no están en
  el OpenLDAP: crearlas con `make ldap-user` antes del login real:

```bash
ANSIBLE_BECOME_PASS='<clave>' make ldap-user \
  LDAP_USER=USR-0056 LDAP_PASS='<clave-de-prueba>' LDAP_NAME='Estudiante Telecom'
ANSIBLE_BECOME_PASS='<clave>' make ldap-user \
  LDAP_USER=USR-0300 LDAP_PASS='<clave-de-prueba>' LDAP_NAME='Estudiante sin SDN'
```

### 3.2 Secuencia

1. **Salud del servicio:** `curl -s http://10.0.0.12:8006/health` y
   `http://10.0.0.13:8006/health` → 200. El 8006 se publica por la VIP y por
   la IP de datos de cada servidor; usa `10.0.0.12`/`10.0.0.13` para forzar
   una instancia concreta.
2. **Directorio:** `policyctl directory show USR-0056` → `cycle=8`,
   `courses=[SDN]`, dispositivo PC1 en V/3.
3. **Preview:** `policyctl rules preview regla.dsl` → `USR-0056` en la
   muestra y `total>=1`; si `high_impact`, revisar antes de crear.
4. **Regla:** `policyctl rules list` muestra `R-PC-SDN`; una regla nueva
   se crea con `policyctl rules create regla.dsl --yes` y queda versión 1
   en `policy_rule_versions`.
5. **Sesión académica:** login en el portal de PC1 con `USR-0056`; la
   sesión aplica ACADEMIC y el dispositivo se resuelve por la red.
6. **Elevación:** `POST /elevation` con `lab-projects`, TTL 86400 y motivo;
   la solicitud queda `requested`. No concede nada.
7. **Aprobación:** Admin/SA en la consola o
   `policyctl elevations approve E-... --ttl-s 86400 --reason '...'`;
   C4 impide aprobar la propia solicitud. Se crea `dir_resource_grants`,
   `policy_elevations.order_cookies` y la orden I2.
8. **Traza:** `policyctl decisions list --limit 20` o la consola muestran
   la decisión `permit` con la regla/concesión y la prioridad; la
   concesión aparece con `approved_by` y TTL.
9. **Cierre:** logout o revocación; la decisión siguiente debe denegar y
   la orden se retira. La prueba real de PostgreSQL se ejecuta con
   `psycopg[binary]` y `PGHOST` (sin skip).

### 3.3 Límite del segmento restringido

El recurso demo usa `192.168.0.12/32` (gestión) como CIDR de laboratorio.
El PC académico alcanza esa IP por su `ens3` de gestión, **fuera** del
plano de datos; por eso la prueba E2E valida la decisión, la concesión y
la orden I2, pero no demuestra el acceso real a un segmento restringido.
Para la prueba de red hace falta un segmento/VLAN restringido en
`10.0.0.0/24` excluido del perfil ACADÉMICO y una regla 200 en el switch;
queda pendiente de la campaña.

## 4. Interpretación

Un fallo de `directory_stale` no es un fallo del motor: es la política de
frescura. Un `403` en la consola/CLI es la política de roles (TI lee, no
escribe). Un `503` en modo `degraded` es la decisión de no escribir en
memoria volátil.
