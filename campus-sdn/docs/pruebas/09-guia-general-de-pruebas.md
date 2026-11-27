# Guía general de pruebas

**Proyecto:** Solución de seguridad para una red de campus académico
**Fase:** Implementación — Pruebas
**Estado:** Vivo — 2026-11-27
**Alcance:** cómo se prueba el prototipo completo, en qué orden, con qué
órdenes, qué evidencia se guarda y cuándo se considera cerrado un hito.

---

## 1. Principio

Se prueba en dos niveles y en este orden:

1. **Local, sin slice:** contrato, unidad e integración de servicios con
   `pytest`. Es la red de seguridad rápida (≈25 s).
2. **Slice de 14 VMs:** lo que solo se ve con switches, ONOS, RADIUS/LDAP,
   PostgreSQL y la red de datos reales. Cada procedimiento vive en un
   runbook y deja una salida reproducible.

No se sustituye un nivel por otro: un servicio con pruebas locales verdes
puede fallar en el slice por red, credenciales, imagen o configuración; y
una prueba manual del slice no cubre los casos de una suite.

## 2. Mapa de documentos

| Documento | Responde |
|---|---|
| [`00-inventario-del-slice-actual.md`](00-inventario-del-slice-actual.md) | qué VMs, IPs, puertos, switches y topología existen |
| [`03-el-controlador-sus-tareas.md`](03-el-controlador-sus-tareas.md) | cómo ONOS descubre y qué se ve en su API/GUI |
| [`04-autenticacion-y-autorizacion.md`](04-autenticacion-y-autorizacion.md) | los tres reinos, sesiones, puestos, consola y traza |
| [`06-validacion-de-la-entrega.md`](06-validacion-de-la-entrega.md) | los 20 criterios de evaluación con su salida esperada |
| [`09-guia-general-de-pruebas.md`](09-guia-general-de-pruebas.md) | este documento: proceso completo |
| [`10-motor-de-reglas.md`](10-motor-de-reglas.md) | motor de contexto: sync, DSL, reglas, elevaciones y decisiones |
| [`requerimientos/00-como-usar.md`](requerimientos/00-como-usar.md) | validación manual por requerimiento (R1, R2 y R4) |
| [`runbooks/01-despliegue-del-slice.md`](../runbooks/01-despliegue-del-slice.md) | desplegar desde cero |
| [`runbooks/03-verificacion-del-plano-de-control.md`](../runbooks/03-verificacion-del-plano-de-control.md) | ONOS/Atomix, apps y switches |
| [`runbooks/04-perfil-base.md`](../runbooks/04-perfil-base.md) | perfil BASE y escalera en el plano de datos |
| [`runbooks/05-r1-control-de-acceso.md`](../runbooks/05-r1-control-de-acceso.md) | R1: login y control por rol |
| [`runbooks/07-motor-de-reglas.md`](../runbooks/07-motor-de-reglas.md) | operación del motor y diagnóstico |
| [`runbooks/08-redundancia-del-plano-de-datos.md`](../runbooks/08-redundancia-del-plano-de-datos.md) | árbol SDN y failover sin bucles |
| [`../06-auditoria-cluster-onos.md`](../06-auditoria-cluster-onos.md) | hallazgo y recuperación del clúster ONOS (2026-11-19) |

Los documentos `01`, `02` y `05` de `pruebas/` describen el **slice
anterior**; se conservan como registro histórico y no se usan como
procedimiento del slice actual salvo que el documento lo indique.

## 3. Preparación

### 3.1 Laptop

```bash
cd /ruta/al/repositorio/campus-sdn
test -x .venv/bin/pytest || python3 -m venv .venv && .venv/bin/pip install -e services/common pytest httpx pyyaml
./.venv/bin/pytest --version
```

- Python 3.12 en el `.venv`.
- Acceso SSH por el gateway `10.20.12.185`, puertos 5811–5813 (srv),
  5821–5826 (sw), 5801–5804 (h), 22 (gw); usuario `ubuntu`.
- `ansible-playbook` y `docker compose` para construir imágenes.
- **No** se escribe la contraseña de `sudo` ni los tokens en documentos ni
  en el repositorio. Viajan por entorno:
  `ANSIBLE_BECOME_PASS`, `POLICY_SYNC_TOKEN`, `POLICY_SERVICE_TOKEN`,
  `POLICY_SESSION`.

### 3.2 Slice

```bash
cd campus-sdn
make ping
ANSIBLE_BECOME_PASS='<clave>' make status
```

`make status` cierra con los servicios propios en verde y ONOS con 6
dispositivos. Si el clúster no tiene un `ACTIVE` y dos `READY`, **no es un
fallo de esta guía**: se diagnostica con
[`06-auditoria-cluster-onos.md`](../06-auditoria-cluster-onos.md) antes de
seguir con el plano de datos. La ruta `/onos/v1/cluster/partitions` no se
usa como salud: coincide con `/cluster/{id}` y devuelve 500 aunque el
clúster esté sano.

## 4. Niveles de prueba

| Nivel | Qué cubre | Comando | Tiempo |
|---|---|---|---|
| Contrato | política, acciones, eventos, idioma, imágenes | `./.venv/bin/pytest tests/contract -q` | <5 s |
| Unidad | almacén, DSL, evaluador, motor | `./.venv/bin/pytest tests/unit -q` | <1 s |
| Integración | servicios con bus, IAM, consola, portal, ONOS simulado | `./.venv/bin/pytest tests/integration -q` | ≈20 s |
| Slice | red, controlador, AAA, motor, redundancia | runbooks y pruebas | minutos |
| Campañas | R1/R2/R4 y failover medido | `bench/` | campaña |

La suite completa:

```bash
cd campus-sdn
./.venv/bin/pytest tests -q
# Esperado 2026-11-27: 520 passed, 1 skipped
```

El `skip` es `test_postgres_store_roundtrip`: el venv local no tiene
`psycopg` ni `PGHOST`. En el slice se ejecuta sin skip (ver §6.5).

## 5. Pruebas locales: qué se ejecuta y qué debe salir

### 5.1 Contrato

```bash
./.venv/bin/pytest tests/contract -q
```

Cubre la política (`permissions.yaml` y su gemelo), las acciones
(`actions.yaml`), la autorización (`authz`), los eventos, el idioma, las
imágenes y la sincronía de perfiles. **Esperado: 157 passed.**

### 5.2 Unidad

```bash
./.venv/bin/pytest tests/unit -q
```

| Archivo | Qué fija | Esperado |
|---|---|---|
| `test_policy_store.py` | migraciones, `MemoryStore`/`PostgresStore`, modo degradado, sesiones | 13 passed, 1 skipped |
| `test_dsl.py` | tokenizer, parser, render, validador y 5 rechazos | 19 passed |
| `test_evaluator.py` | catálogo, listas, fechas, cortocircuito, ruta ausente | 14 passed |
| `test_engine.py` | HC, contexto, prioridad/deny, restringido, frescura, fechas JSONB | 16 passed |
| `test_ip7_r1_authentication.py` | cuarentena, rechazo uniforme y autenticación R1 | 20 passed |
| `test_ip7_r2_authorization.py` | autorización por permiso/recurso y default deny | 16 passed |
| `test_ip7_r4_ddos.py` | detección, mitigación y liberación R4 | 19 passed |
| `test_r4_release_and_attribution.py` | atribución de la racha y retiro de meters | 7 passed |

### 5.3 Integración

```bash
./.venv/bin/pytest tests/integration -q
```

Cubre IAM, portal, consola, políticas, directorio, reglas, elevaciones,
entitlements, CLI, adaptador, detección, incidentes, monitor, registry,
auditoría y el árbol SDN. **Esperado: 239 passed.**

### 5.4 Un archivo concreto

```bash
./.venv/bin/pytest tests/unit/test_engine.py -v
./.venv/bin/pytest tests/integration/test_policies_elevations.py -v
./.venv/bin/pytest tests/integration/test_portal_service.py -v
```

Cuando una prueba falla, se lee el `assert` y se corrige el código o el
dato; no se relaja la prueba para que pase.

## 6. Pruebas en el slice

### 6.1 Acceso e inventario

```bash
make ping
for p in 22 5811 5812 5813 5821 5822 5823 5824 5825 5826 5801 5802 5803 5804; do
  ssh -p "$p" ubuntu@10.20.12.185 hostname
done
```

**Esperado:** `gw`, `srv1`–`srv3`, `sw1`–`sw6`, `h1`–`h4`; inventario y
redes en [`00-inventario`](00-inventario-del-slice-actual.md).

### 6.2 Plano de control

Procedimiento completo: [`runbooks/03`](../runbooks/03-verificacion-del-plano-de-control.md).

```bash
for p in 5811 5812 5813; do
  ssh -p "$p" ubuntu@10.20.12.185 \
    'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/cluster'
done
```

**Esperado:** un nodo `ACTIVE` y dos `READY`; `/system` con `nodes=3`,
6 dispositivos, 20 enlaces, los hosts aprendidos y los flujos del
esqueleto (≥60), con `sccs` iguales en los tres. La ruta
`/onos/v1/cluster/partitions` **no** es un criterio: coincide con
`/cluster/{id}` y devuelve 500 para un nodo inexistente. Si los tres están
`READY`, aplicar la auditoría [`06`](../06-auditoria-cluster-onos.md) y no
continuar a ciegas.

### 6.3 Plano de datos y perfil BASE

Procedimiento: [`runbooks/04`](../runbooks/04-perfil-base.md).
Criterios 1–13 y 19 de [`06-validacion`](06-validacion-de-la-entrega.md):
enlaces, switches, puertos, escalera, portal en banda, denegación a gestión.

### 6.4 Identidad y autorización

Procedimiento: [`04-autenticacion-y-autorizacion`](04-autenticacion-y-autorizacion.md)
y [`runbooks/06`](../runbooks/06-administracion-de-identidades.md).
Cubre los tres reinos, TOTP, TTL de invitados, puestos PC1–PC4, selector
cruzado, SSO de consola, sesiones y decisiones `iam_decisions`.

### 6.5 Motor de reglas: extremo a extremo

Procedimiento detallado: [`10-motor-de-reglas`](10-motor-de-reglas.md) y
[`runbooks/07`](../runbooks/07-motor-de-reglas.md). Antes de empezar:

```bash
# 1. El código nuevo está desplegado y la base migrada
curl -s http://10.0.0.12:8006/health
curl -s http://10.0.0.13:8006/health
# 2. La prueba real de PostgreSQL deja de saltarse en el host que tenga psycopg
cd campus-sdn && ./.venv/bin/pytest tests/unit/test_policy_store.py -q
```

**Datos de prueba.** El read model siembra `USR-0056`, `USR-0100`,
`USR-0200` y `USR-0300`; el OpenLDAP del slice no los tiene. Para que el
login real funcione hay que crear la misma identidad en el IdP simulado:

```bash
ANSIBLE_BECOME_PASS='<clave>' make ldap-user \
  LDAP_USER=USR-0056 LDAP_PASS='<clave-de-prueba>' LDAP_NAME='Estudiante Telecom'
ANSIBLE_BECOME_PASS='<clave>' make ldap-user \
  LDAP_USER=USR-0300 LDAP_PASS='<clave-de-prueba>' LDAP_NAME='Estudiante sin SDN'
```

**Sesión de operador.** Para las rutas P04/P17/P29 se necesita una sesión
de Admin/SA (login de operación en PC3 con TOTP; el token se pega en la
consola o en `POLICY_SESSION`). No se documenta el TOTP ni la contraseña.

**Secuencia mínima:**

```bash
export POLICY_URL=http://10.0.0.12:8006
export POLICY_SESSION='<token de Admin/SA>'
./.venv/bin/python tools/policyctl.py rules list --json
./.venv/bin/python tools/policyctl.py directory show USR-0056
./.venv/bin/python tools/policyctl.py rules preview regla.dsl
./.venv/bin/python tools/policyctl.py rules create regla.dsl --yes
./.venv/bin/python tools/policyctl.py decisions list --limit 20
```

Después, en el portal de PC1 (académico) y la consola de PC3:

1. Login académico con `USR-0056`; la sesión debe aplicar ACADEMIC.
2. `POST /elevation` con `lab-projects`, TTL 86400 y motivo.
3. Aprobar con un Admin/SA en la consola (`Aprobar`) o con
   `policyctl elevations approve E-... --ttl-s 86400 --reason '...'`.
4. Ver la concesión en `dir_resource_grants`, la orden en
   `policy_elevations.order_cookies` y la decisión en `policy_decisions`.
5. Revocar o cerrar sesión; la decisión siguiente debe denegar.

**Límite del slice actual:** el recurso demo `lab-projects` usa
`192.168.0.12/32` (gestión) como CIDR de laboratorio. El PC académico
alcanza esa IP por su `ens3` de gestión, fuera del plano de datos; por eso
la prueba E2E valida la decisión, la concesión y la orden I2, pero **no**
demuestra el acceso real a un segmento restringido. Para la prueba de red
hace falta un segmento/VLAN restringido en `10.0.0.0/24` y excluirlo del
perfil ACADÉMICO; queda como pendiente de la campaña.

### 6.6 Redundancia del plano de datos

Procedimiento: [`runbooks/08`](../runbooks/08-redundancia-del-plano-de-datos.md).
Verifica los cinco enlaces en VLAN 99, el árbol en VLAN 10, el failover de
un enlace del árbol (≈1,4 s) y que no hay bucles.

### 6.7 Validación de la entrega

[`06-validacion-de-la-entrega`](06-validacion-de-la-entrega.md) recorre los
20 criterios con su orden y su salida. Se ejecuta al final, con el plano de
control y el motor ya probados.

### 6.8 Alta disponibilidad y campañas

- Failover ONOS: dos nodos conservan quórum y reasignan mastership; el
  tercero se reincorpora. Si el clúster no tiene un `ACTIVE`, primero se
  aplica la auditoría [`06`](../06-auditoria-cluster-onos.md).
- Failover de la VIP: keepalived mueve `10.0.0.10` en 1–3 s.
- R1/R2/R4: [`bench/`](../../bench/) con `SLICE_SUDO_PASSWORD` en el
  entorno; los resultados se guardan en `bench/results/`.

## 7. Evidencia y cierre

Para cada hito se guarda:

- la orden ejecutada y su salida (texto o captura);
- la fecha y el commit (`git log -1 --oneline`);
- el resultado esperado y el observado;
- si falla: causa, corrección y prueba que lo demuestra.

Un hito cierra cuando su criterio del runbook se cumple **y** la suite local
sigue verde. Las desviaciones se anotan en el runbook y en
[`../02-estado.md`](../02-estado.md).

## 8. Problemas frecuentes

| Síntoma | Causa probable | Dónde se resuelve |
|---|---|---|
| `make status` falla por sudo | falta `ANSIBLE_BECOME_PASS` | §3.2 |
| ONOS sin quórum / tres READY | Atomix/Raft; ver auditoría | [`06`](../06-auditoria-cluster-onos.md) |
| Portal no resuelve el dispositivo | sin `I2_URL`/asociación | [`04`](04-autenticacion-y-autorizacion.md) §2 |
| Login 401 | credencial, TOTP o LDAP | [`04`](04-autenticacion-y-autorizacion.md) |
| `policyctl` 401/403 | token caducado o rol sin P04/P17/P29 | [`runbooks/07`](../runbooks/07-motor-de-reglas.md) |
| `directory_stale` | sin sync dentro del umbral | [`runbooks/07`](../runbooks/07-motor-de-reglas.md) §6 |
| `restricted_resource_requires_grant` | recurso restringido sin regla/concesión | [`runbooks/07`](../runbooks/07-motor-de-reglas.md) §6 |
| `s2-suricata` reinicia | falta `ens6` del espejo (pendiente) | inventario §5 |

## 9. Límites conocidos

- El espejo (`ens6`) no está entregado; Suricata reinicia y R4 se mide con
  contadores de puerto.
- El recurso restringido demo no está en el plano de datos (§6.5).
- El volumen `atomix_data` no se reutiliza entre generaciones del
  clúster: al reconstruir la membresía se respalda y se recrea. El
  incidente del 2026-11-18 y la recuperación del 2026-11-19 están en la
  auditoría [`06`](../06-auditoria-cluster-onos.md).
- La réplica PostgreSQL y la VIP están desplegadas, pero la promoción y el
  failover no están automatizados.
- Las cuentas de comunidad del read model y del LDAP no coinciden: se crean
  a mano para la prueba (§6.5).

## 10. Plantilla de informe

```text
Hito:
Fecha / commit:
Alcance:
Órdenes ejecutadas:
Resultado esperado:
Resultado observado:
Evidencia (ruta o salida):
Desviaciones:
Conclusión: cumple / no cumple / cumple con límite
```
