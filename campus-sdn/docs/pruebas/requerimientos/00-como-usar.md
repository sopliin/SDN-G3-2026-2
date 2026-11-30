# Validación manual por requerimiento — cómo usarla

**Alcance:** R1, R2 y R4 del enunciado. R3 (ataques encubiertos) y R5
(seguridad perimetral) quedan fuera de esta entrega; no se declaran
probados.
**Objetivo:** ejecutar las pruebas **una por una**, no solo por campañas
agregadas, y dejar evidencia de que la decisión nace del sujeto, la
acción, el recurso, el contexto, el estado de seguridad y la vigencia, y
no de un valor fijo en el código.

---

## 1. Regla de oro

Cada caso debe poder responderse con cuatro evidencias:

1. **Respuesta HTTP** (código y cuerpo) de la API o portal.
2. **Plano de datos**: flujos en el switch (`ovs-ofctl`) y, si aplica,
   tráfico real (`ping`, `curl`, `hping3`).
3. **Base de datos**: fila concreta en `bd_politicas` (decisión, sesión,
   regla, concesión, elevación o evento).
4. **Log o evento**: `karaf.log`, logs del servicio, RADIUS accounting o
   evento del bus, con marca de tiempo.

Si una de las cuatro no existe, el caso queda **incompleto**, no
«aprobado por campaña».

## 2. Actores y datos de prueba

### 2.1 Comunidad universitaria

| Identidad | Puesto | Perfil esperado | Uso |
|---|---|---|---|
| `USR-0001` | h1 / PC1 | academic | R1, R2, R4 |
| `USR-0002` | h1 / PC1 | academic | R1, R2, R4 |
| `USR-0003` … `USR-0006` | h1 / PC1 | academic | variantes de rol y cuota |
| `USR-0056` | h1 / PC1 | academic | motor dinámico (regla `R-PC-SDN`) |
| `USR-0100` | h1 / PC1 | academic (profesor) | posgrado y reglas por atributo |
| `USR-0200` | h1 / PC1 | academic (excepción) | inscripción aprobada `ENR-2` |

Las claves de la semilla son `user_000N` para `USR-000N`; `USR-0056`
tiene `user_0056` en el IdP de prueba. No se documentan credenciales de
operadores ni de `sudo`.

### 2.2 Operadores

| Identidad | Rol | Puesto | Uso |
|---|---|---|---|
| `ADM-BENCH` | network_admin | h3 / PC3 | campañas y APIs privilegiadas |
| `ADM-0001` | network_admin | h3 / PC3 | rol de red |
| `SA-0001` | super_admin | h3 / PC3 | máximo privilegio |
| `TI-0028` … `TI-0030` | it_specialist | h3 / PC3 | soporte y lectura |

Las credenciales y el secreto TOTP se leen de `bench/slice.env`
(`SLICE_ADMIN_*`); nunca se pegan en este documento. Si el archivo no
existe, el caso de operador queda **bloqueado**, no aprobado.

### 2.3 Invitados

Se autoregistran por el portal (`/guest-register`); su TTL y su
`iam_guests` son la evidencia. No tienen permisos especiales.

## 3. Ejes que hay que variar

| Eje | Valores de prueba |
|---|---|
| **Sujeto** | comunidad (student/professor), operador (TI/Admin/SA), invitado; activo/inactivo; ciclo/curso/posgrado |
| **Acción** | login, lectura P07/P08/P10, cierre P11, umbrales P33, aprobación P32, reglas P17, elevación P28/P29, uso de recurso |
| **Recurso** | VIP, hosts h1–h4, servicios internos, gestión, `lab-projects` (restringido), `intranet-web` (interno, h4) |
| **Contexto** | PC1/PC2 (académico), PC3/PC4 (operadores); IP de origen; MAC/dispositivo; pabellón V, piso 3; canal portal/API |
| **Estado de seguridad** | normal, quarantine, compromised, suspended; entorno normal/isolated_segment; directorio fresco/stale |
| **Vigencia** | sesión (12 h académico, 8 h operadores, 24 h invitado), elevación (1/7/120/180 días), regla (`valid_from`/`valid_to`), frescura del directorio (300 s) |

Los cuatro roles son `academic`, `it_specialist`, `network_admin` y
`super_admin`; los perfiles de red son `base`, `academic`,
`it_operator`, `admin_operator`, `sa_operator` y `elevation`.

## 4. Acceso al slice

```bash
# Gateway y puertos nuevos del slice
export SSHPASS='<clave>'          # no se escribe en el repo
sshpass -e ssh -p 22 ubuntu@10.20.12.185 'hostname'      # gw
sshpass -e ssh -p 5011 ubuntu@10.20.12.185 'hostname'    # srv1
sshpass -e ssh -p 5012 ubuntu@10.20.12.185 'hostname'    # srv2
sshpass -e ssh -p 5013 ubuntu@10.20.12.185 'hostname'    # srv3
# switches 5021..5026; hosts 5001..5004
```

`bench/slice.py check` comprueba SSH y sudo en las 14 VM. El mapeo
antiguo `58xx` puede seguir activo; los casos usan `50xx` para que la
prueba sea la del slice actual.

## 5. Evidencia mínima por caso

### 5.1 API

```bash
# Login (desde el propio puesto, no desde la laptop)
resp=$(curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0002","password":"user_0002"}')
token=$(printf '%s' "$resp" | python3 -c \
  'import json,sys; print(json.load(sys.stdin).get("session",""))')
printf '%s\n' "$resp" | python3 -m json.tool
```

### 5.2 Flujos

```bash
# En el switch de ingreso del puesto (sw3 para h1/h2; sw6 para h3/h4)
ssh -t -p 5023 ubuntu@10.20.12.185 \
  "sudo ovs-ofctl -O OpenFlow13 dump-flows br0"
```

Prioridades de referencia: 150 portal, 100 drop a gestión, 60 confianza,
10 DHCP/DNS, 200 sesión, 210 deny de perfil, 1000 mitigación.

### 5.3 Base de datos

```bash
# srv2, PostgreSQL primario
ssh -t -p 5012 ubuntu@10.20.12.185 \
  "sudo docker exec s3-postgres sh -c \
   'psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -c \"<SQL>\"'"
```

Tablas: `iam_decisions`, `iam_sessions`, `iam_operators`,
`iam_guests`, `iam_workstations`, `iam_lockouts`, `dir_*`,
`policy_rules`, `policy_rule_versions`, `policy_decisions`,
`policy_elevations`, `dir_resource_grants`, `directory_sync_runs`.

### 5.4 Logs y eventos

```bash
ssh -t -p 5012 ubuntu@10.20.12.185 \
  "sudo docker logs --tail 100 s1-iam"
ssh -t -p 5012 ubuntu@10.20.12.185 \
  "sudo docker logs --tail 100 s3-policies"
```

Para R4: `s2-monitor`, `s2-detection`, `s3-incidents`, `s3-audit` y
`/onos/v1/flows`. Para RADIUS: `docker logs s1-freeradius`.

## 6. Comprobación de que no está hardcodeado

En cada bloque hay al menos un caso con **dos valores distintos**:

- dos identidades distintas deben producir tokens, cookies y filas
  distintas;
- dos recursos distintos deben producir `resource_id` y flujo distintos;
- dos contextos distintos (PC1 vs PC3) deben producir `permit` y `deny`;
- cambiar una regla, ciclo o inscripción en el directorio debe cambiar la
  siguiente decisión;
- cambiar el TTL debe cambiar `validity`, `expires_at` o `hard_timeout`;
- reiniciar un servicio no debe conservar una decisión de una sesión
  cerrada.

Si el resultado es idéntico con valores distintos y no hay una regla que
lo explique, se marca **posible hardcode** y se investiga.

## 7. Orden y límites

1. R1 primero: sin sesión no se puede probar R2.
2. R2 después: recursos y APIs.
3. R4 al final: necesita sesiones de h1/h2 y la cadena de respuesta.
4. Un caso que dependa de credenciales de operador no se marca aprobado
   si `bench/slice.env` no está completo.
5. Los casos que modifican el slice (TTL, reglas, altas, failover) se
   restauran al terminar; se anota el valor original.
6. Las campañas `bench/` son complemento, no sustituyen estos casos.

## 8. Cobertura

| Documento | Requerimiento | Casos |
|---|---|---|
| [`R1-control-de-acceso.md`](R1-control-de-acceso.md) | R1 | perfil base, identidad, roles, contexto, estado, vigencia, auditoría |
| [`R2-recursos-privilegiados.md`](R2-recursos-privilegiados.md) | R2 | alcance, recursos, APIs I7, directorio, reglas, elevaciones |
| [`R4-ddos.md`](R4-ddos.md) | R4 | detección, mitigación, atribución, TTL, auditoría |

R3 y R5 no tienen carpeta en esta entrega. Si se implementan, deben
seguir el mismo formato y no reutilizar los IDs de R1/R2/R4.
