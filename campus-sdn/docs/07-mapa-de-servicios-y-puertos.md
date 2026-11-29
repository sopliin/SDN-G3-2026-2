# Mapa de servicios, ubicación y puertos

**Proyecto:** Solución de seguridad para una red de campus académico
**Fase:** Implementación — Operación
**Estado:** Vivo — verificado en el slice el 2026-11-27 22:30 UTC
**Alcance:** dónde corre cada servicio propio y de plataforma, en qué dirección escucha, en qué puerto se publica y cómo llegar a él. No incluye puertos internos de contenedor que no se publican.

---

## 1. Cómo se publica un servicio

Hay tres direcciones que no deben confundirse:

| Dirección | Uso | Dónde |
|---|---|---|
| `10.0.0.10` | VIP de la plataforma | La sostiene keepalived; hoy está en srv2 |
| `10.0.0.11`–`10.0.0.13` | IP de datos de srv1–srv3 | La usa la plataforma y el plano SDN |
| `192.168.0.11`–`192.168.0.13` | IP de gestión de srv1–srv3 | ONOS, LDAP de srv1 y administración |

- Los servicios propios se publican en la **IP de datos** del servidor que los ejecuta. Esa IP sale de `SERVICE_BIND_IP` en `deploy/env/.env.srv1`, `.srv2` y `.srv3`.
- **HAProxy** publica en la VIP `10.0.0.10` el Portal (`8080`), la Consola (`8008`) y los servicios propios (`8001`–`8007` y `8009`). Un servicio puede alcanzarse por la VIP o directamente por la IP de datos de una instancia concreta.
- `ONOS`, `Atomix`, `HAProxy`, `keepalived` y el adaptador I2 usan la red del host. Por eso `docker ps` puede mostrarlos sin puertos publicados; se comprueban con `ss -ltnp`.
- `srv1` concentra la infraestructura compartida. `srv2` y `srv3` ejecutan la plataforma duplicada, con las excepciones de la sección 4.

## 2. Mapa por servidor

### 2.1 srv1 — infraestructura compartida

| Servicio | Contenedor | Puerto | Dirección | Nota |
|---|---|---:|---|---|
| Sensor adapter | `s2-sensor-adapter` | 8009/TCP | `10.0.0.11:8009` | Servicio propio; también corre en srv2/srv3 |
| OpenLDAP | `s1-openldap` | 389, 636/TCP | `192.168.0.11` | Solo gestión; en srv2/srv3 escucha en loopback |
| FreeRADIUS | `s1-freeradius` | 1812, 1813/UDP | `0.0.0.0` | Publicado en todas las interfaces; el cliente usa `10.0.0.11` |
| RabbitMQ | `s4-rabbitmq` | 5672/TCP | `10.0.0.11:5672` | UI en `127.0.0.1:15672`; el resto de puertos AMQP/Erlang no se publican |
| Redis | `redis` | 6379/TCP | `127.0.0.1:6379` | Solo loopback |
| ONOS | `onos` | 8181, 8101, 6653, 6633, 9876 | `192.168.0.11` | REST, Karaf, OpenFlow, OpenFlow legado y clúster |
| Atomix | `atomix` | 5678, 5679 | `192.168.0.11` | REST y Raft |
| Adaptador I2 | `onos-adapter` | 8090/TCP | `10.0.0.11:8090` | Red del host; no pasa por HAProxy |

### 2.2 srv2 — plataforma y PostgreSQL primario

| Servicio | Contenedor | Puerto | Dirección | Nota |
|---|---|---:|---|---|
| Portal | `s1-portal` | 8080/TCP | `10.0.0.12:8080` | También en la VIP |
| IAM | `s1-iam` | 8001/TCP | `10.0.0.12:8001` | También en la VIP |
| Registry | `s1-registry` | 8002/TCP | `10.0.0.12:8002` | También en la VIP |
| Monitor | `s2-monitor` | 8003/TCP | `10.0.0.12:8003` | Cadena R4 activa en srv2 |
| Detección | `s2-detection` | 8004/TCP | `10.0.0.12:8004` | Cadena R4 activa en srv2 |
| Incidentes | `s3-incidents` | 8005/TCP | `10.0.0.12:8005` | Cadena R4 activa en srv2 |
| Políticas | `s3-policies` | 8006/TCP | `10.0.0.12:8006` | También en la VIP y en srv3 |
| Auditoría | `s3-audit` | 8007/TCP | `10.0.0.12:8007` | También en la VIP y en srv3 |
| Consola | `s4-console` | 8008/TCP | `10.0.0.12:8008` | También en la VIP |
| Sensor adapter | `s2-sensor-adapter` | 8009/TCP | `10.0.0.12:8009` | También en la VIP y en srv3 |
| Adaptador I2 | `onos-adapter` | 8090/TCP | `10.0.0.12:8090` | Red del host; no pasa por HAProxy |
| PostgreSQL primario | `s3-postgres` | 5432/TCP | `10.0.0.12:5432` | Escrituras y lecturas de la plataforma |
| Prometheus | `s2-prometheus` | 9090/TCP | `127.0.0.1:9090` | Solo loopback; túnel SSH |
| Grafana | `s2-grafana` | 3000/TCP | `127.0.0.1:3000` | Solo loopback; túnel SSH |
| OpenLDAP | `s1-openldap` | 389, 636/TCP | `127.0.0.1` | Instancia local |
| FreeRADIUS | `s1-freeradius` | 1812, 1813/UDP | `0.0.0.0` | Instancia local; el primario es srv1 |
| HAProxy | `haproxy` | 8080, 8001–8009 | `10.0.0.10` | Publica la VIP |
| ONOS / Atomix | `onos` / `atomix` | 8181, 8101, 6653, 6633, 9876 / 5678, 5679 | `192.168.0.12` | Red del host |

### 2.3 srv3 — plataforma y PostgreSQL réplica

srv3 es casi igual a srv2, con dos diferencias importantes:

- **No tiene la cadena R4 activa**: `s2-monitor`, `s2-detection` y `s3-incidents` están detenidos por `chain_ha.sh` mientras la VIP está en srv2. Por eso no escucha `8003`, `8004` ni `8005`.
- **Su PostgreSQL es réplica**, no primario.

| Servicio | Contenedor | Puerto | Dirección | Nota |
|---|---|---:|---|---|
| Portal | `s1-portal` | 8080/TCP | `10.0.0.13:8080` | También en la VIP |
| IAM | `s1-iam` | 8001/TCP | `10.0.0.13:8001` | También en la VIP |
| Registry | `s1-registry` | 8002/TCP | `10.0.0.13:8002` | También en la VIP |
| Políticas | `s3-policies` | 8006/TCP | `10.0.0.13:8006` | También en la VIP |
| Auditoría | `s3-audit` | 8007/TCP | `10.0.0.13:8007` | También en la VIP |
| Consola | `s4-console` | 8008/TCP | `10.0.0.13:8008` | También en la VIP |
| Sensor adapter | `s2-sensor-adapter` | 8009/TCP | `10.0.0.13:8009` | También en la VIP |
| Adaptador I2 | `onos-adapter` | 8090/TCP | `10.0.0.13:8090` | Red del host; no pasa por HAProxy |
| PostgreSQL réplica | `s3-postgres-replica` | 5432/TCP | `10.0.0.13:5432` | Réplica del primario; no recibe escrituras |
| Prometheus | `s2-prometheus` | 9090/TCP | `127.0.0.1:9090` | Solo loopback |
| Grafana | `s2-grafana` | 3000/TCP | `127.0.0.1:3000` | Solo loopback |
| OpenLDAP | `s1-openldap` | 389, 636/TCP | `127.0.0.1` | Instancia local |
| FreeRADIUS | `s1-freeradius` | 1812, 1813/UDP | `0.0.0.0` | Instancia local |
| HAProxy | `haproxy` | 8080, 8001–8009 | `10.0.0.10` | Respaldo de la VIP |
| ONOS / Atomix | `onos` / `atomix` | 8181, 8101, 6653, 6633, 9876 / 5678, 5679 | `192.168.0.13` | Red del host |

## 3. Mapa rápido por puerto

| Puerto | Servicio | Instancias actuales | Dirección recomendada |
|---:|---|---|---|
| 8080 | Portal | srv2 y srv3 | `http://10.0.0.10:8080` |
| 8001 | IAM | srv2 y srv3 | `http://10.0.0.10:8001` o `10.0.0.12/13:8001` |
| 8002 | Registry | srv2 y srv3 | `http://10.0.0.10:8002` o `10.0.0.12/13:8002` |
| 8003 | Monitor | srv2 (cadena R4) | `http://10.0.0.10:8003` o `10.0.0.12:8003` |
| 8004 | Detección | srv2 (cadena R4) | `http://10.0.0.10:8004` o `10.0.0.12:8004` |
| 8005 | Incidentes | srv2 (cadena R4) | `http://10.0.0.10:8005` o `10.0.0.12:8005` |
| 8006 | Políticas | srv2 y srv3 | `http://10.0.0.12:8006` o `10.0.0.13:8006` |
| 8007 | Auditoría | srv2 y srv3 | `http://10.0.0.10:8007` o `10.0.0.12/13:8007` |
| 8008 | Consola | srv2 y srv3 | `http://10.0.0.10:8008` |
| 8009 | Sensor adapter | srv1, srv2 y srv3 | `http://10.0.0.10:8009` o `10.0.0.11/12/13:8009` |
| 8090 | Adaptador I2 | srv1, srv2 y srv3 | `http://10.0.0.12:8090` (o la IP local del nodo) |
| 5432 | PostgreSQL | primario srv2, réplica srv3 | `10.0.0.12:5432` para escrituras |
| 5672 | RabbitMQ | srv1 | `10.0.0.11:5672` |
| 15672 | RabbitMQ UI | srv1 | `127.0.0.1:15672` por túnel SSH |
| 6379 | Redis | srv1 | `127.0.0.1:6379` por túnel SSH |
| 389/636 | LDAP | srv1 (gestión); srv2/srv3 loopback | `192.168.0.11:389` |
| 1812/1813 | RADIUS | srv1, srv2 y srv3 | `10.0.0.11:1812/1813` |
| 3000/9090 | Grafana / Prometheus | srv2 y srv3 | `127.0.0.1` por túnel SSH |
| 8181/8101 | ONOS REST / Karaf | srv1, srv2 y srv3 | `192.168.0.11–13:8181/8101` |
| 6653/6633 | ONOS OpenFlow | srv1, srv2 y srv3 | Controladores de los switches |
| 9876 | ONOS clúster | srv1, srv2 y srv3 | Red de gestión |
| 5678/5679 | Atomix REST / Raft | srv1, srv2 y srv3 | Red de gestión |

## 4. Qué es activo-activo y qué no

- **Activo-activo en srv2 y srv3:** Portal (`8080`), IAM (`8001`), Registry (`8002`), Políticas (`8006`), Auditoría (`8007`), Consola (`8008`) y Sensor adapter (`8009`). HAProxy reparte entre las dos instancias.
- **Cadena R4 activo-pasivo:** Monitor (`8003`), Detección (`8004`) e Incidentes (`8005`) corren solo en el nodo que tiene la VIP; hoy srv2. `chain_ha.sh` los mueve con la VIP. Por eso `10.0.0.13:8003`, `:8004` y `:8005` no responden ahora.
- **PostgreSQL:** primario en srv2 (`5432`), réplica en srv3 (`5432`). No es activo-activo para escrituras.
- **Compartido en srv1:** RabbitMQ, Redis, el LDAP de gestión y el RADIUS primario.
- **Controlador:** ONOS y Atomix corren en los tres servidores; la maestría de los switches es independiente de dónde escuche la API.

## 5. Cómo llegar

### 5.1 Servicios por la VIP

```bash
curl -s http://10.0.0.10:8080/health          # Portal
curl -s http://10.0.0.10:8001/health          # IAM
curl -s http://10.0.0.10:8006/health          # Políticas
curl -s http://10.0.0.10:8008/                # Consola
```

### 5.2 Instancia concreta

```bash
curl -s http://10.0.0.12:8006/health          # Políticas en srv2
curl -s http://10.0.0.13:8006/health          # Políticas en srv3
curl -s http://10.0.0.12:8003/health          # Monitor (cadena R4)
```

### 5.3 Servicios de solo loopback

```bash
# RabbitMQ UI en srv1
ssh -N -L 15672:127.0.0.1:15672 -p 5011 ubuntu@10.20.12.185
# Navegador: http://localhost:15672

# Grafana en srv2
ssh -N -L 3000:127.0.0.1:3000 -p 5012 ubuntu@10.20.12.185
# Navegador: http://localhost:3000  (usuario admin; contraseña GRAFANA_ADMIN_PASSWORD)

# Redis en srv1 (solo loopback: se consulta dentro del contenedor)
ssh -p 5011 ubuntu@10.20.12.185 \
  "sudo docker exec redis redis-cli -a '<REDIS_PASSWORD>' --no-auth-warning ping"
ssh -p 5011 ubuntu@10.20.12.185 \
  "sudo docker exec redis redis-cli -a '<REDIS_PASSWORD>' --no-auth-warning INFO keyspace"
```

Las contraseñas de Redis y Grafana no se versionan: viven en el `.env` de cada servidor (`make env-pull`) y, en la laptop del líder, en `bench/slice.env` (`SLICE_REDIS_PASSWORD`, `SLICE_GRAFANA_PASSWORD`).

### 5.4 ONOS

```bash
curl -s -u karaf:karaf http://192.168.0.11:8181/onos/v1/cluster
curl -s -u karaf:karaf http://192.168.0.11:8181/onos/v1/devices
```

### 5.5 SSH del slice

| Equipo | Puerto |
|---|---:|
| gateway | 22 |
| srv1 / srv2 / srv3 | 5011 / 5012 / 5013 |
| sw1–sw6 | 5021–5026 |
| h1–h4 | 5001–5004 |

## 6. Cómo verificarlo

En cada servidor:

```bash
sudo docker ps --format '{{.Names}}\t{{.Ports}}'
sudo ss -ltnp
sudo ss -lunp
```

Para un contenedor concreto:

```bash
sudo docker port s3-policies
sudo docker inspect -f '{{range $p, $conf := .NetworkSettings.Ports}}{{$p}} -> {{$conf}}{{"\n"}}{{end}}' s3-policies
```

Para confirmar la IP de publicación:

```bash
grep '^SERVICE_BIND_IP=' deploy/env/.env.srv2
grep '^SERVICE_BIND_IP=' deploy/env/.env.srv3
```

## 7. Fuente de verdad y documentos relacionados

La configuración que manda es:

- [`deploy/compose/s1-identity.yml`](../deploy/compose/s1-identity.yml) — Portal, IAM, Registry, LDAP y RADIUS.
- [`deploy/compose/s2-observability.yml`](../deploy/compose/s2-observability.yml) — Monitor, Detección, Prometheus y Grafana.
- [`deploy/compose/s3-services.yml`](../deploy/compose/s3-services.yml) — Incidentes, Políticas y Auditoría.
- [`deploy/compose/s4-services.yml`](../deploy/compose/s4-services.yml) — Consola.
- [`deploy/compose/onos.yml`](../deploy/compose/onos.yml) — ONOS y adaptador I2.
- [`deploy/compose/mirror.yml`](../deploy/compose/mirror.yml) — Sensor adapter.
- [`deploy/compose/haproxy/haproxy.cfg.j2`](../deploy/compose/haproxy/haproxy.cfg.j2) — puertos que publica la VIP.
- `deploy/env/.env.srv1`, `.srv2` y `.srv3` — `SERVICE_BIND_IP` de cada servidor.

Documentos de apoyo:

- [`pruebas/04-autenticacion-y-autorizacion.md`](pruebas/04-autenticacion-y-autorizacion.md) §1 — tabla parcial de las piezas de identidad.
- [`04-alta-disponibilidad.md`](04-alta-disponibilidad.md) §2 — HAProxy, keepalived y la VIP. La lista de puertos de la VIP de este documento es la que manda.
- [`pruebas/11-r4-guia-demostracion-lab7.md`](pruebas/11-r4-guia-demostracion-lab7.md) §4 — puertos y cadena de R4.
- [`pruebas/00-inventario-del-slice-actual.md`](pruebas/00-inventario-del-slice-actual.md) §1 y §3 — IPs de gestión, datos y puertos SSH.
- [`runbooks/07-motor-de-reglas.md`](runbooks/07-motor-de-reglas.md) — Políticas (`8006`).

Si un puerto cambia, se cambia primero en el Compose o en `haproxy.cfg.j2`, se verifica con `docker ps`/`ss`, y se actualiza este documento. Las tablas de otros documentos no sustituyen esta comprobación: describen el mismo despliegue desde otro punto de vista y pueden quedar atrás.
