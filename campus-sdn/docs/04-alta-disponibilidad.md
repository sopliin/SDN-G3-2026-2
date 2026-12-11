# Alta disponibilidad de la plataforma

**Proyecto:** Solución de seguridad para una red de campus académico
**Fase:** Implementación — Despliegue
**Estado:** Vivo — se actualiza cuando la plataforma cambia

---

Cómo está montada la alta disponibilidad del piloto y cómo se comporta. Son dos capas: el **plano de control** (clúster ONOS sobre su almacenamiento Atomix) y la **plataforma de servicios** (activo-activo con HAProxy/keepalived y la VIP). La parte de datos replicados que falta se declara en la sección 4; este documento no promete lo que aún no está desplegado.

## 1. Plano de control: tres ONOS sobre Atomix

- Un contenedor ONOS por servidor ([`onos.yml`](../deploy/compose/onos.yml), red host) con su `cluster.json` en `/opt/campus-sdn/onos/config/`, renderizado por el rol `onos`.
- ONOS 2.7 **exige almacenamiento Atomix externo**: un contenedor [`atomix/atomix:3.1.9`](../deploy/images/images.lock) por servidor ([`atomix.yml`](../deploy/compose/atomix.yml), red host, puerto 5679) con su `atomix.json` (grupo de gestión Raft `system` de 1 partición y grupo `raft` de 3 particiones, miembros atomix-1/2/3; plantilla [`atomix.json.j2`](../deploy/compose/atomix/atomix.json.j2) renderizada por el rol `platform`).
- `cluster.json` de ONOS: `node` (el nodo local, puerto 9876) y `storage` (atomix-1/2/3 en el 5679). El modo embebido (`storage: []`) **no forma clúster multi-nodo** — verificado en el código de ONOS 2.7 y en el slice (el Raft queda FOLLOWER sin líder porque los miembros no se descubren).
- **Comportamiento:** Raft con quórum 2/3; la caída de un nodo conserva el clúster y la caída de dos lo deja sin quórum (riesgo declarado en el informe previo §3.4). Los seis switches apuntan a los tres controladores (`tcp:192.168.0.11–13:6653`) y el mastership lo negocia el clúster.

**Estado 2026-11-19 — recuperado.** El clúster está sano: srv1 `ACTIVE`,
srv2 y srv3 `READY`; mastership repartido (srv1 sw3/sw4, srv2 sw1/sw2,
srv3 sw5/sw6); `/onos/v1/system` con `nodes=3`, 6 dispositivos, 20
enlaces y `sccs` iguales en los tres. El incidente del 2026-11-18 fue una
pérdida de conectividad que dejó la membresía SWIM obsoleta; el volumen
`atomix_data` no pudo reproducir `onos-leadership-elections` al
reiniciar, así que se respaldó y se recreó. La ruta
`/onos/v1/cluster/partitions` **no es un endpoint de salud**: coincide
con `/cluster/{id}` y devuelve 500 para un nodo inexistente; la salud se
lee en `/onos/v1/cluster` y `/onos/v1/system`. El diagnóstico completo,
la recuperación y la prevención están en
[`06-auditoria-cluster-onos.md`](06-auditoria-cluster-onos.md).

## 2. Plataforma: activo-activo con HAProxy/keepalived

- Los módulos M1–M4 corren **duplicados en SRV-2 y SRV-3** ([`srv2-platform.yml`](../deploy/compose/srv2-platform.yml) y [`srv3-platform.yml`](../deploy/compose/srv3-platform.yml) incluyen los cuatro stacks).
- SRV-1 concentra lo compartido: IdP primario, el bus RabbitMQ, Redis y el espejo ([`srv1-platform.yml`](../deploy/compose/srv1-platform.yml)).
- **HAProxy** ([`haproxy.yml`](../deploy/compose/haproxy.yml), red host) escucha en la VIP `10.0.0.10` y reparte entre la instancia local y la del par con afinidad por IP de origen (`balance source`) y chequeo `GET /health` (configuración [`haproxy.cfg.j2`](../deploy/compose/haproxy/haproxy.cfg.j2), renderizada con la IP de datos del par). La VIP publica el Portal (`8080`), la Consola (`8008`) y los servicios propios (`8001`–`8007` y `8009`); la misma instancia se alcanza por la IP de datos de cada nodo.
- **keepalived** (red host, `NET_ADMIN`) sostiene la VIP con VRRP por **unicast** sobre la interfaz de datos (`bond0`): SRV-2 con prioridad 200 (maestro) y SRV-3 con 100 (respaldo); el `vrrp_script chk_haproxy` retira la VIP del nodo donde HAProxy muere (configuración [`keepalived.conf.j2`](../deploy/compose/keepalived/keepalived.conf.j2)).
- **El host habilita `net.ipv4.ip_nonlocal_bind=1`** (`/etc/sysctl.d/99-vip.conf`, lo aplica el rol `platform`): Docker no permite `sysctls` en contenedores con red host, así que va en el sistema. Con eso ambos HAProxy pueden escuchar en la VIP y solo el maestro recibe tráfico.
- **Comportamiento esperado:** la VIP vive en el maestro; si el nodo cae o HAProxy muere, el respaldo la toma en 1–3 s (el valor se medirá en la campaña). Los servicios se publican en su IP de datos (`SERVICE_BIND_IP` por host en el `.env`) y por la VIP en `8080` y `8001`–`8009`.

## 3. Cómo se verifica

```bash
# Contenedores HA vivos
ssh -p 5812 ubuntu@10.20.12.185 'sudo docker ps | grep -E "haproxy|keepalived"'
# VIP presente en el maestro (bond0 debe existir con la red de datos)
ssh -p 5812 ubuntu@10.20.12.185 'ip addr show bond0 | grep 10.0.0.10'
# La VIP responde
curl http://10.0.0.10:8080/health
# El clúster de control está completo
ssh -p 5811 ubuntu@10.20.12.185 'curl -u karaf:karaf http://127.0.0.1:8181/onos/v1/cluster'
# Failover: matar haproxy en el maestro y ver la VIP migrar al respaldo
```

## 4. Etapa 2: datos replicados (declarada, sin desplegar)

La capa activa-activo no replica los datos todavía; lo que el informe previo promete y aún falta:

| Pieza | Estado actual | Falta |
|---|---|---|
| PostgreSQL | Primario en SRV-2 + **réplica en streaming en SRV-3** ([`postgres-replica.yml`](../deploy/compose/postgres-replica.yml)); el IAM usa el primario; operadores, puestos, sesiones, invitados y decisiones están en la base | Promoción automática y probada en la campaña; el primario antiguo se reconstruye tras un switchover |
| Redis | Maestro único en SRV-1 ([`redis.yml`](../deploy/compose/redis.yml)); el IAM aún no lo usa | Réplicas en SRV-2/3 y Sentinel |
| RabbitMQ | Nodo único en SRV-1 ([`rabbitmq.yml`](../deploy/compose/rabbitmq.yml)) | Clúster de tres nodos con colas de quórum |
| IdP | Primario en SRV-1; FreeRADIUS/OpenLDAP ya duplicados en SRV-2/3 como réplica fría | Réplica activa (failover automático del `RADIUS_HOST`) |
| Espejo | Suricata de SRV-1 espera la NIC `ens6` | NIC + espejo distribuido en SRV-2/3 |

La promoción de PostgreSQL y el failover de Redis forman parte de la campaña de medición; este documento se actualiza cuando la etapa 2 se despliegue.

**Réplica de PostgreSQL (desplegada el 2026-11-18).** `s3-postgres-replica` en SRV-3 hace `pg_basebackup -R` del primario de SRV-2 al primer arranque y queda en **streaming asíncrono** (`pg_is_in_recovery() = t`; el primario muestra `10.0.0.13|streaming|async`). El primario necesita la línea `host replication all 10.0.0.13/32 scram-sha-256` en `pg_hba.conf`; el compose del primario no la genera, se añade una vez y se recarga con `pg_reload_conf()`.

**Promoción manual (procedimiento de la campaña):**

```bash
# 1. Promover la réplica (deja de ser standby y acepta escrituras)
ssh -p 5813 ubuntu@10.20.12.185 \
  'sudo docker exec -u postgres s3-postgres-replica pg_ctl promote -D /var/lib/postgresql/data'
# 2. Apuntar el IAM de SRV-3 al nuevo primario (mismo host) y recrearlo
#    PGHOST=10.0.0.13 en el .env de srv3; docker compose up -d iam
# 3. El primario antiguo (SRV-2) se reconstruye como standby cuando vuelva.
```

La promoción **no está automatizada** y no se ejecutó en el slice: hacerlo sin un VIP de base de datos obliga a cambiar `PGHOST` y recrear el IAM. Queda para la campaña, junto con la prueba de que las sesiones y los invitados sobreviven al switchover.

## 5. Riesgos verificados y plan

Una revisión en vivo (2026-11-19; diagnóstico histórico, antes de las recuperaciones posteriores del clúster) encontró que la HA de hoy cubre la entrada (VIP), el clúster de control y la base, pero no el estado ni el control efectivo: srv1 es maestro de los seis switches, srv2/srv3 siguen en `READY`, ONOS, Atomix, el bus y PostgreSQL escuchan en las IP de datos, los PACKET_IN de ARP no tienen límite y las instancias duplicadas de Auditoría, Monitor, Detección e Incidentes compiten por la misma cola. El diagnóstico completo, la amenaza de saturación del canal de control, los paquetes de trabajo (CP-1…CP-7, SV-1…SV-8), las pruebas de failover y el calendario están en [`plan/implementation/13_plan_de_alta_disponibilidad.md`](../../plan/implementation/13_plan_de_alta_disponibilidad.md).

## 6. Failover de la VIP: prueba y limpieza

Probado el 2026-11-27:

1. Al detener HAProxy en srv2, keepalived movió la VIP a srv3 en **≈8 s**;
   srv3 respondía `200` en local.
2. Los clientes h1/h3 siguieron con la MAC antigua de la VIP. ONOS tenía
   **dos hosts** con `10.0.0.10` (srv2 y srv3); el `proxyarp` respondía la
   MAC del maestro anterior y el portal daba `000`.
3. Se eliminó el host obsoleto en ONOS y se vació la tabla ARP del
   cliente:

   ```bash
   # MAC del dueño anterior de la VIP
   curl -u karaf:karaf -X DELETE \
     http://127.0.0.1:8181/onos/v1/hosts/FA:16:3E:DA:11:77/None
   ssh -t -p 5001 ubuntu@10.20.12.185 'sudo ip neigh flush dev ens4'
   ```

4. El portal volvió a `200` y la ARP quedó asociada a la MAC de srv3.
5. Al devolver HAProxy a srv2, la VIP volvió en **≈14 s**; se repitió la
   limpieza con la MAC de srv3 y h1/h3 quedaron en `200`.

**Conclusión:** el failover de la VIP funciona, pero **no es transparente**
si ONOS conserva el host de la VIP del maestro anterior (riesgo CP-8 del
plan de HA). Desde el 2026-12-10 la limpieza es automática: `chain_ha.sh`
(timer de 5 s) borra en ONOS el host del nodo que perdió la VIP si aún la
tiene asociada, y ONOS lo reaprende sin ella en su siguiente ARP. Medido
ese día: VIP en srv3 a los 11 s y de vuelta a los 12 s; en ambos sentidos
un equipo que resuelve el ARP desde cero obtiene la MAC correcta y el
portal responde 200. Un equipo con la MAC vieja en caché tarda hasta
~17 s en la vuelta: los GARP de keepalived van al controlador (ARP es
causa de PACKET_IN) y no llegan a los equipos.

## 7. Failover de maestría: prueba real

Probado el 2026-11-27 con la maestría concentrada en srv2:

1. Se detuvo ONOS en srv2 (`docker stop onos`), dejando Atomix vivo y
   quórum 2/3.
2. En **≈2 s** ONOS reasignó las maestras: sw1 → srv3, sw2/sw3 → srv1,
   sw4/sw5/sw6 → srv3.
3. Se ejecutó `deploy/scripts/reconcile_mastership.py` en los seis
   switches para alinear el rol OpenFlow con la nueva maestría.
4. Con srv2 caído, h1 hizo login académico, recibió regla 200 y alcanzó
   h4; h3 alcanzó el portal. El plano de datos sobrevivió.
5. Se arrancó ONOS en srv2; tras los reinicios y el reconciliador, la
   maestría final quedó en **srv3** (la prueba de caída se hizo cuando el
   maestro era srv2; el mecanismo es el mismo). Se reinstaló el esqueleto
   y se repitió la prueba de portal.

**Límite:** la maestría quedó activo-pasiva en srv3. Repartirla entre
srv1/srv2/srv3 hizo que `proxyarp` dejara de responder en algunos
caminos; por eso no se deja balanceada hasta corregir ese extremo (CP-2
del plan 13). El reconciliador es obligatorio tras cualquier cambio de
maestría: ONOS 2.7 no siempre envía el `role-request` al switch.

## 8. Cadena R4 activo-pasivo

El 2026-11-27 se instaló `deploy/scripts/chain_ha.sh` con un systemd
timer de 5 s en srv2 y srv3. El script arranca `s2-monitor`,
`s2-detection` y `s3-incidents` solo en el nodo que tiene la VIP y los
detiene en el otro.

Prueba:

1. Se detuvo HAProxy en srv2; la VIP pasó a srv3 en ≈10 s y, tras el
   timer, la cadena de srv3 estaba arriba (13 s) con un consumidor por
   cola; la de srv2 quedó detenida.
2. Se arrancó HAProxy en srv2; la VIP volvió en ≈10 s. srv2 arrancó su
   cadena (contenedores en `health: starting`) y, tras retirar la VIP
   duplicada de srv3 con `docker restart keepalived`, srv3 detuvo la
   suya.
3. h1 y h3 volvieron a `200`.

Srv3 tiene el monitor/detección con `I2_URL=http://10.0.0.13:8090` y los
umbrales de campaña; srv2 conserva la cadena activa. La limitación es
que el cambio depende del timer (hasta 5 s) y de que la VIP no quede
duplicada; el `garp_master_refresh` y la limpieza de host de la sección 6
siguen siendo necesarios.

## 9. Pruebas de redundancia del 2026-12-10

Con ping continuo (5–10 paquetes/s) y el slice en su estado de demo:

| Corte | Resultado | Medido |
|---|---|---|
| Enlace del árbol SW2–SW3 (`sw3 ens4`) | el agente del árbol activa SW3–SW5 | 1,7 s; 0,8 s al volver |
| Núcleo SW1–SW4 (`sw1 ens7`) | activa el paralelo `ens8` | 2,1 s; vuelta sin pérdida |
| NIC activa de srv2, lado servidor (`srv2 ens4`) | el bond pasa a `ens5` → SW4 | 0,6 s (antes: 20 s perdidos, sin confianza 60 en SW4; ahora la instala `make skeleton` con `SKELETON_BACKUP_PORTS`) |
| Puerto de SW1 hacia srv2 (`sw1 ens5`) | **sin conmutación**: la NIC virtual no pierde portadora y el bond (`mii-monitor`) no se entera | srv2 aislado mientras dure el corte |
| ONOS no maestro detenido | sin efecto | 0 % de pérdida; login con regla en 1,3 s |
| ONOS maestro detenido | el par toma los 6 switches | ~3 s; 0 % de pérdida; login y ARP desde cero funcionan (el adaptador prueba los pares de `ONOS_URL`) |
| Gestión de SW3 (`ens3`) 20 s | el switch conserva sus flujos y se reconecta | 5–13 s; al renovar ARP sin controlador los equipos pierden conectividad |
| HAProxy de srv2 | VIP a srv3 y vuelta | 11 s / 12 s; limpieza CP-8 automática |

Otro hallazgo: cada GARP periódico de keepalived (`garp_master_refresh 10`)
deja ~1 s sin tráfico hacia la VIP (no hacia las IP reales). Lo pierde la
red del proveedor entre SW1 y srv2: SW1 entrega los paquetes y srv2 no los
recibe. Un `docker stop` de ONOS puede dejar un `java` huérfano que
responde 404 en `:8181` (srv1, 2026-12-10): comprobar con
`ss -ltnp | grep 8181`.
