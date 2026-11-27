# Auditoría — Clúster ONOS

**Incidente:** 2026-11-18 13:29 UTC
**Recuperación:** 2026-11-19 06:34 UTC
**Alcance:** los tres nodos ONOS 2.7.0 y su almacenamiento Atomix 3.1.9
en srv1–srv3 (`192.168.0.11–13`), red de gestión.
**Estado actual:** **sano**; srv1 `ACTIVE`, srv2 y srv3 `READY`, con
mastership repartido y el esqueleto reinstalado.

---

## 1. Resumen

El 2026-11-18 a las 13:29 UTC se perdió la conectividad entre los nodos
de la red de gestión. Atomix registró `java.net.ConnectException` en los
seguidores de Raft y el líder de una partición anotó
`Suspected network partition. Stepping down`. La membresía SWIM que
comparten los nodos ONOS y los contenedores Atomix quedó obsoleta: los
tres nodos ONOS pasaron a `READY` y ninguno volvió a `ACTIVE`.

Un reinicio ordenado de ONOS y Atomix no fue suficiente. Al arrancar
Atomix con el volumen `campus-sdn_atomix_data` existente, el grupo
`system` intentó reproducir el estado de la primitiva
`onos-leadership-elections` y falló con:

```text
java.lang.IllegalArgumentException:
  Class is not registered: io.atomix.core.election.Leadership
```

Ese fallo bloqueó el arranque de ONOS. La recuperación real fue
respaldar el volumen, recrearlo vacío, arrancar Atomix, arrancar ONOS,
reequilibrar el mastership y reinstalar el esqueleto BASE.

La ruta `/onos/v1/cluster/partitions`, que la primera lectura de esta
auditoría usó como síntoma, **no es un endpoint de salud**: coincide con
`/cluster/{id}` y trata `partitions` como un nodo inexistente, lo que
produce un `NullPointerException` en Atomix. La comprobación correcta es
`/onos/v1/cluster` para el estado de los nodos y `/onos/v1/system` para
la vista replicada. El detalle está en §4.

## 2. Evidencia del incidente

### 2.1 Estado del clúster antes de la recuperación

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/cluster'
```

Salida (2026-11-19 06:00 UTC):

```json
{"nodes":[
 {"id":"srv3","ip":"192.168.0.13","tcpPort":9876,"status":"READY",
  "lastUpdate":"1795008612599","humanReadableLastUpdate":"16h26m ago"},
 {"id":"srv1","ip":"192.168.0.11","tcpPort":9876,"status":"READY",
  "lastUpdate":"1794993501526","humanReadableLastUpdate":"20h38m ago"},
 {"id":"srv2","ip":"192.168.0.12","tcpPort":9876,"status":"READY",
  "lastUpdate":"1795008662068","humanReadableLastUpdate":"16h25m ago"}]}
```

Los `lastUpdate` llevaban entre 16 y 20 horas sin avanzar: la membresía
no se publicaba desde la tarde del 2026-11-18.

### 2.2 Divergencia de estado

```bash
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/system'
done
```

| Nodo | `nodes` | `devices` | `links` | `hosts` | `sccs` | `flows` |
|---|---:|---:|---:|---:|---:|---:|
| srv1 | 3 | 6 | 20 | 0 | 6 | 80 |
| srv2 | 3 | 6 | 20 | 0 | 4 | 80 |
| srv3 | 3 | 6 | 20 | 0 | 4 | 80 |

Las SCC distintas (`6` frente a `4`) y los `hosts=0` mostraban que cada
nodo servía una vista local, no una vista replicada. Los switches
seguían conectados y el mastership se repartía, pero no había una
decisión distribuida sana.

### 2.3 Cronología en los logs de Atomix

```bash
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker logs --since 2026-11-18T13:20:00 atomix 2>&1 | tail -n 400'
done
```

Los tres nodos muestran timeouts de sondeo desde las 13:29:36 y, a
continuación, el fallo de red:

```text
13:29:36.746 WARN  FollowerRole - RaftServer{system-partition-1}
  java.util.concurrent.TimeoutException: Request type
  system-partition-1-poll timed out in 5000 milliseconds

13:30:00.134 WARN  FollowerRole - RaftServer{raft-partition-3}
  java.net.ConnectException

13:30:01.380 WARN  LeaderAppender - RaftServer{raft-partition-2}
  Suspected network partition. Stepping down
```

Después de la pérdida, las particiones volvieron a elegir líderes
(`Found leader atomix-1/2/3`), pero el cliente Atomix de ONOS no
reconstruyó su vista de membresía.

### 2.4 Logs de ONOS

Los `karaf.log` de los tres nodos muestran el mismo patrón desde las
13:29:43:

```text
2026-11-18T13:29:43,855 ERROR OpenFlowControllerImpl
io.atomix.primitive.PrimitiveException$Timeout
  at BlockingDistributedCollection.size
  at DistributedGroupStore.getStoredGroups

2026-11-18T13:30:09,162 ERROR LldpLinkProvider
org.onosproject.store.service.StorageException$Timeout
  at DefaultLeaderElector.getLeadership
  at DistributedLeadershipStore.getLeadership

2026-11-18T13:30:10,873 ERROR OpenFlowControllerImpl
org.onosproject.store.service.ConsistentMapException$Timeout:
  onos-pipeconf-table
```

Los timeouts son consecuencia de la pérdida de la vista de membresía,
no la causa.

### 2.5 Lo que ya era correcto

| Comprobación | Resultado |
|---|---|
| `cluster.json` por nodo | IDs `srv1/2/3`, IPs `192.168.0.11/12/13:9876`, storage `atomix-1/2/3:5679` |
| `atomix.json` por nodo | IDs `atomix-1/2/3`, direcciones `192.168.0.11/12/13:5679`, grupos `system` y `raft` con los tres miembros |
| Puertos 5679 TCP/UDP | abiertos en los tres; conexiones establecidas entre los tres |
| Puertos 9876/8181/6653 | abiertos en los tres |
| `ping` de gestión | 192.168.0.12 y .13 alcanzables desde .11 |
| NTP | `System clock synchronized: yes`, offset <1 ms |
| Disco | 6–10 GB libres en `/`; sin presión |
| Contenedores | `atomix` y `onos` corriendo antes del incidente |

El fallo no fue de direcciones, DNS, firewall, reloj ni disco.

## 3. Causa raíz

1. **Pérdida de conectividad** entre los nodos de gestión el
   2026-11-18 a las 13:29 UTC. Atomix Raft registró
   `ConnectException` y una partición sospechosa; el líder del grupo
   `raft` se retiró.
2. **Membresía SWIM obsoleta.** ONOS y sus contenedores Atomix comparten
   una vista de membresía. Tras la pérdida, el cliente de ONOS conservó
   una vista sin alguno de los miembros y los nodos ONOS quedaron en
   `READY`; `AtomixClusterStore.getNode` no encontraba el miembro
   solicitado.
3. **Estado persistido no reproducible.** Un reinicio ordenado de ONOS y
   Atomix no recuperó el clúster. Al arrancar Atomix con el volumen
   `campus-sdn_atomix_data`, el grupo `system` intentó reproducir la
   primitiva `onos-leadership-elections` y falló con
   `Class is not registered: io.atomix.core.election.Leadership`. Sin
   esa primitiva, ONOS se quedó bloqueado en el arranque y el clúster
   no podía publicar un líder.

El volumen de Atomix pertenece a una generación del clúster. El estado
de ONOS es efímero: las reglas instaladas en los switches sobreviven
hasta su timeout y se reinstalan con el esqueleto. Por eso la
recuperación correcta es recrear el volumen, no intentar reparar su
contenido.

## 4. Recuperación

### 4.1 Preparación y respaldo

Se detuvieron ONOS y Atomix en los tres servidores y se copió el
volumen a un directorio de respaldo antes de borrarlo:

```bash
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo mkdir -p /opt/campus-sdn/atomix-data-backup-20261119 &&
     sudo cp -a /var/lib/docker/volumes/campus-sdn_atomix_data/_data/. \
       /opt/campus-sdn/atomix-data-backup-20261119/'
done
```

El respaldo ocupa unos 66 MB por servidor. No contiene datos de usuario;
se conserva para comparar el estado anterior y permite volver atrás.

### 4.2 Recreación del volumen

```bash
# 1. Parar ONOS y Atomix (ONOS primero)
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker stop -t 30 onos; sudo docker stop -t 30 atomix'
done

# 2. Eliminar el contenedor y el volumen de Atomix
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker rm -f atomix; sudo docker volume rm campus-sdn_atomix_data'
done

# 3. Recrear Atomix con el volumen vacío (el archivo compose depende del VM)
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'cd /opt/campus-sdn/deploy/compose &&
   sudo docker compose -p campus-sdn -f srv1-platform.yml up -d atomix'
ssh -t -p 5812 ubuntu@10.20.12.185 \
  'cd /opt/campus-sdn/deploy/compose &&
   sudo docker compose -p campus-sdn -f srv2-platform.yml up -d atomix'
ssh -t -p 5813 ubuntu@10.20.12.185 \
  'cd /opt/campus-sdn/deploy/compose &&
   sudo docker compose -p campus-sdn -f srv3-platform.yml up -d atomix'
```

Antes de arrancar ONOS se comprueba que Atomix elige líderes y que no
repite el error de serialización:

```bash
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker logs --since 2026-11-19T06:34:00 atomix 2>&1 |
     grep -E "Found leader|Class is not registered"'
done
```

Criterio: aparecen `Found leader` para `system` y `raft`; no aparece
`Class is not registered`.

### 4.3 Arranque de ONOS

```bash
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 'sudo docker start onos'
done
```

ONOS tarda uno o dos minutos en levantar la API REST. El criterio es un
nodo `ACTIVE` y dos `READY`:

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'sudo docker exec onos curl -s -u karaf:karaf \
   http://127.0.0.1:8181/onos/v1/cluster'
```

### 4.4 Reequilibrio del mastership

Tras el arranque, todos los switches pueden quedar asignados a un solo
nodo. `MastershipAdminService.balanceRoles()` se invoca con el `GET` de
`/onos/v1/mastership`:

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'sudo docker exec onos curl -s -o /dev/null -w "%{http_code}\n" \
   -u karaf:karaf http://127.0.0.1:8181/onos/v1/mastership'
```

Comprobación por dispositivo:

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'for n in 1 2 3 4 5 6; do
     sudo docker exec onos curl -s -u karaf:karaf \
       http://127.0.0.1:8181/onos/v1/mastership/of:000000000000000$n/master
     echo
   done'
```

Resultado obtenido: srv2 masters sw1/sw2, srv1 masters sw3/sw4 y srv3
masters sw5/sw6.

### 4.5 Reinstalación del esqueleto

Con el clúster sano y los switches conectados:

```bash
cd campus-sdn
make skeleton
```

El instalador añade las entradas de portal, denegación a gestión, DHCP,
DNS y confianza. Si avisa de que un servidor aún no está aprendido, se
genera tráfico ARP desde ese servidor y se repite. Después se comprueba
que el portal responde desde un host del plano de datos:

```bash
ssh -t -p 5801 ubuntu@10.20.12.185 \
  'curl -s -o /dev/null -w "%{http_code}\n" http://10.0.0.10:8080/'
```

## 5. Verificación posterior

### 5.1 Clúster y vista replicada

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'sudo docker exec onos curl -s -u karaf:karaf \
   http://127.0.0.1:8181/onos/v1/cluster'
ssh -t -p 5811 ubuntu@10.20.12.185 \
  'sudo docker exec onos curl -s -u karaf:karaf \
   http://127.0.0.1:8181/onos/v1/system'
```

Resultado a las 06:36 UTC:

```json
{"nodes":[
 {"id":"srv3","ip":"192.168.0.13","tcpPort":9876,"status":"READY"},
 {"id":"srv1","ip":"192.168.0.11","tcpPort":9876,"status":"ACTIVE"},
 {"id":"srv2","ip":"192.168.0.12","tcpPort":9876,"status":"READY"}]}
```

```json
{"node":"192.168.0.11","version":"2.7.0","clusterId":"onos",
 "nodes":3,"devices":6,"links":20,"hosts":6,"sccs":6,"flows":78}
```

Los tres nodos devuelven el mismo `nodes`, `devices`, `links`, `hosts`,
`sccs` y `flows`: la vista está replicada.

### 5.2 Membresía de Atomix

El contenedor Atomix de esta imagen expone su API de desarrollo en el
puerto 5678:

```bash
curl -s http://127.0.0.1:5678/v1/cluster/nodes
```

Devuelve los seis miembros: `atomix-1/2/3` (puerto 5679) y `srv1/2/3`
(puerto 9876). Esta es la comprobación directa de la membresía; no se
usa `/cluster/partitions`.

### 5.3 Aplicaciones y plano de datos

- `drivers`, `openflow`, `openflow-base`, `hostprovider`,
  `lldpprovider`, `proxyarp`, `gui` y `gui2` están `ACTIVE`.
- El mastership queda repartido: dos switches por nodo.
- El agente `campus-sdn-tree` está activo en sw1–sw6 y los tres
  controladores figuran conectados en `ovs-vsctl show`.
- `h1` alcanza el portal en `10.0.0.10:8080` (HTTP 200) y el VIP
  responde a `ping`.

El tráfico host a host sin sesión sigue bloqueado por diseño: las
entradas de sesión las instala el adaptador al abrir sesión (prioridad
200) y el esqueleto no abre un reenvío general.

## 6. Prevención

- **No reiniciar Atomix con estado persistido de una generación
  anterior.** Si hay que reconstruir la membresía, se recrea el volumen
  y se reinstala el esqueleto; el estado de ONOS es efímero.
- **Guardar el volumen antes de borrarlo** (§4.1). El respaldo permite
  comparar y volver atrás.
- **No usar `/onos/v1/cluster/partitions` como salud.** Es una ruta no
  documentada que colisiona con `/cluster/{id}`. La salud se lee en
  `/onos/v1/cluster` (un `ACTIVE` y dos `READY`), `/onos/v1/system`
  (`nodes=3`, `sccs` iguales, dispositivos y enlaces estables) y
  `/v1/cluster/nodes` de Atomix (seis miembros).
- **Monitorizar el mastership por nodo** con
  `/onos/v1/mastership/{deviceId}/master`; un solo nodo con todos los
  switches no es un clúster sano, aunque el estado sea `ACTIVE`.
- **Orden de parada:** ONOS primero, Atomix después. **Orden de
  arranque:** Atomix primero, ONOS después.
- **Vigilar los logs de Atomix** por `Class is not registered`,
  `ConnectException` y `Suspected network partition`; y los de ONOS por
  `PrimitiveException$Timeout`, `StorageException$Timeout` y
  `ConsistentMapException$Timeout`.
- **No confundir síntomas:** `hosts=0` es aging; `sccs` distinto y
  `flows` distinto son consecuencia de la falta de estado replicado; la
  causa es la membresía y el almacén, no el descubrimiento.

## 7. Conclusión

El incidente del 2026-11-18 fue una pérdida de conectividad que dejó
obsoleta la membresía SWIM y, tras el reinicio, un volumen de Atomix
cuyo estado no podía reproducirse. El clúster se recuperó el
2026-11-19 con el volumen recreado, el mastership reequilibrado y el
esqueleto reinstalado. El estado actual es sano: srv1 `ACTIVE`, srv2 y
srv3 `READY`, seis dispositivos, veinte enlaces y la vista replicada en
los tres nodos.
