# Auditoría — Clúster ONOS

**Fecha:** 2026-11-19
**Alcance:** los tres nodos ONOS 2.7.0 y su almacenamiento Atomix 3.1.9
en srv1–srv3 (`192.168.0.11–13`), red de gestión.
**Estado observado:** **degradado**; los tres nodos están `READY`, ninguno
`ACTIVE`, y el almacenamiento responde con timeouts.

---

## 1. Resumen

El clúster **no está funcionando como un clúster de tres nodos**. Los
switches siguen conectados y el mastership está repartido, pero las
operaciones de estado distribuidas fallan:

- `/onos/v1/cluster` devuelve **srv1, srv2 y srv3 en `READY`**, sin un
  nodo `ACTIVE` (no hay líder de clúster publicado).
- `/onos/v1/cluster/partitions` y `/cluster/raft` devuelven **500** con
  `SwimMembershipProtocol.getMember` / `Unknown error`.
- Los logs de los tres ONOS muestran `PrimitiveException$Timeout`,
  `StorageException$Timeout` y `ConsistentMapException$Timeout` sobre
  `DistributedLeadershipStore`, `AtomixClusterStore`,
  `DistributedMeterStore` y `onos-pipeconf-table`, desde las
  **13:29:43 del 2026-11-18**.
- Las vistas locales divergen: `/system` devuelve `sccs=6` en srv1 y
  `sccs=4` en srv2/srv3; `hosts=0` en los tres; `flows=80`; los roles de
  dispositivo se reparten (srv1: sw5/sw6; srv2: sw1/sw2; srv3: sw3/sw4).

La causa inmediata es la **pérdida de líder/quórum del grupo Raft de
Atomix** que ONOS usa como almacén (`system` y `raft`): sin ese almacén,
`AtomixClusterStore` no puede publicar el líder ONOS y los nodos se
quedan en `READY`. La configuración de IDs, direcciones, puertos, NTP y
disco es correcta; la causa raíz (estado Raft obsoleto/corrupto frente a
una pérdida de quórum) no se puede cerrar sin los logs del contenedor
`atomix`, que requieren `sudo docker logs` (no accesible desde la cuenta
`ubuntu`).

## 2. Evidencia

### 2.1 Estado del clúster

```bash
ssh -p 5811 ubuntu@10.20.12.185 \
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

Los `lastUpdate` llevan entre 16 y 20 horas sin avanzar: el estado de
membresía no se publica desde el 2026-11-18 por la tarde.

### 2.2 Particiones y Raft

```bash
for path in /cluster/partitions /cluster/raft; do
  curl -s -o /tmp/x -w "$path %{http_code}\n" \
    -u karaf:karaf "http://127.0.0.1:8181/onos/v1$path"
  cat /tmp/x
done
```

Salida:

```text
/cluster/partitions 500
{"code":500,"message":"io.atomix.cluster.protocol.SwimMembershipProtocol.getMember(SwimMembershipProtocol.java:171)"}
/cluster/raft 500
{"code":500,"message":"io.atomix.cluster.protocol.SwimMembershipProtocol.getMember(SwimMembershipProtocol.java:171)"}
```

La API de particiones no puede resolver un miembro en la vista SWIM de
Atomix. No es un problema del endpoint: es la misma excepción que aparece
en los logs de operación.

### 2.3 Divergencia de estado

```bash
for p in 5811 5812 5813; do
  ssh -p "$p" ubuntu@10.20.12.185 \
    'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/system'
done
```

| Nodo | `nodes` | `devices` | `links` | `hosts` | `sccs` | `flows` |
|---|---:|---:|---:|---:|---:|---:|
| srv1 | 3 | 6 | 20 | 0 | 6 | 80 |
| srv2 | 3 | 6 | 20 | 0 | 4 | 80 |
| srv3 | 3 | 6 | 20 | 0 | 4 | 80 |

Las SCC distintas (`6` frente a `4`) y los `hosts=0` muestran que cada
nodo está sirviendo una vista local, no una vista replicada. Los switches
siguen conectados y el mastership se reparte, pero no hay una decisión
distribuida sana.

### 2.4 Cronología en los logs de ONOS

Los `karaf.log` de los tres nodos (obtenidos de
`/onos/v1/diagnostics`) muestran el inicio de los timeouts:

```text
2026-11-18T13:29:43,855 ERROR OpenFlowControllerImpl
  Uncaught exception on onos-of-event-stats-13
io.atomix.primitive.PrimitiveException$Timeout: null
  at BlockingDistributedCollection.size
  at DistributedGroupStore.getStoredGroups(DistributedGroupStore.java:386)

2026-11-18T13:30:09,162 ERROR LldpLinkProvider
  Exception thrown during link pruning process
org.onosproject.store.service.StorageException$Timeout: null
  at DefaultLeaderElector.getLeadership(DefaultLeaderElector.java:75)
  at DistributedLeadershipStore.getLeadership(...:250)
  at ConsistentDeviceMastershipStore.getRole(...:172)

2026-11-18T13:30:10,873 ERROR OpenFlowControllerImpl
  org.onosproject.store.service.ConsistentMapException$Timeout:
  onos-pipeconf-table
```

Después:

```text
2026-11-18T13:30:12,598  Updated node srv3 state to READY
2026-11-18T13:30:26,252  Updated node atomix-3 state to ACTIVE
2026-11-18T13:31:02,066  Updated node srv2 state to READY
```

`atomix-3` aparece como `ACTIVE` —el grupo de gestión de Atomix tiene un
líder—, pero **ningún nodo ONOS (`srv*`) vuelve a `ACTIVE`**. El plano de
control queda sin líder y el almacén sigue fallando.

### 2.5 Lo que sí está correcto

| Comprobación | Resultado |
|---|---|
| `cluster.json` por nodo | IDs `srv1/2/3`, IPs `192.168.0.11/12/13:9876`, storage `atomix-1/2/3:5679` |
| `atomix.json` por nodo | IDs `atomix-1/2/3`, direcciones `192.168.0.11/12/13:5679`, grupos `system` y `raft` con los tres miembros |
| Puertos 5679 TCP/UDP | abiertos en los tres; conexiones establecidas entre los tres |
| Puertos 9876/8181/6653 | abiertos en los tres |
| `ping` de gestión | 192.168.0.12 y .13 alcanzables desde .11 |
| NTP | `System clock synchronized: yes`, offset <1 ms |
| Disco | 6–10 GB libres en `/`; sin presión |
| Contenedores | `atomix` y `onos` corriendo; uptime de ONOS ≈20 h, Atomix ≈5 días |

Por tanto, **no es un fallo de direcciones, DNS, firewall, reloj ni disco**.
La ruta de gestión y los tres puertos de Atomix funcionan; el problema está
en el estado interno de Raft/membresía.

## 3. Causa raíz

**Inmediata:** el grupo Raft externo de Atomix (`system` y las tres
particiones `raft`) perdió su líder/quórum utilizable a las 13:29 del
2026-11-18. ONOS usa ese almacén para `AtomixClusterStore`,
`DistributedLeadershipStore`, el mastership y las tablas distribuidas. Sin
él:

1. `AtomixClusterStore` no puede publicar el líder del clúster ONOS;
2. `DistributedLeadershipStore.getLeadership` agota el timeout;
3. los nodos ONOS se quedan en `READY` y siguen con estado local;
4. la API de particiones no encuentra un miembro en SWIM
   (`SwimMembershipProtocol.getMember`).

**Raíz probable:** estado Raft/membresía obsoleto en el volumen
`campus-sdn_atomix_data`, o una pérdida de quórum que no se recuperó sola.
El clúster se formó el 2026-11-17 08:22 y los contenedores Atomix llevan
desde entonces; el 2026-11-18 hubo reinicios/recreación de servicios y el
`atomix_data` se conservó. Un cambio de miembros o un estado Raft viejo
puede dejar un grupo sin líder estable, y el `bootstrap` de Atomix no lo
repara porque el volumen ya contiene una configuración anterior.

**Lo que falta para distinguir las dos variantes:** los logs de `atomix`:

```bash
for p in 5811 5812 5813; do
  echo "== $p"
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker logs --since 2026-11-18T13:20:00 --tail 300 atomix'
done
```

Hay que buscar `Transitioning to LEADER`/`FOLLOWER`, `Failed to ...`,
`member`, `term`, `quorum` o excepciones de Raft. Sin ese log, la
conclusión se queda en «pérdida de líder/quórum con estado obsoleto
probable», no en una corrupción demostrada.

## 4. Recuperación

### 4.1 Reinicio limpio de Atomix y ONOS (sin borrar datos)

```bash
# 1. Detener ONOS en los tres (primero el plano de control)
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 'sudo docker stop onos'
done

# 2. Reiniciar Atomix en los tres y esperar a que negocie líderes
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 'sudo docker restart atomix'
done

# 3. Arrancar ONOS en los tres
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 'sudo docker start onos'
done
```

Esperar 60–90 s y comprobar:

```bash
ssh -p 5811 ubuntu@10.20.12.185 \
  'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/cluster'
```

**Criterio:** un `ACTIVE` y dos `READY`; `/cluster/partitions` responde 200;
`/system` con `nodes=3`, `sccs` igual en los tres y los flujos del
esqueleto. Si sigue `READY/READY/READY`, pasar a 4.2.

### 4.2 Reinicio limpio con volumen nuevo (si 4.1 no recupera)

El estado de ONOS es efímero; las reglas instaladas en los switches
sobreviven hasta su timeout y se reinstalan con el esqueleto. **Guardar
antes** los logs y, si se quiere conservar evidencia, una copia del
volumen. Después:

```bash
# 1. ONOS y Atomix detenidos en los tres
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 'sudo docker stop onos atomix'
done

# 2. Identificar el volumen (proyecto campus-sdn)
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker volume ls | grep atomix'
done

# 3. Borrar el volumen SOLO en el reinicio limpio (no hay datos de usuario)
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo docker volume rm campus-sdn_atomix_data'
done

# 4. Arrancar Atomix y esperar líderes
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'cd /opt/campus-sdn/deploy/compose && sudo docker compose -p campus-sdn \
     -f srv1-platform.yml up -d atomix'   # srv2/srv3: srv2-platform.yml / srv3-platform.yml
done

# 5. Arrancar ONOS
for p in 5811 5812 5813; do
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'cd /opt/campus-sdn/deploy/compose && sudo docker compose -p campus-sdn \
     -f srv1-platform.yml up -d onos'     # srv2/srv3: srv2/srv3-platform.yml
done
```

El nombre exacto del volumen se confirma en el paso 2; si el proyecto se
desplegó con otro nombre, se usa el que devuelva `docker volume ls`.

### 4.3 Reinstalar el estado del plano de datos

Con el clúster sano, desde la laptop:

```bash
cd campus-sdn
make skeleton
```

Verificar 6 dispositivos, 20 enlaces, 8 hosts (puede tardar en
reaprenderlos) y 60 flujos del esqueleto. `hosts=0` antes del esqueleto es
aging de hosts, no un fallo de Raft.

### 4.4 Si el reinicio limpio no recupera

1. Revisar los logs de `atomix` (§3) y la versión exacta:
   `docker inspect atomix --format '{{.Config.Image}}'`.
2. Confirmar que los tres `atomix.json` tienen el mismo `clusterId`,
   miembros y direcciones; que los IDs de `cluster.json` sean los mismos
   (`atomix-1/2/3`).
3. Probar con una versión parcheada de ONOS 2.7 o una versión de Atomix
   compatible con la imagen; la combinación 2.7.0/3.1.9 es la del lock y
   no debe cambiarse sin actualizar el lock y las pruebas.
4. Si el problema se repite tras un reinicio limpio, abrir una incidencia
   con los logs de los tres Atomix y la salida de
   `/onos/v1/cluster/partitions`.

## 5. Prevención

- **No reutilizar `atomix_data`** cuando cambie la membresía o se recree el
  clúster; el volumen pertenece a una generación del clúster.
- Añadir un objetivo `make onos-cluster-reset` o una variable de Ansible
  que haga el reinicio limpio de §4.2 de forma explícita y auditada.
- Monitorizar `/onos/v1/cluster` y `/cluster/partitions`: si no hay un
  `ACTIVE` o la API de particiones devuelve 500, alertar antes de seguir
  con el plano de datos.
- Mantener el orden de parada: ONOS primero, Atomix después; al arrancar,
  Atomix primero, ONOS después.
- No confundir los síntomas: `hosts=0` es aging; `sccs` distinto y
  `flows` distinto son consecuencia de la falta de estado replicado; la
  causa es el almacén, no el descubrimiento.

## 6. Conclusión

El clúster **no está sano**: no hay líder ONOS y el almacén Atomix no
responde, aunque la configuración, la red de gestión, el reloj y el disco
sean correctos. La recuperación segura es el reinicio ordenado de §4.1 y,
si no basta, el reinicio limpio con volumen nuevo de §4.2; después se
reinstala el esqueleto y se vuelve a validar. La evidencia que falta para
distinguir «estado Raft obsoleto» de «pérdida de quórum transitoria» son
los logs de Atomix, que requieren `sudo` en los tres servidores.
