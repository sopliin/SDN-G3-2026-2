# Verificación del plano de control

**Proyecto:** Solución de seguridad para una red de campus académico
**Fase:** Implementación — Despliegue
**Estado:** Vivo — se actualiza cuando el despliegue cambia

---

Cómo se verifica que el plano de control está completo y sano: el clúster ONOS sobre su almacenamiento Atomix, las aplicaciones activas y los seis switches gobernados. **No depende de la red de datos**: todo se comprueba por la red de gestión. El despliegue previo está en [`01-despliegue-del-slice.md`](01-despliegue-del-slice.md); la explicación de por qué cada pieza es como es, en [`04-alta-disponibilidad.md`](../04-alta-disponibilidad.md).

**Acceso.** La laptop entra por el gateway `10.20.12.185`: srv1–srv3 por los puertos 5811–5813, sw1–sw6 por 5821–5826, h1–h4 por 5801–5804, el gateway por 22. Las órdenes de root usan `sudo` (la contraseña viaja por `ANSIBLE_BECOME_PASS` en Ansible).

## 1. Salud general

```bash
cd campus-sdn && ANSIBLE_BECOME_PASS=<clave> make status
```

**Cierra cuando:** rc=0, los 21 servicios propios en verde (1 en SRV-1, 10 en SRV-2, 10 en SRV-3) y ONOS declara 6 dispositivos.

## 2. El clúster ONOS

```bash
ssh -p 5811 ubuntu@10.20.12.185 'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/cluster'
```

**Esperado:** tres nodos — `srv1`, `srv2`, `srv3` en el puerto 9876 — con **un `ACTIVE` y dos `READY`** (quórum 2/3), y `lastUpdate` reciente. Sin quórum: revisar que `cluster.json` tenga `node` (el local) y `storage` (atomix-1/2/3 en el 5679) y que los tres Atomix estén vivos (sección 3).

**Si los tres están `READY`** (sin `ACTIVE`), revisar la vista replicada y
la membresía de Atomix:

```bash
for p in 5811 5812 5813; do
  ssh -p "$p" ubuntu@10.20.12.185 \
    'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/system'
done
ssh -p 5811 ubuntu@10.20.12.185 \
  'curl -s http://127.0.0.1:5678/v1/cluster/nodes'
```

**No usar `/onos/v1/cluster/partitions` como salud**: esa ruta coincide
con `/cluster/{id}` y trata `partitions` como un nodo inexistente, lo que
devuelve 500 con `SwimMembershipProtocol.getMember` aunque el clúster
esté sano. Un `ConnectException` o `Suspected network partition` en los
logs de Atomix, junto con una membresía SWIM incompleta, es el incidente
del 2026-11-18. El procedimiento probado (respaldar y recrear
`atomix_data`, arrancar Atomix y después ONOS, reequilibrar mastership e
instalar el esqueleto) está en
[`06-auditoria-cluster-onos.md`](../06-auditoria-cluster-onos.md). No se
sigue con el plano de datos hasta recuperar un `ACTIVE`.

**Aplicaciones activas** (el LLD exige descubrimiento y ARP, y prohíbe el reenvío reactivo):

```bash
ssh -p 5811 ubuntu@10.20.12.185 'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/applications'
```

**Esperado:** `drivers`, `openflow`, `hostprovider`, `lldpprovider` y `proxyarp` en `ACTIVE`; **`fwd` fuera** (instalaría flujos que chocan con la escalera; el rol la desactiva en cada despliegue). Si aparece `fwd`, desactivarla: `curl -u karaf:karaf -X DELETE http://127.0.0.1:8181/onos/v1/applications/org.onosproject.fwd/active` (en los tres nodos).

**La interfaz gráfica.** El clúster sirve la consola web en el 8181 de cada nodo. Desde la laptop, con un túnel:

```bash
ssh -N -L 8181:192.168.0.11:8181 -p 5811 ubuntu@10.20.12.185
```

y en el navegador `http://localhost:8181/onos/ui/` (credenciales del piloto: `karaf`/`karaf`). La vista de topología dibuja los seis switches, los enlaces y los ocho hosts. Cualquiera de los tres servidores sirve (5811–5813); el túnel se cierra con `Ctrl-C` en esa terminal. Si el 8181 local está ocupado, comprueba si ya hay un túnel con `ss -ltnp | grep 8181` (en ese caso basta con abrir el navegador, o cerrarlo con `kill <pid>`), o usa `-L 8182:192.168.0.11:8181` y `http://localhost:8182/onos/ui/`.

La consola necesita las apps `org.onosproject.gui` y `org.onosproject.gui2` activas; el rol `onos` y el Compose ya las incluyen. Si `/onos/ui/` responde 404, actívalas y espera unos segundos:

```bash
for app in org.onosproject.gui org.onosproject.gui2; do
  ssh -p 5811 ubuntu@10.20.12.185 \
    "curl -s -u karaf:karaf -X POST http://127.0.0.1:8181/onos/v1/applications/$app/active"
done
```

## 3. El almacenamiento Atomix

```bash
ssh -t -p 5811 ubuntu@10.20.12.185 'sudo docker ps | grep atomix'     # y 5812, 5813
ssh -t -p 5811 ubuntu@10.20.12.185 'sudo docker logs atomix 2>&1 | tail -5'
```

**Esperado:** un contenedor `atomix` por servidor y, en los logs, `Transitioning to LEADER`/`FOLLOWER` de las particiones Raft (`system` y `raft`): los tres nodos negocian líderes entre sí. La caída de un Atomix deja el grupo con 2 de 3 y se reincorpora solo al volver. Si los logs muestran `Failed to locate management group`, `java.net.ConnectException`, `Suspected network partition` o `Class is not registered: io.atomix.core.election.Leadership`, el volumen `atomix_data` puede tener estado de una generación anterior. La recuperación probada está en [`06`](../06-auditoria-cluster-onos.md): respaldar y recrear el volumen, arrancar Atomix, arrancar ONOS, reequilibrar el mastership e instalar el esqueleto.

## 4. Los switches gobernados

En cada switch (puertos 5821–5826):

```bash
ssh -t -p 5821 ubuntu@10.20.12.185 'sudo ovs-vsctl show'
```

**Esperado:** el bridge `br0` con `fail_mode: secure`, los tres controladores (`tcp:192.168.0.11:6653`, `.12`, `.13`), los puertos de datos con trunks 10/20/30 —salvo los cinco enlaces redundantes, en `tag=99`/`trunks=99` (los mantiene el agente `campus-sdn-tree`; operación y prueba de failover en [`08-redundancia-del-plano-de-datos.md`](08-redundancia-del-plano-de-datos.md))— y `OpenFlow13`. En ONOS, los seis dispositivos `of:0000000000000001…0006` con `available: true`:

```bash
ssh -p 5811 ubuntu@10.20.12.185 'curl -s -u karaf:karaf http://127.0.0.1:8181/onos/v1/devices'
```

**Los enlaces entre switches (LLDP/BDDP) y las ubicaciones de hosts (ARP) están descubiertos** (2026-11-13): `GET /onos/v1/links` devuelve 20 enlaces dirigidos — los 10 físicos del plan: las sondas de descubrimiento viajan también por los puertos de la VLAN 99, así que el descubrimiento no depende de la VLAN de datos — y `/onos/v1/hosts` ubica los ocho equipos finales. El mapa completo está en [`pruebas/00-inventario-del-slice-actual.md`](../pruebas/00-inventario-del-slice-actual.md) §6. Los puertos de datos de los switches los levanta el rol y los mantiene la unidad `campus-sdn-ports` tras cada arranque; el árbol de la VLAN de datos lo mantiene `campus-sdn-tree`.

## 5. Failover del control (sin tocar el plano de datos)

1. Tumbar un nodo: `ssh -t -p 5813 ubuntu@10.20.12.185 'sudo docker stop onos'` (SRV-3).
2. El clúster conserva el quórum: `/onos/v1/cluster` muestra SRV-3 ausente y los otros dos operativos; los switches siguen conectados (su conexión OpenFlow salta al nodo maestro que queda).
3. Levantarlo: `ssh -t -p 5813 ubuntu@10.20.12.185 'sudo docker start onos'` — se reincorpora solo (Raft) y vuelve a `ACTIVE`/`READY`.

**Cierra cuando:** el quórum se conserva con 2 nodos y el tercero se reincorpora sin intervención.

## 6. Hallazgos esperados (verificados en el slice)

- **ONOS purga los flujos que no instaló él**: toda entrada entra por su API REST (así trabaja el esqueleto y el adaptador); una entrada por `ovs-ofctl` vive segundos.
- **El retiro exacto es por selectores**, no por cookie (ONOS sustituye la cookie por la de su `appId`).
- **Capacidades medidas** (sonda `--probe` del 2026-11-13, en `implementation/inventario/new/`): meters, groups, espejo, colas y VLAN trunk = sí; sFlow/NetFlow y cookie_timeout = no.

## 6. Sincronizar el rol OpenFlow tras un cambio de maestría

En ONOS 2.7 de este slice, cambiar la maestría por REST (`PUT
/onos/v1/mastership`) actualiza el almacén del clúster pero **no siempre
envía el `role-request` al switch**. El switch conserva como `master` al
controlador anterior; el nuevo recibe `other` y sus `packet-out` se
descartan (ARP/proxyarp deja de responder).

El reconciliador `deploy/scripts/reconcile_mastership.py` consulta
`/onos/v1/mastership/<dpid>/master` y ajusta los tres controladores del
switch local:

```bash
for p in 5021 5022 5023 5024 5025 5026; do
  scp -P "$p" deploy/scripts/reconcile_mastership.py \
    ubuntu@10.20.12.185:/tmp/
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo python3 /tmp/reconcile_mastership.py'
done
```

Comprobación:

```bash
ssh -t -p 5023 ubuntu@10.20.12.185 \
  'sudo ovs-vsctl --columns=target,role --format=csv list controller'
# El controlador del nodo maestro debe tener role=master; los otros other.
```

Después de cualquier cambio de maestría o failover hay que ejecutarlo en
los switches afectados y probar ARP/portal. Es un parche operativo: la
solución definitiva es que ONOS envíe el rol o un temporizador que
reconcilie; queda anotado en el plan de HA.
