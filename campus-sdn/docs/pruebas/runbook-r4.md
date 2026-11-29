# R4 — runbook operativo de pruebas

> **Cómo leerlo:** cada bloque de comandos lleva una línea **DÓNDE** inmediatamente antes. Esa línea dice en qué terminal o equipo se ejecuta. Si un bloque no la lleva, no lo ejecutes: es una omisión del documento.

**Colores:** 🟦 T1 · SW3 · 🟩 T2 · h4 · 🟥 T3 · h1 · 🟨 T4 · h2 · 🟪 T5 · h3 · ⬛ T6 · gateway · 🟧 T7 · srv2 · 💻 laptop.

## 0. Datos fijos

| Elemento | Valor |
|---|---|
| VIP / Portal | `10.0.0.10:8080` |
| srv2 / srv3 | `10.0.0.12` / `10.0.0.13` |
| h1 / h2 / h3 / h4 | `10.0.0.101` / `.102` / `.103` / `.104` |
| h1 / h2 | `USR-0003/user_0003` / `USR-0004/user_0004` |
| Operador | `ADM-BENCH` (o `ADM-LAB` si usas el `bench/slice.env` local) |
| Monitor / Detección / Incidentes | `10.0.0.12:8003` / `:8004` / `:8005` |
| Políticas / Auditoría / Consola | `10.0.0.12:8006` / `:8007` / `:8008` |
| Auditoría srv3 | `10.0.0.13:8007` |
| Adaptador I2 | `10.0.0.12:8090` |
| ONOS REST | `192.168.0.12:8181` (`karaf/karaf`) |

## 1. Abrir terminales

> 💻 **DÓNDE — laptop:** abre una sesión por terminal.

```bash
# T1 · SW3
ssh -t -p 5023 ubuntu@10.20.12.185

# T2 · h4 (servidor web)
ssh -t -p 5004 ubuntu@10.20.12.185

# T3 · h1 (atacante)
ssh -t -p 5001 ubuntu@10.20.12.185

# T4 · h2 (legítimo)
ssh -t -p 5002 ubuntu@10.20.12.185

# T5 · h3 (operador)
ssh -t -p 5003 ubuntu@10.20.12.185

# T6 · gateway
ssh -t ubuntu@10.20.12.185

# T7 · srv2 (configuración)
ssh -t -p 5012 ubuntu@10.20.12.185

# Opcional: ONOS UI
ssh -N -L 8181:192.168.0.12:8181 ubuntu@10.20.12.185
```

## 2. Precheck

### 2.1 Gateway: switches, maestría y sondeo

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# 6 switches disponibles
curl -s -u karaf:karaf \
  http://192.168.0.12:8181/onos/v1/devices \
  | grep -o '"available":true' | wc -l

# Maestro de cada switch: se espera srv3 en los 6
for n in 1 2 3 4 5 6; do
  printf "of:%016d " "$n"
  curl -s -u karaf:karaf \
    "http://192.168.0.12:8181/onos/v1/mastership/of:000000000000000$n/master"
  echo
done

# Alternativa: switches de srv3
curl -s -u karaf:karaf \
  http://192.168.0.12:8181/onos/v1/mastership/srv3/device

# Sondeo OpenFlow: debe ser 1
curl -s -u karaf:karaf \
  http://192.168.0.12:8181/onos/v1/configuration/org.onosproject.provider.of.flow.impl.OpenFlowRuleProvider
```

### 2.2 Switches: rol OVS y tablas limpias

> 💻 **DÓNDE — laptop:** primer bloque; el segundo va en T1.

```bash
# Desde la laptop: rol local de OVS en cada switch
for p in 5021 5022 5023 5024 5025 5026; do
  echo "== $p =="
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo ovs-vsctl --columns=target,role list controller'
done
```

> 🟦 **DÓNDE — T1 · SW3:**

```bash
# En SW3: 0 reglas 200/1000 y 0 meters
sudo ovs-ofctl -O OpenFlow13 dump-flows br0 | grep -cE 'priority=(200|1000)'
sudo ovs-ofctl -O OpenFlow13 dump-meters br0
```

### 2.3 Descubrimiento ARP

> 🟥🟨🟩 **DÓNDE — h1, h2 y h4:** ejecuta el bloque en cada host.

```bash
# En h1, h2 y h4
sudo arping -c 2 -w 3 -I ens4 10.0.0.1
sudo arping -c 2 -w 3 -I ens4 10.0.0.104
sudo arping -c 2 -w 3 -I ens4 10.0.0.10
```

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# En el gateway (ens5)
sudo arping -c 2 -w 3 -I ens5 10.0.0.104
```

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# En el gateway: hosts aprendidos
curl -s -u karaf:karaf \
  http://192.168.0.12:8181/onos/v1/hosts \
  | python3 -m json.tool | grep -E '"mac"|"elementId"|"port"'
```

### 2.4 T7: configuración activa

> 🟧 **DÓNDE — T7 · srv2:**

```bash
sudo docker inspect \
  -f '{{.Name}}{{range .Config.Env}}{{println}}  {{.}}{{end}}' \
  s2-monitor s2-detection s3-policies \
  | grep -E '^/|MONITOR_TARGETS|SAMPLE_INTERVAL|DETECTION_|RATE_LIMIT|MITIGATION_TTL|I2_URL'
# Esperado: SAMPLE_INTERVAL_S=2, DETECTION_MIN_PPS=30000,
# MITIGATION_TTL_S=60, RATE_LIMIT_PPS=1000
```

### 2.5 T5: token de operador

> 🟪 **DÓNDE — T5 · h3:**

```bash
OP=ADM-BENCH          # cambia a ADM-LAB si usas el operador temporal
read -r -p "Clave de $OP: " -s PW; echo
B='{"population":"operations","username":"'"$OP"'","password":"'"$PW"'"'
curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' -d "$B}"; echo
read -r -p "Código TOTP: " T
curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' -d "$B,\"totp\":\"$T\"}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["profile_or_role"]); print("TOKEN:", d["session"])'
unset PW
# El token vence a los 900 s de inactividad; si T6 da 401, repetir este bloque.
```

Si no se tiene el secreto en una app:

> 🟪 **DÓNDE — T5 · h3:**

```bash
read -r -s -p "Secreto TOTP: " S; echo
S="$S" python3 -c 'import os,base64,hmac,hashlib,struct,time; s=os.environ["S"]; k=base64.b32decode(s.upper()+"="*(-len(s)%8)); h=hmac.new(k,struct.pack(">Q",int(time.time()//30)),hashlib.sha1).digest(); o=h[-1]&15; print(str((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000).zfill(6))'
unset S
```

### 2.6 T6: cargar token y verificar APIs

> ⬛ **DÓNDE — T6 · gateway:**

```bash
ADM='<pegar el TOKEN de T5>'

# Línea base
curl -s -H "X-Session: $ADM" \
  http://10.0.0.12:8004/baselines | python3 -m json.tool

# Incidentes: al inicio debe haber 0
curl -s -H "X-Session: $ADM" \
  http://10.0.0.12:8005/incidents | python3 -m json.tool

# Sin sesión: 401
curl -s -o /dev/null -w 'incidentes sin sesión: %{http_code}\n' \
  http://10.0.0.12:8005/incidents
```

### 2.7 T2: servidor web de h4

> 🟩 **DÓNDE — T2 · h4:**

```bash
mkdir -p /tmp/notas && cd /tmp/notas
head -c 2000000 /dev/urandom > notas-2026-2.pdf
python3 -m http.server 8000 >/tmp/web.log 2>&1 &
ss -ltn | grep :8000
```

Contador de paquetes:

> 🟩 **DÓNDE — T2 · h4:**

```bash
p=$(cat /sys/class/net/ens4/statistics/rx_packets)
while sleep 1; do
  c=$(cat /sys/class/net/ens4/statistics/rx_packets)
  echo "$(date -u +%T)  $((c-p)) pps recibidos por h4"
  p=$c
done
```

### 2.8 T1: flujos y meters en vivo

> 🟦 **DÓNDE — T1 · SW3:**

```bash
sudo watch -n1 \
  'ovs-ofctl -O OpenFlow13 dump-flows br0 | grep -E "priority=(200|1000)" | sed -E "s/cookie=[^,]*, //"'
```

En otra pestaña de T1:

> 🟦 **DÓNDE — T1 · SW3:**

```bash
sudo ovs-ofctl -O OpenFlow13 dump-meters br0
sudo ovs-ofctl -O OpenFlow13 meter-stats br0
```

### 2.9 T3 y T4: sesiones de usuario

> 🟥 **DÓNDE — T3 · h1:**

```bash
# T3 · h1
ip -br link show ens4
curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0003","password":"user_0003"}' \
  | tee /tmp/sesion-h1.json; echo
```

> 🟨 **DÓNDE — T4 · h2:**

```bash
# T4 · h2
ip -br link show ens4
curl -s -X POST http://10.0.0.10:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"population":"university","username":"USR-0004","password":"user_0004"}' \
  | tee /tmp/sesion-h2.json; echo
```

## 3. Secuencia de prueba

### 3.1 Tráfico legítimo masivo

> 🟥 **DÓNDE — T3 · h1, T4 · h2 y T6 · gateway**, a la vez, durante 30 s.

```bash
rm -f /tmp/notas.log
for j in $(seq 10); do
  (while :; do
    curl -s -m10 -o /dev/null -w '%{http_code}\n' \
      http://10.0.0.104:8000/notas-2026-2.pdf
  done >> /tmp/notas.log) &
done
sleep 30
kill $(jobs -p); sleep 1
echo 'descargas:'
sort /tmp/notas.log | uniq -c
```

### 3.2 Cliente legítimo continuo

> 🟨 **DÓNDE — T4 · h2:** dos pestañas.

```bash
ping -i 0.2 10.0.0.104
```

> 🟨 **DÓNDE — T4 · h2:**

```bash
while sleep 1; do
  echo "$(date -u +%T) HTTP $(curl -s -m2 -o /dev/null -w '%{http_code} %{time_total}s' http://10.0.0.104:8000/)"
done
```

### 3.3 Ataque

> 🟥 **DÓNDE — T3 · h1:**

```bash
# UDP flood
sudo hping3 --flood --udp -p 9999 -d 64 10.0.0.104
```

Alternativas:

> 🟥 **DÓNDE — T3 · h1:**

```bash
sudo hping3 --flood -S -p 8000 10.0.0.104
sudo hping3 --flood --icmp 10.0.0.104
```

Para atacar desde h2, ejecutar el mismo comando en **T4**.

### 3.4 Observar en vivo

> ⬛ **DÓNDE — T6 · gateway:** los tres bloques.

```bash
# Ventanas del Monitor
while sleep 2; do
  curl -s -H "X-Session: $ADM" \
    'http://10.0.0.12:8003/metrics?destination=10.0.0.104' \
    | python3 -c 'import json,sys,time
for s in json.load(sys.stdin)["metrics"][-2:]:
    print(time.strftime("%H:%M:%S", time.gmtime(s["at"])), "ventana", s["window"], "pps", s["pps"], "Mb/s", round(s["bps"]/1e6,1), "origenes", [o["mac"]+" "+o["switch"][-2:]+"/"+o["port"] for o in s["origins"]])'
done
```

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# Último incidente
curl -s -H "X-Session: $ADM" \
  http://10.0.0.12:8005/incidents \
  | python3 -c 'import json,sys; i=json.load(sys.stdin)["incidents"]; print(len(i), "incidentes; último:"); print(json.dumps(i[-1] if i else {}, indent=1, ensure_ascii=False))'
```

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# Traza en las dos instancias de Auditoría
DESDE=$(date -u -d '-5 min' +%Y-%m-%dT%H:%M)
for h in 10.0.0.12 10.0.0.13; do
  curl -s -H "X-Session: $ADM" \
    "http://$h:8007/events?since=$DESDE&limit=1000"
  echo
done | python3 -c 'import json,sys
ev=[e for l in sys.stdin if l.strip() for e in json.loads(l)["data"] if e["type"]!="MetricSample"]
for e in sorted(ev, key=lambda e: e["timestamp"]):
    p=e["payload"]
    print(e["timestamp"][11:23], e["type"].ljust(18), e["sender"].ljust(18), p.get("incident",""), p.get("action",""), [o.get("mac") for o in p.get("origins",[])] if "origins" in p else "", p.get("rates",""))'
```

### 3.5 Fin del ataque y recuperación

> 🟥 **DÓNDE — T3 · h1:**

```bash
# Ctrl+C en hping3 y, si hace falta, forzar el cese:
sudo pkill hping3
```

> 🟦 **DÓNDE — T1 · SW3:** comprobar que desaparecen la regla 1000 y el meter.

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows br0 | grep -E 'priority=(200|1000)'
sudo ovs-ofctl -O OpenFlow13 dump-meters br0
```

> ⬛ **DÓNDE — T6 · gateway:** comprobar el cierre del incidente.

```bash
curl -s -H "X-Session: $ADM" \
  http://10.0.0.12:8005/incidents | python3 -m json.tool
```

## 4. Limpieza

> 🟥 **DÓNDE — T3 · h1:**

```bash
# T3 · h1: logout
curl -s -X POST http://10.0.0.10:8080/logout \
  -H 'Content-Type: application/json' \
  -d "{\"session\":\"$(python3 -c 'import json; print(json.load(open("/tmp/sesion-h1.json"))["session"])')\"}"; echo
rm -f /tmp/sesion-h1.json
```

> 🟨 **DÓNDE — T4 · h2:**

```bash
# T4 · h2: logout
curl -s -X POST http://10.0.0.10:8080/logout \
  -H 'Content-Type: application/json' \
  -d "{\"session\":\"$(python3 -c 'import json; print(json.load(open("/tmp/sesion-h2.json"))["session"])')\"}"; echo
rm -f /tmp/sesion-h2.json
```

> 🟩 **DÓNDE — T2 · h4:**

```bash
# T2 · h4: detener servidor y limpiar
kill %1
rm -rf /tmp/notas /tmp/web.log /tmp/notas.log
```

> 💻 **DÓNDE — laptop (raíz del repo):**

```bash
# Desde campus-sdn/: devolver la configuración base de R4
make r4-campaign-off
```

## 5. Contingencia

### 5.1 ARP o portal caído

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# 1) Verificar el maestro de cada switch
for n in 1 2 3 4 5 6; do
  printf "of:%016d " "$n"
  curl -s -u karaf:karaf \
    "http://192.168.0.12:8181/onos/v1/mastership/of:000000000000000$n/master"
  echo
done
```

> 💻 **DÓNDE — laptop (raíz del repo):**

```bash
# 2) Alinear el rol de OVS con ONOS
cd campus-sdn
for p in 5021 5022 5023 5024 5025 5026; do
  scp -P "$p" deploy/scripts/reconcile_mastership.py ubuntu@10.20.12.185:/tmp/
  ssh -t -p "$p" ubuntu@10.20.12.185 \
    'sudo python3 /tmp/reconcile_mastership.py'
done
```

> ⬛ **DÓNDE — T6 · gateway:**

```bash
# 3) Si sigue: reactivar proxyarp
curl -s -u karaf:karaf -X DELETE \
  http://192.168.0.12:8181/onos/v1/applications/org.onosproject.proxyarp/active
curl -s -u karaf:karaf -X POST \
  http://192.168.0.12:8181/onos/v1/applications/org.onosproject.proxyarp/active
```

### 5.2 La regla 1000 no aparece

> 🟧 **DÓNDE — T7 · srv2:**

```bash
# En srv2, restaurar la cadena R4
cd /opt/campus-sdn/deploy/compose
sudo docker compose -p campus-sdn \
  -f srv2-platform.yml -f r4-campaign.yml \
  up -d --no-build --no-deps monitor detection policies
```

Esperar 1 minuto para que la Detección aprenda la línea base.

### 5.3 La regla 1000 no expira

> 🟥 **DÓNDE — T3 · h1 o T4 · h2:**

```bash
# En h1 o h2
sudo pkill hping3
```

### 5.4 Token vencido

> 🟪 **DÓNDE — T5 · h3 y T6 · gateway:** repetir T5 y actualizar `ADM` en T6.

```bash
# Repetir T5 y actualizar ADM en T6
ADM='<nuevo token>'
```

Fecha: 28-11-2026