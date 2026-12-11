#!/bin/sh
# Mantiene la cadena R4 activa solo en el nodo que tiene la VIP y limpia
# en ONOS la VIP que quedó asociada a este nodo tras perderla.
# Se ejecuta por systemd timer en srv2 y srv3; es idempotente.
set -u
VIP="${VIP:-10.0.0.10}"
IFACE="${IFACE:-bond0}"
CHAIN="${CHAIN:-s2-monitor s2-detection s3-incidents}"
ONOS_NODES="${ONOS_NODES:-127.0.0.1 192.168.0.12 192.168.0.13 192.168.0.11}"
ONOS_AUTH="${ONOS_USER:-karaf}:${ONOS_PASSWORD:-karaf}"

if ip -o addr show dev "$IFACE" 2>/dev/null | grep -qw "$VIP"; then
    for container in $CHAIN; do
        docker start "$container" >/dev/null 2>&1 || true
    done
else
    for container in $CHAIN; do
        docker stop "$container" >/dev/null 2>&1 || true
    done
    # CP-8: ONOS acumula las IP de un host y no suelta la VIP al pasar al
    # par; su proxyarp responde entonces con la MAC de este nodo, que ya no
    # la tiene, y quien resuelva el ARP de nuevo pierde el portal (medido
    # el 2026-12-10). Si ONOS asocia la VIP a nuestra MAC, se borra el
    # host: ONOS lo reaprende sin la VIP en el siguiente ARP de este nodo.
    MAC=$(tr 'a-f' 'A-F' < "/sys/class/net/$IFACE/address")
    for node in $ONOS_NODES; do
        HOST=$(curl -s -m 3 -u "$ONOS_AUTH" \
            "http://$node:8181/onos/v1/hosts/$MAC/None" 2>/dev/null) || continue
        case "$HOST" in
            *'"ipAddresses"'*) ;;
            *) continue ;;
        esac
        if printf '%s' "$HOST" | grep -q "\"$VIP\""; then
            curl -s -m 3 -o /dev/null -u "$ONOS_AUTH" -X DELETE \
                "http://$node:8181/onos/v1/hosts/$MAC/None" \
                && logger -t chain_ha "VIP $VIP retirada de $MAC en ONOS ($node)"
        fi
        break
    done
fi
