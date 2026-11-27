#!/bin/sh
# Mantiene la cadena R4 activa solo en el nodo que tiene la VIP.
# Se ejecuta por systemd timer en srv2 y srv3; es idempotente.
set -u
VIP="${VIP:-10.0.0.10}"
IFACE="${IFACE:-bond0}"
CHAIN="${CHAIN:-s2-monitor s2-detection s3-incidents}"

if ip -o addr show dev "$IFACE" 2>/dev/null | grep -qw "$VIP"; then
    for container in $CHAIN; do
        docker start "$container" >/dev/null 2>&1 || true
    done
else
    for container in $CHAIN; do
        docker stop "$container" >/dev/null 2>&1 || true
    done
fi
