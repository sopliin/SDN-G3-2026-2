#!/usr/bin/env python3
"""Sincroniza el rol OpenFlow del switch local con la maestría de ONOS.

ONOS guarda la maestría en su almacén, pero en esta versión no siempre
envía el `role-request` al switch cuando cambia por REST o por failover:
el switch conserva al controlador anterior como `master` y el nuevo
recibe `other`; entonces los packet-out del nuevo maestro se descartan y
`proxyarp` deja de responder ARP.

Este reconciliador consulta `/onos/v1/mastership/<dpid>/master` y pone
`role=master` al controlador de ese nodo y `role=other` a los demás.
Se ejecuta en cada switch (root) y es idempotente.

Variables: ONOS_URL (por defecto http://192.168.0.11:8181),
ONOS_USER/ONOS_PASSWORD (karaf/karaf), BRIDGE (br0), DPID (opcional; si
falta se lee del other-config del bridge).
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import urllib.request

ONOS_URL = os.environ.get("ONOS_URL", "http://192.168.0.11:8181").rstrip("/")
ONOS_USER = os.environ.get("ONOS_USER", "karaf")
ONOS_PASSWORD = os.environ.get("ONOS_PASSWORD", "karaf")
BRIDGE = os.environ.get("BRIDGE", "br0")
NODE_IPS = {"srv1": "192.168.0.11", "srv2": "192.168.0.12",
            "srv3": "192.168.0.13"}


def _run(*args: str) -> str:
    return subprocess.check_output(args, text=True).strip()


def _dpid() -> str:
    raw = os.environ.get("DPID") or _run(
        "ovs-vsctl", "get", "bridge", BRIDGE,
        "other-config:datapath-id").strip('"')
    return raw if raw.startswith("of:") else f"of:{raw}"


def _master(dpid: str) -> str:
    token = base64.b64encode(
        f"{ONOS_USER}:{ONOS_PASSWORD}".encode()).decode()
    request = urllib.request.Request(
        f"{ONOS_URL}/onos/v1/mastership/{dpid}/master",
        headers={"Authorization": f"Basic {token}"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())["nodeId"]


def _controllers() -> list[tuple[str, str]]:
    raw = _run("ovs-vsctl", "--columns=_uuid,target", "--format=csv",
               "list", "controller")
    rows = []
    for line in raw.splitlines()[1:]:
        parts = [part.strip().strip('"') for part in line.split(",", 1)]
        if len(parts) == 2:
            rows.append((parts[0], parts[1]))
    return rows


def main() -> int:
    dpid = _dpid()
    master = _master(dpid)
    master_ip = NODE_IPS.get(master)
    if master_ip is None:
        print(f"maestro desconocido: {master}", file=sys.stderr)
        return 2
    changed = 0
    for uuid, target in _controllers():
        role = "master" if master_ip in target else "other"
        current = _run("ovs-vsctl", "get", "controller", uuid, "role")
        if current.strip('"') != role:
            _run("ovs-vsctl", "set", "controller", uuid, f"role={role}")
            changed += 1
        print(f"{dpid} {target} {role} (antes {current.strip(chr(34))})")
    print(f"maestro={master} cambios={changed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
