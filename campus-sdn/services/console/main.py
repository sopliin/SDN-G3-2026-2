"""Console: alertas en vivo y administración de la plataforma.

Consume las alertas del bus (`AnomalyDetected`, `IncidentOpened`, las
tres `Mitigation*` de R4, `DeviceRegistered`, `DeviceRevoked`) y las sirve a la interfaz del
operador. La consola es un cliente sin estado (HLD D-05 §10): renderiza y
reenvía; **el guardián es el IAM**, que valida la sesión, la IP de origen
y el rol en cada operación. La administración cubre lo que la plataforma
posee —cuentas de operador y puestos de trabajo—; las identidades
institucionales viven en el IdP y no se administran desde aquí (HLD §11).
"""

import os
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from sdn_common.app import create_app
from sdn_common.authz import require_permission
from sdn_common.bus import consume_events, instance_queue

SERVICE = "console"
QUEUE = "console"
BINDINGS = ["AnomalyDetected", "IncidentOpened", "MitigationApplied",
            "MitigationVerified", "MitigationExpired", "DeviceRegistered",
            "DeviceRevoked"]

alerts = deque(maxlen=200)

UI_HTML = Path(__file__).with_name("ui.html").read_text(encoding="utf-8")


def _bus_url() -> str:
    return os.environ.get("BUS_URL", "")


def _iam_url() -> str:
    return os.environ.get("IAM_URL", "")


def _policies_url() -> str:
    return os.environ.get("POLICIES_URL", "")


def _forward_policies(method: str, path: str, session: str,
                      source_ip: str, body: dict | None = None) -> dict:
    """Reenvía a Políticas; el servicio valida la sesión (P04/P17/P29)."""
    base = _policies_url()
    if not base:
        raise HTTPException(status_code=503, detail="policies unavailable")
    try:
        response = httpx.request(
            method, f"{base}{path}",
            params={"source_ip": source_ip},
            headers={"X-Session": session}, json=body, timeout=10)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="policies unavailable")
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code,
                            detail=payload.get("detail", "error"))
    return payload


def _source_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else ""


def _forward(method: str, path: str, session: str, source_ip: str,
             body: dict | None = None) -> dict:
    """Reenvía al IAM, que es el guardián: valida sesión, IP y rol. La
    consola no decide permisos; solo presenta y traduce."""
    if not _iam_url():
        raise HTTPException(status_code=503, detail="identity unavailable")
    try:
        response = httpx.request(
            method, f"{_iam_url()}{path}",
            params={"session": session, "source_ip": source_ip},
            json=body, timeout=10)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="identity unavailable")
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code,
                            detail=payload.get("detail", "error"))
    return payload


def handle_event(event: dict) -> bool:
    if event["type"] in BINDINGS:
        alerts.appendleft(event)
        return True
    return False


@asynccontextmanager
async def lifespan(_app):
    if _bus_url():
        import threading

        threading.Thread(
            target=consume_events,
            args=(_bus_url(), instance_queue(QUEUE), BINDINGS, handle_event),
            daemon=True,
        ).start()
    yield


app = create_app(SERVICE, lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
def ui():
    """La consola: alertas y administración con el token de sesión."""
    return UI_HTML


@app.get("/alerts")
def get_alerts(_=Depends(require_permission("P09", ["alert", "network_alert"]))):
    """Alertas en vivo para la interfaz del operador (P09: TI, Admin, SA)."""
    return {"alerts": list(alerts)}


@app.get("/admin/operators")
def admin_list_operators(
        request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Operadores registrados (P14: cuentas locales; TI/Admin/SA leen)."""
    return _forward("GET", "/operators", session, _source_ip(request))


@app.post("/admin/operators")
def admin_create_operator(
        body: dict, request: Request,
        session: str = Depends(
            require_permission("P14", "local_account"))):
    """Alta de operador (P24: SA crea Admin/TI/SA; Admin crea TI)."""
    return _forward("POST", "/operators", session, _source_ip(request), body)


@app.patch("/admin/operators/{username}")
def admin_update_operator(
        username: str, body: dict, request: Request,
        session: str = Depends(
            require_permission("P14", "local_account"))):
    """Cambio de rol o contraseña (P24/P15)."""
    return _forward("PATCH", f"/operators/{username}", session,
                    _source_ip(request), body)


@app.delete("/admin/operators/{username}")
def admin_delete_operator(
        username: str, request: Request,
        session: str = Depends(
            require_permission("P14", "local_account"))):
    """Baja de operador (P24)."""
    return _forward("DELETE", f"/operators/{username}", session,
                    _source_ip(request))


@app.get("/admin/workstations")
def admin_list_workstations(
        request: Request,
        session: str = Depends(require_permission("P30", ["privileged_it_device", "privileged_device"]))):
    """Mapa de puestos (P04: consulta de recursos de la red)."""
    return _forward("GET", "/workstations", session, _source_ip(request))


@app.put("/admin/workstations/{mac}")
def admin_put_workstation(
        mac: str, body: dict, request: Request,
        session: str = Depends(
            require_permission("P30", ["privileged_it_device", "privileged_device"]))):
    """Crea o actualiza un puesto (P30: Admin para TI, SA para todos)."""
    return _forward("PUT", f"/workstations/{mac}", session,
                    _source_ip(request), body)


@app.delete("/admin/workstations/{mac}")
def admin_delete_workstation(
        mac: str, request: Request,
        session: str = Depends(
            require_permission("P30", ["privileged_it_device", "privileged_device"]))):
    """Retira un puesto del mapa (P30)."""
    return _forward("DELETE", f"/workstations/{mac}", session,
                    _source_ip(request))


@app.get("/admin/idp/users")
def admin_list_idp_users(
        request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Cuentas de comunidad del directorio (LDAP real; Admin/SA)."""
    return _forward("GET", "/idp/users", session, _source_ip(request))


@app.post("/admin/idp/users")
def admin_create_idp_user(
        body: dict, request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Alta de comunidad en el directorio (Admin/SA)."""
    return _forward("POST", "/idp/users", session, _source_ip(request), body)


@app.patch("/admin/idp/users/{uid}")
def admin_update_idp_user(
        uid: str, body: dict, request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Cambio de contraseña o nombre en el directorio (Admin/SA)."""
    return _forward("PATCH", f"/idp/users/{uid}", session,
                    _source_ip(request), body)


@app.delete("/admin/idp/users/{uid}")
def admin_delete_idp_user(
        uid: str, request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Baja de comunidad en el directorio (Admin/SA)."""
    return _forward("DELETE", f"/idp/users/{uid}", session,
                    _source_ip(request))


@app.get("/admin/decisions")
def admin_decisions(
        request: Request,
        session: str = Depends(require_permission("P03", "console"))):
    """Traza de permiso efectivo (P03: TI, Admin y SA pueden consultar)."""
    return _forward("GET", "/decisions", session, _source_ip(request))


# ---------------------------------------------------------------------------
# Reglas y elevaciones (servicio de Políticas)
# ---------------------------------------------------------------------------

@app.get("/admin/rules")
def admin_rules(
        request: Request,
        session: str = Depends(require_permission("P04", "access_policy"))):
    return _forward_policies("GET", "/rules", session, _source_ip(request))


@app.post("/admin/rules/validate")
def admin_validate_rule(
        body: dict, request: Request,
        session: str = Depends(require_permission("P17", "access_policy"))):
    return _forward_policies("POST", "/rules/validate", session,
                             _source_ip(request), body)


@app.post("/admin/rules/preview")
def admin_preview_rule(
        body: dict, request: Request,
        session: str = Depends(require_permission("P17", "access_policy"))):
    return _forward_policies("POST", "/rules/preview", session,
                             _source_ip(request), body)


@app.post("/admin/rules")
def admin_create_rule(
        body: dict, request: Request,
        session: str = Depends(require_permission("P17", "access_policy"))):
    return _forward_policies("POST", "/rules", session,
                             _source_ip(request), body)


@app.patch("/admin/rules/{rule_id}")
def admin_update_rule(
        rule_id: str, body: dict, request: Request,
        session: str = Depends(require_permission("P17", "access_policy"))):
    return _forward_policies("PATCH", f"/rules/{rule_id}", session,
                             _source_ip(request), body)


@app.get("/admin/rules/{rule_id}/versions")
def admin_rule_versions(
        rule_id: str, request: Request,
        session: str = Depends(require_permission("P04", "access_policy"))):
    return _forward_policies("GET", f"/rules/{rule_id}/versions", session,
                             _source_ip(request))


@app.get("/admin/elevations")
def admin_elevations(
        request: Request,
        session: str = Depends(require_permission(
            "P04", "elevation_request"))):
    return _forward_policies("GET", "/elevations", session,
                             _source_ip(request))


@app.post("/admin/elevations/{elevation_id}/approve")
def admin_approve_elevation(
        elevation_id: str, body: dict, request: Request,
        session: str = Depends(require_permission(
            "P29", "elevation_request"))):
    return _forward_policies(
        "POST", f"/elevations/{elevation_id}/approve", session,
        _source_ip(request), body)


@app.post("/admin/elevations/{elevation_id}/reject")
def admin_reject_elevation(
        elevation_id: str, body: dict, request: Request,
        session: str = Depends(require_permission(
            "P29", "elevation_request"))):
    return _forward_policies(
        "POST", f"/elevations/{elevation_id}/reject", session,
        _source_ip(request), body)


@app.post("/admin/elevations/{elevation_id}/revoke")
def admin_revoke_elevation(
        elevation_id: str, body: dict, request: Request,
        session: str = Depends(require_permission(
            "P29", "elevation_request"))):
    return _forward_policies(
        "POST", f"/elevations/{elevation_id}/revoke", session,
        _source_ip(request), body)


@app.get("/admin/policy-decisions")
def admin_policy_decisions(
        request: Request,
        session: str = Depends(require_permission("P04", "access_policy"))):
    return _forward_policies("GET", "/decisions", session,
                             _source_ip(request))
