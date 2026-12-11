"""Console: alertas en vivo y administración de la plataforma.

Consume las alertas del bus (`AnomalyDetected`, `IncidentOpened`, las
tres `Mitigation*` de R4, `DeviceRegistered` (dispositivo en uso),
`SessionClosed` con equipo (dispositivo liberado) y `DeviceRevoked`) y las
sirve a la interfaz del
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
import yaml

from sdn_common.authz import POLICY_PATH, evaluate_access, require_permission
from sdn_common.bus import consume_events, instance_queue

SERVICE = "console"
QUEUE = "console"
BINDINGS = ["AnomalyDetected", "IncidentOpened", "MitigationApplied",
            "MitigationVerified", "MitigationExpired", "DeviceRegistered",
            "DeviceRevoked", "SessionClosed"]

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
    # Un cierre sin equipo (API de gestión) no libera ningún puesto.
    if (event["type"] == "SessionClosed"
            and not (event.get("payload") or {}).get("device")):
        return False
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


# Qué secciones y acciones ofrece la interfaz a cada rol. Es solo
# presentación: cada endpoint vuelve a exigir su permiso y el IAM decide.
CAPABILITIES = {
    "alerts": ("P09", ["alert", "network_alert"]),
    "operators_read": ("P03", "console"),
    "operators_manage": ("P14", "local_account"),
    "workstations": ("P30", ["privileged_it_device", "privileged_device"]),
    "directory": ("P14", "local_account"),
    "rules_read": ("P04", "access_policy"),
    "rules_manage": ("P17", "access_policy"),
    "elevations_read": ("P04", "elevation_request"),
    "elevations_decide": ("P29", "elevation_request"),
    "decisions": ("P03", "console"),
    "policy_decisions": ("P04", "access_policy"),
}

# Roles que cada rol puede crear o gestionar (cadena P24 del IAM).
MANAGEABLE_ROLES = {
    "super_admin": ["it_specialist", "network_admin", "super_admin"],
    "network_admin": ["it_specialist"],
}


@app.get("/me")
def whoami(session: str = Depends(require_permission("P03", "console"))):
    """Rol de la sesión y lo que la interfaz debe mostrarle."""
    role, identity = "super_admin", ""
    if _iam_url():
        try:
            response = httpx.get(f"{_iam_url()}/sessions/{session}",
                                 timeout=5)
            payload = response.json() if response.status_code == 200 else {}
        except (httpx.HTTPError, ValueError):
            payload = {}
        role = payload.get("profile_or_role") or ""
        identity = payload.get("identity") or ""
    return {
        "identity": identity,
        "role": role,
        "capabilities": {
            name: evaluate_access(role, permission,
                                  resources)["decision"] == "PERMIT"
            for name, (permission, resources) in CAPABILITIES.items()},
        "manageable_roles": MANAGEABLE_ROLES.get(role, []),
    }


@app.get("/permissions")
def permissions_legend(_=Depends(require_permission("P03", "console"))):
    """Leyenda de permisos desde policy/permissions.yaml (la fuente de
    verdad): nombre, descripción, plano y qué roles los tienen."""
    policy = yaml.safe_load(POLICY_PATH.read_text())
    holders: dict[str, list[str]] = {}
    for assignment in policy.get("assignments", []):
        if assignment.get("effect", "permit") != "permit":
            continue
        roles = holders.setdefault(assignment["permission"], [])
        if assignment["role"] not in roles:
            roles.append(assignment["role"])
    return {"permissions": [
        {"id": pid,
         "name": data.get("name", ""),
         "description": " ".join(str(data.get("description", "")).split()),
         "plane": data.get("plane", ""),
         "resource_types": data.get("resource_types", []),
         "roles": holders.get(pid, [])}
        for pid, data in (policy.get("permissions") or {}).items()]}


@app.get("/alerts")
def get_alerts(_=Depends(require_permission("P09", ["alert", "network_alert"]))):
    """Alertas en vivo para la interfaz del operador (P09: TI, Admin, SA)."""
    return {"alerts": list(alerts)}


@app.get("/admin/operators")
def admin_list_operators(
        request: Request,
        session: str = Depends(require_permission("P03", "console"))):
    """Operadores registrados. Admin y SA ven todos; el TI, sin P14,
    solo a sus pares TI (el IAM filtra)."""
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


@app.get("/admin/idp/users/{uid}/profile")
def admin_idp_user_profile(
        uid: str, request: Request,
        session: str = Depends(require_permission("P14", "local_account"))):
    """Ficha académica de la cuenta (tipo, departamento, ciclo, cursos,
    equipos) según el directorio de Políticas. 404 si no tiene ficha."""
    return _forward_policies("GET", f"/directory/people/{uid}", session,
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


@app.get("/admin/rules/{rule_id}")
def admin_rule_detail(
        rule_id: str, request: Request,
        session: str = Depends(require_permission("P04", "access_policy"))):
    return _forward_policies("GET", f"/rules/{rule_id}", session,
                             _source_ip(request))


@app.delete("/admin/rules/{rule_id}")
def admin_delete_rule(
        rule_id: str, request: Request,
        session: str = Depends(require_permission("P17", "access_policy"))):
    """Baja lógica: deja de aplicarse; versiones y decisiones se conservan."""
    return _forward_policies("DELETE", f"/rules/{rule_id}", session,
                             _source_ip(request))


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
