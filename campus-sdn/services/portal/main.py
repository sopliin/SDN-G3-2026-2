"""Portal (I3): la única API que hablan las poblaciones.

El selector no concede nada: solo elige la ruta de verificación (LLD
01_apis §5). El portal nunca decide sesiones ni conecta la red: verifica
por el IAM, retira por el IAM y publica la solicitud de elevación al
bus. Las credenciales jamás se registran ni se publican.
"""

import os
from pathlib import Path

import httpx
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from sdn_common.app import create_app

SERVICE = "portal"
IAM_URL = os.environ.get("IAM_URL", "http://127.0.0.1:8001")
I2_URL = os.environ.get("I2_URL", "")
POLICIES_URL = os.environ.get("POLICIES_URL", "")

app = create_app(SERVICE)

UI_HTML = Path(__file__).with_name("ui.html").read_text(encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
def ui():
    """La página cautiva: formularios que llaman a esta misma API."""
    return UI_HTML


@app.get("/login")
def login_selector():
    """Selector explícito de población: «Comunidad universitaria»,
    «Personal de operación» e «Invitados» (tres reinos)."""
    return {"populations": ["university", "operations", "guest"]}


def _client_ip(request: Request) -> str | None:
    """IP real del equipo que entra: la del X-Forwarded-For que añade
    HAProxy (el portal vive detrás de la VIP) o, sin balanceador, la de
    la conexión. La IP es lo que liga la sesión al dispositivo."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else None


def _resolve_device(client_ip: str) -> dict | None:
    """El dispositivo lo conoce la red, no el usuario: la fuente de la
    conexión (IP) se traduce a la asociación MAC↔ubicación que el
    controlador aprendió del plano de datos (I2 /associations). Sin
    adaptador, sin asociación o tras un túnel (origen local), no hay
    dispositivo y el login sigue (sesión sin regla, declarado)."""
    if not client_ip or client_ip in ("127.0.0.1", "localhost", "::1"):
        return None
    if not I2_URL:
        return None
    try:
        response = httpx.get(f"{I2_URL}/associations",
                             params={"ip": client_ip}, timeout=5)
    except httpx.HTTPError:
        return None
    if response.status_code != 200:
        return None
    return response.json()


@app.post("/login")
def login(credentials: dict, request: Request):
    """Credenciales (+ TOTP si operación); la sesión la decide el IAM.
    El dispositivo lo aporta la red: la MAC de la fuente de la conexión,
    resuelta por el controlador — jamás tecleada por el usuario."""
    body = dict(credentials)
    client_ip = _client_ip(request)
    device = _resolve_device(client_ip)
    if device:
        body["device"] = device["mac"]
    if client_ip:
        body["source_ip"] = client_ip
    try:
        response = httpx.post(f"{IAM_URL}/verify", json=body, timeout=5)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="identity unavailable")
    if response.status_code == 403:
        # Política de contexto (p. ej. población que no corresponde al
        # puesto): el motivo se conserva; no es una credencial inválida.
        detail = "forbidden"
        try:
            detail = response.json().get("detail", detail)
        except ValueError:
            pass
        raise HTTPException(status_code=403, detail=detail)
    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return response.json()


@app.post("/logout")
def logout(session: dict, request: Request):
    """Retiro por cookie y SessionClosed inmediatos: lo ejecuta el IAM.
    La IP de origen viaja para que la sesión solo pueda cerrarse desde el
    mismo dispositivo que la abrió (ligadura de sesión, F-03 §4)."""
    body = dict(session)
    client_ip = _client_ip(request)
    if client_ip:
        body["source_ip"] = client_ip
    try:
        response = httpx.post(f"{IAM_URL}/logout", json=body, timeout=5)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="identity unavailable")
    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="session not from device")
    return response.json()


@app.post("/guest-register")
def guest_register(body: dict):
    """Autoregistro efímero de invitados: la cuenta se borra sola."""
    try:
        response = httpx.post(f"{IAM_URL}/guest-register", json=body,
                              timeout=5)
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


@app.get("/elevation")
def elevation_form(session: str = ""):
    """Recursos restringidos disponibles para la sesión autenticada."""
    if not POLICIES_URL:
        raise HTTPException(status_code=503, detail="policies unavailable")
    if not session:
        raise HTTPException(status_code=401, detail="session required")
    try:
        response = httpx.get(
            f"{POLICIES_URL}/elevations/resources",
            headers={"X-Session": session}, timeout=5)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="policies unavailable")
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code,
                            detail="insufficient session")
    return response.json()


@app.post("/elevation")
def request_elevation(body: dict, request: Request):
    """Solicita una elevación real (P28) con la sesión del portal."""
    if not POLICIES_URL:
        raise HTTPException(status_code=503, detail="policies unavailable")
    session = body.get("session", "")
    if not session:
        raise HTTPException(status_code=401, detail="session required")
    payload = {
        "resource_id": body.get("resource_id"),
        "ttl_s": int(body.get("ttl_s", 86400)),
        "reason": body.get("reason", ""),
    }
    client_ip = _client_ip(request)
    try:
        response = httpx.post(
            f"{POLICIES_URL}/elevations", json=payload,
            headers={"X-Session": session,
                     "X-Forwarded-For": client_ip or ""}, timeout=5)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="policies unavailable")
    try:
        result = response.json()
    except ValueError:
        result = {}
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code,
                            detail=result.get("detail", "elevation rejected"))
    return result
