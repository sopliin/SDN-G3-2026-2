#!/usr/bin/env python3
"""Intranet del campus: pagina interna de demostracion para h4.

Sirve una sola pagina en el puerto 8000, solo con Python 3. El contenido
(avisos, servicios y fechas) esta al inicio del archivo para editarlo sin
tocar el diseno.
"""

import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8000"))

AVISOS = [
    ("12 dic", "Mantenimiento del campus virtual",
     "El sábado 12 de diciembre, de 22:00 a 02:00, el campus virtual no estará disponible."),
    ("10 dic", "Publicación de notas finales",
     "Las notas del ciclo 2026-2 se publicarán de forma progresiva hasta el 18 de diciembre."),
    ("07 dic", "Biblioteca con horario extendido",
     "Durante la semana de evaluaciones atenderá hasta las 22:00, de lunes a sábado."),
]

SERVICIOS = [
    ("Campus virtual", "Cursos, materiales y entrega de trabajos."),
    ("Biblioteca", "Catálogo, reservas de libros y salas de estudio."),
    ("Horarios", "Horarios de clases, aulas y laboratorios."),
    ("Correo institucional", "Tu cuenta de correo y calendario."),
    ("Soporte técnico", "Ayuda con cuentas, redes y equipos."),
    ("Laboratorios", "Reserva de laboratorios y equipos."),
]

FECHAS = [
    ("11 dic", "Entrega de proyectos finales"),
    ("14 al 18 dic", "Evaluaciones sustitutorias"),
    ("18 dic", "Cierre de actas del ciclo"),
    ("04 ene", "Inicio del ciclo de verano"),
]

CSS = """
:root{--ink:#1c2526;--mute:#5c6869;--line:#dde2e2;--green:#0f6e68;--side:#e8f4ee}
*{box-sizing:border-box}
body{margin:0;background:#fcfcfc;color:var(--ink);font:16px/1.55 system-ui,sans-serif}
.wrap{max-width:62rem;margin:0 auto;padding:0 1.25rem}
.top{background:var(--side);border-bottom:1px solid #cfe3d8}
.top .wrap{display:flex;flex-wrap:wrap;gap:.5rem 2rem;align-items:center;justify-content:space-between;padding-top:1rem;padding-bottom:1rem}
.brand{font-weight:700;font-size:1.15rem}
nav{display:flex;gap:1.4rem}
nav a{color:var(--ink);text-decoration:none;padding:.2rem 0;border-bottom:2px solid transparent}
nav a:hover{border-color:var(--green)}
.hero{padding:2.6rem 0 1.4rem}
h1{font-size:2.2rem;line-height:1.15;margin:0 0 .5rem}
.hero p{margin:0;color:var(--mute);font-size:1.1rem;max-width:40rem}
.cols{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:2.5rem;padding-bottom:2.5rem}
h2{font-size:1.2rem;margin:2rem 0 .9rem}
.aviso{display:grid;grid-template-columns:4.2rem 1fr;gap:1rem;padding:.9rem 0;border-top:1px solid var(--line)}
.aviso:last-child{border-bottom:1px solid var(--line)}
.fecha{color:var(--green);font-weight:700;font-size:.9rem;padding-top:.15rem}
.aviso h3{margin:0 0 .15rem;font-size:1.02rem}
.aviso p{margin:0;color:var(--mute)}
.servicios{display:grid;grid-template-columns:1fr 1fr;gap:.8rem}
.srv{border:1px solid var(--line);border-radius:10px;padding:.85rem 1rem;background:#fff}
.srv h3{margin:0 0 .15rem;font-size:1rem}
.srv p{margin:0;color:var(--mute);font-size:.9rem;line-height:1.4}
.cal{list-style:none;margin:0;padding:0}
.cal li{display:flex;justify-content:space-between;gap:1rem;padding:.65rem 0;border-top:1px solid var(--line)}
.cal li:last-child{border-bottom:1px solid var(--line)}
.cal b{color:var(--green);white-space:nowrap}
#servicios{padding-bottom:2.5rem}
footer{border-top:1px solid var(--line);padding:1.4rem 0 2rem;color:var(--mute);font-size:.9rem}
@media(max-width:46rem){.cols{grid-template-columns:1fr;gap:0}h1{font-size:1.7rem}.servicios{grid-template-columns:1fr}}
"""


def _page() -> bytes:
    avisos = "".join(
        f'<div class="aviso"><div class="fecha">{html.escape(d)}</div>'
        f'<div><h3>{html.escape(t)}</h3><p>{html.escape(x)}</p></div></div>'
        for d, t, x in AVISOS)
    servicios = "".join(
        f'<div class="srv"><h3>{html.escape(t)}</h3><p>{html.escape(x)}</p></div>'
        for t, x in SERVICIOS)
    fechas = "".join(
        f'<li><span>{html.escape(t)}</span><b>{html.escape(d)}</b></li>'
        for d, t in FECHAS)
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Intranet del campus</title><style>{CSS}</style></head><body>
<div class="top"><div class="wrap">
<span class="brand">Intranet del campus</span>
<nav><a href="#avisos">Avisos</a><a href="#servicios">Servicios</a><a href="#fechas">Fechas</a></nav>
</div></div>
<div class="wrap"><section class="hero">
<h1>Bienvenido a la intranet</h1>
<p>Información y servicios internos para la comunidad universitaria.</p>
</section>
<div class="cols">
<section id="avisos"><h2>Avisos</h2>{avisos}</section>
<aside><section id="fechas"><h2>Fechas importantes</h2><ul class="cal">{fechas}</ul></section></aside>
</div>
<section id="servicios"><h2>Servicios</h2><div class="servicios">{servicios}</div></section>
</div>
<footer><div class="wrap">Oficina de Tecnologías de Información · Soporte de lunes a viernes, de 8:00 a 18:00</div></footer>
</body></html>""".encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] not in ("/", "/index.html"):
            self.send_error(404)
            return
        body = _page()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
