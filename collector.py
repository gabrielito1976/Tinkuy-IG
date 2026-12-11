#!/usr/bin/env python3
"""
Tinkuy IG v1.2 - Gabriel Dellavitta
Adquisición de una publicación web con Chromium (Playwright).

"""
import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import mimetypes
import re
import platform
import socket
import ssl
import shutil
import struct
import sys
import time
from importlib.metadata import version
from pathlib import Path
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape
from playwright.sync_api import sync_playwright

BASE = Path(__file__).resolve().parent
TOOL_NAME = "Tinkuy IG"
TOOL_VERSION = "1.2"

SENSITIVE_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization",
                     "x-csrftoken", "x-ig-www-claim"}

DESCRIPCIONES = {
    "captura_pantalla.png": "Captura de pantalla de página completa",
    "pagina_renderizada.html": "DOM crudo de la página al momento de la adquisición (no incluye las imágenes; ver visor_publicacion.html)",
    "publicacion.pdf": "PDF de la página generado por Chromium",
    "texto_visible.txt": "Texto visible de la página",
    "respuestas_http.json": "Listado de respuestas HTTP observadas (URL, estado, tipo, hora)",
    "evidencia.har": "Registro HAR completo (CONTIENE cookies/tokens de sesión: reservado)",
    "evidencia_sanitizada.har": "Registro HAR con cookies y tokens redactados (anexable)",
    "metadata.json": "Metadatos técnicos de la adquisición",
    "grabacion_pantalla.webm": "Grabación de pantalla de la sesión de captura (sin audio)",
}


# ----------------------------------------------------------------- utilidades
def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def iso(d):
    return d.isoformat(timespec="seconds")


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


class Log:
    def __init__(self, path):
        self.path = path
        self.entries = []

    def __call__(self, msg):
        e = {"utc": iso(utc_now()), "accion": msg}
        self.entries.append(e)
        print(f"[{e['utc']}] {msg}")
        self.path.write_text(
            "\n".join(f"{x['utc']}  {x['accion']}" for x in self.entries), encoding="utf-8")


NTP_SERVIDORES = ["time.windows.com", "time.google.com", "time.cloudflare.com", "pool.ntp.org"]


def ntp_offset(server, timeout=2):
    """Diferencia (s) = hora del servidor - hora del equipo, medida por NTP (UDP 123)."""
    try:
        msg = b"\x1b" + 47 * b"\0"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t0 = time.time()
            s.sendto(msg, (server, 123))
            data, _ = s.recvfrom(48)
            t3 = time.time()
        words = struct.unpack("!12I", data)
        server_time = words[10] - 2208988800 + words[11] / 2 ** 32
        return {"metodo": "NTP", "servidor": server,
                "diferencia_segundos": round(server_time - (t0 + t3) / 2, 3),
                "rtt_segundos": round(t3 - t0, 3)}
    except Exception as e:  # sin red / UDP bloqueado
        return {"servidor": server, "error": str(e) or type(e).__name__}


def control_reloj(host):
    """Compara el reloj del equipo con una fuente externa. """
    fallidos = []
    for srv in NTP_SERVIDORES:
        r = ntp_offset(srv)
        if "error" not in r:
            r["intentos_fallidos"] = fallidos
            return r
        fallidos.append(f"{srv}: {r['error']}")
    try:
        t0 = time.time()
        try:
            resp = urlopen(Request(f"https://{host}/", method="HEAD"), timeout=8)
        except HTTPError as e:  # un 4xx también trae cabecera Date
            resp = e
        t3 = time.time()
        fecha = parsedate_to_datetime(resp.headers["Date"]).timestamp()
        return {"metodo": "Cabecera HTTP Date (precisión aprox. ±1 s; NTP/UDP 123 no disponible)",
                "servidor": host, "diferencia_segundos": round(fecha - (t0 + t3) / 2, 3),
                "rtt_segundos": round(t3 - t0, 3), "intentos_fallidos": fallidos}
    except Exception as e:
        return {"error": f"sin NTP ni cabecera HTTP ({e})", "intentos_fallidos": fallidos}


def net_info(host):
    info = {"host": host}
    try:
        info["dns"] = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
    except Exception as e:
        info["dns_error"] = str(e)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                flat = lambda rdns: ", ".join(f"{k}={v}" for rdn in rdns for k, v in rdn)
                info["tls"] = {
                    "version": ss.version(),
                    "sujeto": flat(cert.get("subject", ())),
                    "emisor": flat(cert.get("issuer", ())),
                    "valido_desde": cert.get("notBefore"),
                    "valido_hasta": cert.get("notAfter"),
                    "huella_sha256": hashlib.sha256(ss.getpeercert(True)).hexdigest(),
                }
    except Exception as e:
        info["tls_error"] = str(e)
    try:
        info["ip_publica"] = urlopen("https://api.ipify.org", timeout=5).read().decode()
    except Exception as e:
        info["ip_publica_error"] = str(e)
    return info


def sanitize_har(src, dst):
    har = json.loads(src.read_text(encoding="utf-8"))
    for e in har["log"]["entries"]:
        for part in ("request", "response"):
            p = e[part]
            for h in p.get("headers", []):
                if h["name"].lower() in SENSITIVE_HEADERS:
                    h["value"] = "[REDACTADO]"
            p["cookies"] = [{**c, "value": "[REDACTADO]"} for c in p.get("cookies", [])]
            if "postData" in p:
                p["postData"]["text"] = "[REDACTADO]"
                p["postData"].pop("params", None)
    dst.write_text(json.dumps(har, ensure_ascii=False, indent=1), encoding="utf-8")


def b64_file(path):
    return base64.b64encode(Path(path).read_bytes()).decode()


# -------------------------------------------------------------------- captura
def modo_login(profile):
    print("Se abrirá Chromium. Iniciá sesión MANUALMENTE y luego volvé acá.")
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(str(profile), headless=False,
                                                   viewport={"width": 1280, "height": 900})
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://www.instagram.com/")
        input("Cuando termines de iniciar sesión, presioná Enter para cerrar...")
        ctx.close()
    print("Perfil guardado en:", profile)


def clave_y_rango(url, headers):
    """Quita bytestart/byteend de la URL; devuelve (clave, inicio, total) del fragmento."""
    u = urlsplit(url)
    q = parse_qsl(u.query, keep_blank_values=True)
    d = dict(q)
    inicio = int(d["bytestart"]) if d.get("bytestart", "").isdigit() else None
    total = None
    cr = headers.get("content-range", "")
    if cr.startswith("bytes ") and "-" in cr:
        try:
            rng, tot = cr[6:].split("/")
            inicio = int(rng.split("-")[0])
            total = int(tot) if tot != "*" else None
        except ValueError:
            pass
    q2 = [(k, v) for k, v in q if k not in ("bytestart", "byteend")]
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode(q2), "")), inicio, total


def ensamblar_video(trozos):
    """Reúne fragmentos [(inicio, bytes, total)] en un solo archivo. Devuelve (datos, estado)."""
    if len(trozos) == 1 and trozos[0][0] is None:
        return trozos[0][1], "completo (respuesta única)"
    ordenados = sorted(((i or 0), b, t) for i, b, t in trozos)
    total = next((t for _, _, t in ordenados if t), None)
    buf, fin, huecos = bytearray(), 0, False
    for ini, b, _ in ordenados:
        if ini > fin:
            huecos = True
            buf.extend(b"\0" * (ini - fin))
            fin = ini
        buf[ini:ini + len(b)] = b
        fin = max(fin, ini + len(b))
    if huecos:
        estado = "INCOMPLETO (faltan fragmentos)"
    elif total and fin >= total:
        estado = "completo"
    elif total:
        estado = "INCOMPLETO (faltan fragmentos al final)"
    else:
        estado = "fragmentos contiguos (tamaño total no informado por el servidor)"
    return bytes(buf), estado


JS_VIDEO = """() => {
  const a = document.querySelector('article') || document.body;
  const ar = a.getBoundingClientRect();
  const v = [...document.querySelectorAll('video')].find(v => {
    const r = v.getBoundingClientRect(); const cx = r.left + r.width / 2;
    return r.width > 0 && cx >= ar.left && cx <= ar.right && r.bottom > 0 && r.top < innerHeight;
  });
  if (!v) return null;
  v.muted = true; v.currentTime = 0; v.play().catch(() => {});
  return {dur: isFinite(v.duration) ? v.duration : 0};
}"""


def reproducir_video(page, max_s, log):
    """Si hay un video visible, lo reproduce completo (silenciado) para que se descargue entero."""
    try:
        res = page.evaluate(JS_VIDEO)
    except Exception:
        return
    if not res:
        return
    espera = min((res["dur"] or 10) + 2, max_s)
    log(f"Video detectado; se reproduce durante {espera:.0f} s")
    page.wait_for_timeout(int(espera * 1000))


JS_SLIDE = """() => {
  const a = document.querySelector('article') || document.body;
  const ar = a.getBoundingClientRect();
  const vis = e => { const r = e.getBoundingClientRect(); const cx = r.left + r.width / 2;
    return r.width >= 200 && r.height >= 200 && cx >= ar.left && cx <= ar.right && r.bottom > 0 && r.top < innerHeight; };
  const area = e => { const r = e.getBoundingClientRect(); return r.width * r.height; };
  const video = [...a.querySelectorAll('video')].some(vis);
  const imgs = [...a.querySelectorAll('img')].filter(vis).sort((x, y) => area(y) - area(x));
  return {video: video, src: imgs.length ? (imgs[0].currentSrc || imgs[0].src) : null,
          alt: imgs.length ? imgs[0].alt : null};
}"""

SELECTOR_SIGUIENTE = '[aria-label*="siguiente" i], [aria-label="Next" i]'


def buscar_hijos(obj, hallados):
    """Recorre un JSON buscando publicaciones con carrusel (carousel_media / edge_sidecar_to_children). Me costo un huevo."""
    if isinstance(obj, dict):
        hijos = obj.get("carousel_media")
        if not hijos:
            hijos = (obj.get("edge_sidecar_to_children") or {}).get("edges")
        if isinstance(hijos, list) and hijos:
            hallados.append((obj.get("code") or obj.get("shortcode"), hijos))
        for v in obj.values():
            buscar_hijos(v, hallados)
    elif isinstance(obj, list):
        for v in obj:
            buscar_hijos(v, hallados)


def urls_de_hijo(h):
    """Devuelve (url_imagen, url_video) de mayor resolución para un elemento del carrusel."""
    h = h.get("node", h)
    cands = (h.get("image_versions2") or {}).get("candidates") or []
    mejor = max(cands, key=lambda c: (c.get("width") or 0) * (c.get("height") or 0), default=None)
    img = mejor["url"] if mejor else h.get("display_url")
    if not img and h.get("display_resources"):
        img = h["display_resources"][-1].get("src")
    vv = h.get("video_versions") or []
    if vv:
        vid = max(vv, key=lambda c: (c.get("width") or 0) * (c.get("height") or 0)).get("url")
    else:
        vid = h.get("video_url") if h.get("is_video") else None
    return img, vid


def carrusel_desde_datos(page, ctx, docs, shortcode, out, cfg, log):
    """Lee los datos que la propia página trae con todas las diapositivas y las descarga."""
    fuentes = []
    try:
        fuentes += page.evaluate("""() => [...document.querySelectorAll('script[type="application/json"]')]
                                      .map(s => s.textContent)""")
    except Exception:
        pass
    for r in docs:
        try:
            fuentes.append(r.text())
        except Exception:
            pass
    hallados, con_marca = [], 0
    for t in fuentes:
        if not t:
            continue
        if "carousel_media" in t or "edge_sidecar_to_children" in t:
            con_marca += 1
        try:
            buscar_hijos(json.loads(t.removeprefix("for (;;);")), hallados)
        except ValueError:
            continue
    log(f"Búsqueda de diapositivas en los datos de la página: {len(fuentes)} documentos, "
        f"{con_marca} con datos de carrusel, {len(hallados)} carruseles hallados "
        f"(códigos: {sorted({str(h[0]) for h in hallados})})")
    elegidos = [h for h in hallados if shortcode and h[0] == shortcode]
    if not elegidos:
        return []
    hijos = max(elegidos, key=lambda h: len(h[1]))[1]
    if len(hijos) <= 1:
        return []

    (out / "carrusel").mkdir(exist_ok=True)
    (out / "carrusel" / "datos_carrusel.json").write_text(
        json.dumps(hijos, ensure_ascii=False, indent=1), encoding="utf-8")
    base = urlunsplit(urlsplit(page.url)[:3] + ("", ""))
    detalle = []
    for n, h in enumerate(hijos, 1):
        img, vid = urls_de_hijo(h)
        item = {"n": n, "tipo": "video" if vid else "imagen", "src_url": img or vid, "alt": None,
                "url_pagina": f"{base}?img_index={n}", "captura": None, "imagen": None, "video": None,
                "origen": "datos de la página"}
        if img:
            try:
                resp = ctx.request.get(img, timeout=60000)
                if resp.ok:
                    ct = resp.headers.get("content-type", "image/jpeg")
                    ext = (mimetypes.guess_extension(ct.split(";")[0]) or ".jpg").replace(".jpe", ".jpg")
                    item["imagen"] = f"carrusel/slide_{n:02d}_imagen{ext}"
                    (out / item["imagen"]).write_bytes(resp.body())
            except Exception as e:
                log(f"No se pudo descargar la imagen de la diapositiva {n}: {e}")
        if vid:
            try:
                resp = ctx.request.get(vid, timeout=120000)
                if resp.ok:
                    item["video"] = f"carrusel/slide_{n:02d}_video.mp4"
                    (out / item["video"]).write_bytes(resp.body())
            except Exception as e:
                log(f"No se pudo descargar el video de la diapositiva {n}: {e}")
        log(f"Diapositiva {n} ({item['tipo']}): imagen {'sí' if item['imagen'] else 'no'}"
            f"{', video ' + ('sí' if item['video'] else 'no') if vid else ''}")
        detalle.append(item)
    if not any(d["imagen"] or d["video"] for d in detalle):
        shutil.rmtree(out / "carrusel", ignore_errors=True)
        return []
    log(f"Carrusel obtenido desde los datos de la página: {len(detalle)} diapositivas")
    return detalle


def guardar_diapositiva(page, ctx, out, i, cfg, log):
    """Guarda la diapositiva visible: captura de pantalla + imagen original. Devuelve (item, huella)."""
    try:
        est = page.evaluate(JS_SLIDE)
    except Exception:
        est = {"video": False, "src": None, "alt": None}
    src = est.get("src")
    item = {"n": i, "tipo": "video" if est.get("video") else "imagen", "src_url": src,
            "alt": est.get("alt"), "url_pagina": page.url,
            "captura": f"carrusel/slide_{i:02d}.png", "imagen": None}
    ruta = out / item["captura"]
    try:
        page.locator("article").first.screenshot(path=str(ruta), timeout=5000)
    except Exception:
        page.screenshot(path=str(ruta))
    huella = None
    if src and item["tipo"] == "imagen":
        try:
            resp = ctx.request.get(src, timeout=30000)
            if resp.ok:
                cuerpo = resp.body()
                ct = resp.headers.get("content-type", "image/jpeg")
                ext = (mimetypes.guess_extension(ct.split(";")[0]) or ".jpg").replace(".jpe", ".jpg")
                item["imagen"] = f"carrusel/slide_{i:02d}_imagen{ext}"
                (out / item["imagen"]).write_bytes(cuerpo)
                huella = hashlib.sha256(cuerpo).hexdigest()
        except Exception as e:
            log(f"No se pudo descargar la imagen original de la diapositiva {i}: {e}")
    return item, huella or sha256_file(ruta)


def descartar_diapositiva(out, item):
    for k in ("captura", "imagen"):
        if item.get(k):
            (out / item[k]).unlink(missing_ok=True)


def cerrar_carrusel(out, detalle, log):
    if len(detalle) <= 1:  # no era un carrusel
        shutil.rmtree(out / "carrusel", ignore_errors=True)
        return []
    log(f"Carrusel recorrido: {len(detalle)} diapositivas")
    return detalle


def recorrer_carrusel_por_url(page, ctx, out, cfg, log):
    """Instagram identifica cada diapositiva con ?img_index=N: se visita cada URL en orden."""
    (out / "carrusel").mkdir(exist_ok=True)
    u = urlsplit(page.url)
    detalle, vistos = [], set()
    for n in range(1, cfg.get("max_slides", 30) + 1):
        url_n = urlunsplit((u.scheme, u.netloc, u.path, f"img_index={n}", ""))
        try:
            page.goto(url_n, wait_until="domcontentloaded", timeout=60000)
        except Exception as e:
            log(f"No se pudo abrir {url_n}: {e}")
            break
        try:
            page.wait_for_load_state("networkidle", timeout=8000)
        except Exception:
            pass
        page.wait_for_timeout(2000)
        reproducir_video(page, cfg.get("segundos_max_video", 120), log)
        item, huella = guardar_diapositiva(page, ctx, out, n, cfg, log)
        if not item["src_url"] and item["tipo"] != "video":
            log(f"{url_n}: no se encontró imagen; fin del recorrido")
            descartar_diapositiva(out, item)
            break
        if huella in vistos:
            log(f"{url_n}: repite una diapositiva anterior; fin del carrusel")
            descartar_diapositiva(out, item)
            break
        vistos.add(huella)
        detalle.append(item)
        log(f"Diapositiva {n} ({item['tipo']}) desde {url_n}; imagen original: {'sí' if item['imagen'] else 'no'}")
    return cerrar_carrusel(out, detalle, log)


def recorrer_carrusel(page, ctx, out, cfg, log):
    """Respaldo: avanza con el botón «Siguiente» de la publicación."""
    (out / "carrusel").mkdir(exist_ok=True)
    art = page.locator("article").first
    sig = art.locator(SELECTOR_SIGUIENTE)
    detalle, vistos = [], set()
    for i in range(1, cfg.get("max_slides", 30) + 1):
        try:
            art.hover(timeout=2000)  # algunos controles solo aparecen al pasar el mouse
        except Exception:
            pass
        reproducir_video(page, cfg.get("segundos_max_video", 120), log)
        item, huella = guardar_diapositiva(page, ctx, out, i, cfg, log)
        if huella in vistos:
            log(f"La diapositiva {i} repite la anterior: se terminó el carrusel")
            descartar_diapositiva(out, item)
            break
        vistos.add(huella)
        detalle.append(item)
        log(f"Diapositiva {i} ({item['tipo']}); imagen original: {'sí' if item['imagen'] else 'no'}")
        try:
            hay = sig.count() > 0 and sig.first.is_visible()
        except Exception:
            hay = False
        if not hay:
            log("No hay botón «Siguiente» visible: fin del carrusel")
            break
        try:
            sig.first.click(timeout=3000)
        except Exception as e:
            log(f"No se pudo avanzar con «Siguiente»: {e}")
            break
        page.wait_for_timeout(1800)
    return cerrar_carrusel(out, detalle, log)


def obtener_carrusel(page, ctx, out, cfg, log):
    """Método principal; deja la página en la URL original."""
    url_base = page.url
    detalle = recorrer_carrusel_por_url(page, ctx, out, cfg, log)
    if not detalle:
        log("El recorrido por img_index no produjo un carrusel; se prueba con el botón «Siguiente»")
        if page.url != url_base:
            page.goto(url_base, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(2500)
        detalle = recorrer_carrusel(page, ctx, out, cfg, log)
    if page.url != url_base:
        page.goto(url_base, wait_until="domcontentloaded", timeout=60000)
        try:
            page.wait_for_load_state("networkidle", timeout=8000)
        except Exception:
            pass
        page.wait_for_timeout(2000)
        log("Se vuelve a la URL original de la publicación")
    return detalle


def capturar(url, out, profile, cfg, log):
    (out / "media").mkdir(parents=True, exist_ok=True)
    respuestas, pendientes, docs = [], [], []
    meta = {"url_solicitada": url, "carrusel": [], "carrusel_detalle": [], "videos": [], "grabacion": None}
    grabar = cfg.get("grabar_pantalla", True)
    extra = {"record_video_dir": str(out / "_video"), "record_video_size": {"width": 1366, "height": 900}} if grabar else {}

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            str(profile), headless=True, locale="es-AR",
            viewport={"width": 1366, "height": 900},
            record_har_path=str(out / "evidencia.har"), record_har_content="embed", **extra)
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        meta["user_agent"] = page.evaluate("navigator.userAgent")
        meta["version_playwright"] = version("playwright")

        def on_response(r):
            ct = r.headers.get("content-type", "")
            respuestas.append({"utc": iso(utc_now()), "url": r.url, "estado": r.status, "content_type": ct})
            if ct.startswith(("image/", "video/")):
                pendientes.append((r, ct))
            elif "json" in ct:
                docs.append(r)

        page.on("response", on_response)

        log(f"Navegando a {url}")
        page.goto(url, wait_until="domcontentloaded", timeout=60000)
        try:
            page.wait_for_load_state("networkidle", timeout=cfg["segundos_espera_red"] * 1000)
        except Exception:
            log("La red no llegó a estado inactivo; se continúa con la captura")
        for i in range(cfg["cantidad_scroll"]):
            page.mouse.wheel(0, 1200)
            page.wait_for_timeout(1000)
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1500)
        meta["url_final"] = page.url
        meta["titulo_pagina"] = page.title()
        log(f"Carga completa. URL final: {page.url}")

        # carrusel y/o video: recorrer y reproducir para forzar la descarga de todo el contenido
        m_ = re.search(r"/(?:p|reel|tv)/([^/?#]+)", page.url)
        meta["carrusel_detalle"] = carrusel_desde_datos(
            page, ctx, docs, m_.group(1) if m_ else None, out, cfg, log)
        if not meta["carrusel_detalle"]:
            log("No se obtuvo el carrusel desde los datos de la página; se prueba recorrer la interfaz")
            meta["carrusel_detalle"] = obtener_carrusel(page, ctx, out, cfg, log)
        meta["carrusel"] = [d["captura"] for d in meta["carrusel_detalle"] if d.get("captura")]
        for d in meta["carrusel_detalle"]:
            if d.get("video"):
                meta["videos"].append({"archivo": d["video"], "bytes": (out / d["video"]).stat().st_size,
                                       "fragmentos": 1, "estado": "completo (descarga directa del archivo)",
                                       "url_origen": d["src_url"]})
        if not meta["carrusel"]:
            reproducir_video(page, cfg.get("segundos_max_video", 120), log)
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        page.screenshot(path=str(out / "captura_pantalla.png"), full_page=True)
        log("Captura de pantalla guardada")
        (out / "pagina_renderizada.html").write_text(page.content(), encoding="utf-8")
        log("DOM renderizado guardado")
        (out / "texto_visible.txt").write_text(page.inner_text("body"), encoding="utf-8")
        page.pdf(path=str(out / "publicacion.pdf"), format="A4", print_background=True)
        log("PDF de la página generado")

        # medios: imágenes completas; videos reensamblados a partir de sus fragmentos
        vistos, medios, trozos = set(), [], {}
        for r, ct in pendientes:
            try:
                body = r.body()
            except Exception:
                continue
            if ct.startswith("video/"):
                clave, ini, tot = clave_y_rango(r.url, r.headers)
                trozos.setdefault(clave, []).append((ini, body, tot))
                continue
            h = hashlib.sha256(body).hexdigest()
            if h in vistos:
                continue
            vistos.add(h)
            ext = (mimetypes.guess_extension(ct.split(";")[0]) or ".bin").replace(".jpe", ".jpg")
            name = f"{len(medios) + 1:04d}_{h[:12]}{ext}"
            (out / "media" / name).write_bytes(body)
            medios.append({"archivo": f"media/{name}", "url_origen": r.url, "content_type": ct, "bytes": len(body)})
        for clave, lista in trozos.items():
            datos, estado = ensamblar_video(lista)
            h = hashlib.sha256(datos).hexdigest()
            if h in vistos:
                continue
            vistos.add(h)
            name = f"{len(medios) + 1:04d}_{h[:12]}.mp4"
            (out / "media" / name).write_bytes(datos)
            m = {"archivo": f"media/{name}", "url_origen": clave, "content_type": "video/mp4",
                 "bytes": len(datos), "fragmentos": len(lista), "estado": estado}
            medios.append(m)
            meta["videos"].append(m)
            log(f"Video reensamblado ({len(lista)} fragmentos): {estado}")
        log(f"Medios recuperados: {len(medios)}")
        meta["medios"] = medios

        (out / "respuestas_http.json").write_text(
            json.dumps(respuestas, ensure_ascii=False, indent=1), encoding="utf-8")
        ctx.close()  # vuelca el HAR y la grabación a disco

    if grabar:
        webm = list((out / "_video").glob("*.webm"))
        if webm:
            shutil.move(str(webm[0]), str(out / "grabacion_pantalla.webm"))
            meta["grabacion"] = "grabacion_pantalla.webm"
            log("Grabación de pantalla guardada")
        shutil.rmtree(out / "_video", ignore_errors=True)

    sanitize_har(out / "evidencia.har", out / "evidencia_sanitizada.har")
    log("HAR completo y HAR sanitizado guardados")
    return meta


# -------------------------------------------------------------------- informes
def render(env, template, ctx_vars, out_html, out_pdf, log, formato="ambos"):
    """formato: 'pdf' (solo PDF), 'html' (solo HTML) o 'ambos'."""
    if formato not in ("pdf", "html", "ambos"):
        formato = "ambos"
    out_html.write_text(env.get_template(template).render(**ctx_vars), encoding="utf-8")
    if formato == "html":
        log(f"Generado {out_html.name}")
        return
    pie = ctx_vars["cfg"].get("pie", "")
    opts = dict(format="A4", print_background=True,
                margin={"top": "18mm", "bottom": "20mm", "left": "15mm", "right": "15mm"})
    if pie:
        opts.update(
            display_header_footer=True, header_template="<span></span>",
            footer_template=('<div style="width:100%;font-size:9px;color:#555;text-align:center;'
                             'font-family:Arial,sans-serif;">' + html.escape(pie) +
                             ' &nbsp;|&nbsp; Página <span class="pageNumber"></span> de '
                             '<span class="totalPages"></span></div>'))
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page()
        pg.goto(out_html.resolve().as_uri(), wait_until="load")
        pg.pdf(path=str(out_pdf), **opts)
        b.close()
    if formato == "pdf":
        out_html.unlink()
        log(f"Generado {out_pdf.name}")
    else:
        log(f"Generados {out_html.name} y {out_pdf.name}")


def listar_archivos(out, excluir=()):
    res = []
    for f in sorted(out.rglob("*")):
        if f.is_file() and f.name not in excluir and f.name != "registro_acciones.txt":
            rel = f.relative_to(out).as_posix()
            desc = DESCRIPCIONES.get(rel, "Medio recuperado de las respuestas HTTP" if rel.startswith("media/") else (("Datos de la página con los medios del carrusel (origen de las URL)" if rel.endswith("datos_carrusel.json") else "Video original de la diapositiva del carrusel" if "_video" in rel else "Imagen original de la diapositiva del carrusel" if "_imagen" in rel else "Captura de pantalla de la diapositiva del carrusel") if rel.startswith("carrusel/") else ""))
            res.append({"ruta": rel, "bytes": f.stat().st_size, "sha256": sha256_file(f), "descripcion": desc})
    return res


def main():
    ap = argparse.ArgumentParser(description=TOOL_NAME)
    ap.add_argument("url", nargs="?", help="URL de la publicación")
    ap.add_argument("--config", default=str(BASE / "config.json"))
    ap.add_argument("--salida", default="evidencias", help="carpeta base de salida")
    ap.add_argument("--login", action="store_true", help="abrir Chromium para iniciar sesión manualmente")
    ap.add_argument("--autenticada", action="store_true", help="dejar constancia de sesión autenticada")
    ap.add_argument("--expediente")
    ap.add_argument("--operador")
    ap.add_argument("--cargo", help="cargo/título del operador (ej. Perito informático forense)")
    ap.add_argument("--lugar", help="lugar de la adquisición, para el acta")
    a = ap.parse_args()

    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    if a.expediente:
        cfg["expediente"] = a.expediente
    if a.operador:
        cfg["operador"] = a.operador
    if a.cargo:
        cfg["cargo_operador"] = a.cargo
    if a.lugar:
        cfg["lugar"] = a.lugar
    profile = (BASE / cfg["perfil_chromium"]).resolve()

    if a.login:
        return modo_login(profile)
    if not a.url:
        ap.error("falta la URL (o usá --login)")

    t0 = utc_now()
    out = Path(a.salida) / f"TinkuyIG_{t0:%Y%m%d_%H%M%S}Z"
    out.mkdir(parents=True, exist_ok=True)
    log = Log(out / "registro_acciones.txt")
    log(f"Inicio de adquisición ({TOOL_NAME} v{TOOL_VERSION})")

    host = urlparse(a.url).hostname or "www.instagram.com"
    ntp = control_reloj(host)
    log(f"Control de reloj: {ntp}")
    net = net_info(host)
    log("Datos de red y certificado TLS registrados")

    meta = capturar(a.url, out, profile, cfg, log)
    t1 = utc_now()
    meta.update({
        "herramienta": f"{TOOL_NAME} v{TOOL_VERSION}",
        "inicio_utc": iso(t0), "fin_utc": iso(t1),
        "inicio_local": t0.astimezone().isoformat(timespec="seconds"),
        "sistema": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": sys.version.split()[0],
        "equipo": socket.gethostname(),
        "sesion_autenticada": a.autenticada,
        "ntp": ntp, "red": net,
    })
    (out / "metadata.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")

    # 1) hashes de la evidencia -> manifiesto
    evidencia = listar_archivos(out)
    manifiesto = {"herramienta": meta["herramienta"], "url": a.url, "inicio_utc": meta["inicio_utc"],
                  "archivos": evidencia}
    (out / "manifest.json").write_text(json.dumps(manifiesto, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest_sha = sha256_file(out / "manifest.json")
    log(f"Manifiesto generado. SHA-256 del manifiesto: {manifest_sha}")

    # 2) informe y acta (HTML personalizable + PDF)
    min_b = cfg["miniatura_minimo_bytes"]
    miniaturas = [m for m in meta["medios"] if m["content_type"].startswith("image/") and m["bytes"] >= min_b] \
        if cfg["mostrar_miniaturas"] else []
    logo = ""
    if cfg.get("logo") and (BASE / cfg["logo"]).exists():
        mt = mimetypes.guess_type(cfg["logo"])[0] or "image/png"
        logo = f"data:{mt};base64,{b64_file(BASE / cfg['logo'])}"
    vars_ = dict(cfg=cfg, m=meta, files=evidencia, thumbs=miniaturas, log=log.entries,
                 manifest_sha=manifest_sha, logo=logo,
                 screenshot="data:image/png;base64," + b64_file(out / "captura_pantalla.png"))
    env = Environment(loader=FileSystemLoader(BASE / "templates"), autoescape=select_autoescape(["html", "j2"]))
    render(env, "informe.html.j2", vars_, out / "informe.html", out / "informe.pdf", log,
           cfg.get("formato_informe", "ambos"))
    render(env, "acta.html.j2", vars_, out / "acta_adquisicion.html", out / "acta_adquisicion.pdf", log,
           cfg.get("formato_acta", "ambos"))

    galeria = meta["carrusel_detalle"] or [
        {"n": n, "tipo": "imagen", "imagen": t["archivo"], "captura": None}
        for n, t in enumerate([x for x in meta["medios"] if x["content_type"].startswith("image/")
                               and x["bytes"] >= min_b], 1)]
    texto = (out / "texto_visible.txt").read_text(encoding="utf-8", errors="replace")
    (out / "visor_publicacion.html").write_text(
        env.get_template("visor.html.j2").render(
            **vars_, galeria=galeria, texto=texto, sha={f["ruta"]: f["sha256"] for f in evidencia}),
        encoding="utf-8")
    log("Visor de la publicación generado (visor_publicacion.html)")

    # 3) sumas de verificación finales de TODO el paquete
    log("Cálculo de SHA-256 final del paquete")
    sums = "\n".join(f"{sha256_file(f)}  {f.relative_to(out).as_posix()}"
                     for f in sorted(out.rglob("*")) if f.is_file() and f.name != "SHA256SUMS.txt")
    (out / "SHA256SUMS.txt").write_text(sums + "\n", encoding="utf-8")
    print("\n=== Adquisición finalizada ===")
    print("Carpeta:", out.resolve())
    print("SHA-256 del manifiesto:", manifest_sha)


if __name__ == "__main__":
    main()
