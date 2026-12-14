"""Publicador: sube una pieza aprobada a YouTube solo por la YouTube Data API v3 (sin pasos manuales).

Uso:
  python tools/publicar.py --autorizar                       abre el navegador una sola vez y guarda el token
  python tools/publicar.py <carpeta_pieza> --simular         valida y muestra lo que subiria, sin red
  python tools/publicar.py <carpeta_pieza>                   sube privado + publishAt (proxima hora pico, 10:00 ET)
  python tools/publicar.py <carpeta_pieza> --publicar-en 2026-12-20T15:00:00Z
  python tools/publicar.py <carpeta_pieza> --publico         sube y publica de inmediato (sin publishAt)

Exige: revision.json aprobado, etapa jeison aprobada en comite.json, hash del video igual al revisado y la
pieza sin publicar antes. Guia de configuracion: docs/guia-api-youtube.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import random
import socket
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comun import DB, MEDIA, OFICINA, RAIZ, db  # noqa: E402
from comite import ORDEN, registrar, vigentes  # noqa: E402

SECRETOS = OFICINA / "secrets"   # misma carpeta que .env (fuera de OneDrive)
CLIENT_SECRET = SECRETOS / "client_secret.json"
TOKEN = SECRETOS / "youtube_token.json"
SCOPES = [
    "https://www.googleapis.com/auth/youtube.upload",
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/yt-analytics.readonly",
]
LOG_CUOTA = RAIZ / "data" / "cuota_youtube.jsonl"
CUPOS = RAIZ / "config" / "cupos.yaml"
CUOTA_DIARIA = 10_000          # por defecto de Google; config/cupos.yaml puede cambiarlo (cuota_diaria)
# Fuente: developers.google.com/youtube/data/determine_quota_cost. videos.insert NO consume las 10.000 unidades:
# tiene cupo propio (1 por llamada, 100 subidas/dia por proyecto). Lo demas si descuenta de las unidades diarias.
COSTO = {"videos.insert": 0, "captions.insert": 400, "thumbnails.set": 50, "videos.update": 50}
SUBIDAS_DIARIAS = 100          # cupo propio de videos.insert; config/cupos.yaml puede cambiarlo (subidas_diarias)
HORA_PICO_ET = "10:00"          # config/oficina.yaml, publicador.horario (si no hay config/cupos.yaml)
REINTENTOS = 8
CHUNK = 8 * 1024 * 1024


def ahora() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def zona(nombre: str):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(nombre)
    except Exception:  # sin tzdata en Windows: respaldo con desfase fijo
        return dt.timezone(dt.timedelta(hours=-5 if nombre == "America/New_York" else -8))


# ----------------------------------------------------------------------------- cuota

def config_cupos() -> dict:
    if CUPOS.exists():
        import yaml
        return yaml.safe_load(CUPOS.read_text(encoding="utf-8")) or {}
    return {}


def dia_cuota(t: dt.datetime) -> str:
    """La cuota de YouTube se reinicia a medianoche, hora del Pacifico."""
    return t.astimezone(zona("America/Los_Angeles")).strftime("%Y-%m-%d")


def cuota_usada_hoy() -> int:
    """Unidades gastadas hoy (dia Pacifico). videos.insert cuenta 0: tiene su cupo aparte (subidas_hoy)."""
    if not LOG_CUOTA.exists():
        return 0
    hoy = dia_cuota(ahora())
    total = 0
    for linea in LOG_CUOTA.read_text(encoding="utf-8").splitlines():
        if linea.strip():
            e = json.loads(linea)
            if e.get("dia_pacifico") == hoy and e.get("metodo") != "videos.insert":
                total += e.get("unidades", 0)
    return total


def subidas_hoy() -> int:
    """Llamadas a videos.insert hechas hoy (dia Pacifico); cupo aparte del de unidades."""
    if not LOG_CUOTA.exists():
        return 0
    hoy = dia_cuota(ahora())
    n = 0
    for linea in LOG_CUOTA.read_text(encoding="utf-8").splitlines():
        if linea.strip():
            e = json.loads(linea)
            if e.get("dia_pacifico") == hoy and e.get("metodo") == "videos.insert":
                n += 1
    return n


def anotar_cuota(metodo: str, pieza_id: str, ok: bool, detalle: str = "") -> None:
    unidades = COSTO[metodo]
    LOG_CUOTA.parent.mkdir(parents=True, exist_ok=True)
    e = {"cuando": ahora().isoformat(timespec="seconds"), "dia_pacifico": dia_cuota(ahora()), "metodo": metodo,
         "unidades": unidades, "pieza_id": pieza_id, "ok": ok, "detalle": detalle[:200]}
    if metodo == "videos.insert":
        e["subidas"] = 1  # cupo propio: 1 unidad por llamada, 100 por dia
    with LOG_CUOTA.open("a", encoding="utf-8") as f:
        f.write(json.dumps(e, ensure_ascii=False) + "\n")


# ----------------------------------------------------------------------------- OAuth

def autorizar() -> None:
    from google_auth_oauthlib.flow import InstalledAppFlow
    if not CLIENT_SECRET.exists():
        raise SystemExit(f"Falta {CLIENT_SECRET}. Sigue docs/guia-api-youtube.md (cliente OAuth 'App de escritorio').")
    flujo = InstalledAppFlow.from_client_secrets_file(str(CLIENT_SECRET), SCOPES)
    cred = flujo.run_local_server(port=0, prompt="consent", access_type="offline")
    SECRETOS.mkdir(parents=True, exist_ok=True)
    TOKEN.write_text(cred.to_json(), encoding="utf-8")
    print(f"Token guardado en {TOKEN}. Desde ahora se refresca solo.")


def credenciales():
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    if not TOKEN.exists():
        raise SystemExit(f"No hay token en {TOKEN}. Corre una sola vez: python tools/publicar.py --autorizar")
    # Sin forzar SCOPES: el refresco pide solo los permisos que Jeison concedio (pedir uno extra da invalid_scope).
    # El token del 2026-12-14 no trae youtube.force-ssl (subir subtitulos .srt); si hace falta, corre --autorizar.
    cred = Credentials.from_authorized_user_file(str(TOKEN))
    if not cred.valid:
        if cred.refresh_token:
            try:
                cred.refresh(Request())
            except Exception as e:
                raise SystemExit(f"No se pudo refrescar el token ({e}). Si la app esta en modo 'Testing' caduca a los "
                                 "7 dias: pasa a produccion y corre --autorizar de nuevo (docs/guia-api-youtube.md).")
            TOKEN.write_text(cred.to_json(), encoding="utf-8")
        else:
            raise SystemExit("Token sin refresh_token: corre python tools/publicar.py --autorizar")
    return cred


# ----------------------------------------------------------------------------- validacion

def sha256(ruta: Path) -> str:
    h = hashlib.sha256()
    with ruta.open("rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest().upper()


def leer_json(ruta: Path) -> dict:
    return json.loads(ruta.read_text(encoding="utf-8-sig"))


def fila_publicacion(pieza_id: str):
    con = sqlite3.connect(DB)
    try:
        return con.execute("SELECT youtube_id, publicar_en, estado FROM publicaciones WHERE pieza_id=?",
                           (pieza_id,)).fetchone()
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


def validar(carpeta: Path) -> tuple[dict, list[str], list[str]]:
    """Devuelve (contexto, bloqueos, avisos). Si hay bloqueos no se sube nada."""
    bloqueos: list[str] = []
    avisos: list[str] = []
    ctx: dict = {"carpeta": carpeta, "pieza_id": carpeta.name}
    pub_ruta, rev_ruta = carpeta / "publicacion.json", carpeta / "revision.json"
    if not pub_ruta.exists():
        bloqueos.append("falta publicacion.json (paquete de metadatos)")
        return ctx, bloqueos, avisos
    pub = leer_json(pub_ruta)
    ctx["pub"] = pub

    # 1. revision.json aprobado
    rev = None
    if not rev_ruta.exists():
        bloqueos.append("falta revision.json")
    else:
        rev = leer_json(rev_ruta)
        if rev.get("aprobado") is not True:
            bloqueos.append(f"revision.json no esta aprobado (ronda {rev.get('ronda')})")
    ctx["rev"] = rev

    # 2. Comite: etapas previas a publicador (incluida jeison) aprobadas y vigentes
    vig = vigentes(leer_json(carpeta / "comite.json")["etapas"]) if (carpeta / "comite.json").exists() else {}
    if not vig:
        bloqueos.append("falta comite.json")
    for m in ORDEN[:ORDEN.index("publicador")]:
        if not (vig.get(m) and vig[m]["aprobado"]):
            bloqueos.append(f"Comite: etapa '{m}' sin aprobacion vigente")
    ctx["comite_publicador"] = vig.get("publicador")

    # 3. hash del video = el del paquete = el revisado
    ruta_video = Path(pub.get("video", {}).get("ruta", ""))
    esperado = pub.get("video", {}).get("sha256", "").upper()
    if not ruta_video.is_file():
        bloqueos.append(f"no existe el video del paquete: {ruta_video}")
    else:
        real = sha256(ruta_video)
        ctx["video"], ctx["sha256"] = ruta_video, real
        if real != esperado:
            bloqueos.append(f"hash del video ({real[:8]}...{real[-6:]}) distinto al de publicacion.json ({esperado[:8]}...)")
        if rev_ruta.exists() and real not in rev_ruta.read_text(encoding="utf-8").upper():
            bloqueos.append("el hash del video no figura en revision.json: el revisor no reviso este archivo")
        jei = vig.get("jeison")
        if jei and real[:8] not in jei["entregable"].upper():
            bloqueos.append("el hash del video no coincide con el entregable aprobado por jeison")

    # 4. ya publicada
    fila = fila_publicacion(ctx["pieza_id"])
    ctx["fila"] = fila
    if fila and fila[0] and fila[2] in ("publicado", "programado"):
        bloqueos.append(f"YA PUBLICADA: youtube_id={fila[0]}, estado={fila[2]}, publicar_en={fila[1]}. No se vuelve a subir")
    elif fila and fila[0] and fila[2] == "subido_parcial":
        avisos.append(f"subida previa incompleta (id {fila[0]}): se omite videos.insert y se completan miniatura/subtitulos")
    pubd = ctx["comite_publicador"]
    if pubd and pubd["aprobado"] and not (fila and fila[2] == "subido_parcial"):
        bloqueos.append(f"Comite: la etapa publicador ya esta aprobada ({pubd['entregable']})")

    # 5. metadatos
    titulo, desc, tags = pub.get("titulo", ""), pub.get("descripcion", ""), pub.get("tags", [])
    if not titulo or len(titulo) > 100:
        bloqueos.append("titulo vacio o de mas de 100 caracteres")
    if rev and rev.get("descripcion_final") and rev["descripcion_final"] != desc:
        bloqueos.append("la descripcion de publicacion.json difiere de descripcion_final de revision.json")
    if len(desc.encode("utf-8")) > 5000:
        bloqueos.append("descripcion de mas de 5000 bytes")
    if sum(len(t) + 1 for t in tags) > 500:
        bloqueos.append("etiquetas de mas de 500 caracteres en total")
    if "<" in titulo + desc or ">" in titulo + desc:
        bloqueos.append("titulo o descripcion con '<' o '>' (la API los rechaza)")
    for t in ("Visuals include AI", "Narration voice generated with AI"):
        if t not in desc:
            avisos.append(f"la descripcion no contiene la divulgacion de IA '{t}'")

    guion = carpeta / "guion.json"
    ctx["idioma"] = (leer_json(guion).get("idioma") if guion.exists() else None) or pub.get("idioma", "en")
    sintetico = (rev or {}).get("containsSyntheticMedia")
    if sintetico is None:
        sintetico = pub.get("contenido_alterado", {}).get("valor")
    ctx["sintetico"] = bool(sintetico)

    # 6. extras
    for nombre in ("miniatura", "thumbnail"):
        for ext in (".png", ".jpg", ".jpeg"):
            if (carpeta / (nombre + ext)).exists() and "miniatura" not in ctx:
                ctx["miniatura"] = carpeta / (nombre + ext)
    if "miniatura" in ctx and ctx["miniatura"].stat().st_size > 2 * 1024 * 1024:
        bloqueos.append("la miniatura pesa mas de 2 MB")
    srt = sorted(carpeta.glob("*.srt"))
    if srt:
        ctx["srt"] = srt[0]
    return ctx, bloqueos, avisos


def proxima_hora_pico() -> dt.datetime:
    cfg = config_cupos()
    hora = str(cfg.get("hora_pico", HORA_PICO_ET))
    nombre_zona = cfg.get("zona", "America/New_York")
    z = zona(nombre_zona)
    h, m = (int(x) for x in hora.split(":"))
    ahora_local = ahora().astimezone(z)
    objetivo = ahora_local.replace(hour=h, minute=m, second=0, microsecond=0)
    if objetivo <= ahora_local + dt.timedelta(minutes=30):
        objetivo += dt.timedelta(days=1)
    return objetivo.astimezone(dt.timezone.utc)


def parsear_fecha(texto: str) -> dt.datetime:
    t = dt.datetime.fromisoformat(texto.replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=zona("America/New_York"))  # sin zona: hora del Este
    return t.astimezone(dt.timezone.utc)


def cuerpo_video(ctx: dict, publicar_en: dt.datetime | None) -> dict:
    pub = ctx["pub"]
    estado = {
        "selfDeclaredMadeForKids": False,
        "containsSyntheticMedia": ctx["sintetico"],
        "embeddable": True,
        "license": "youtube",
        "publicStatsViewable": True,
    }
    if publicar_en:
        estado["privacyStatus"] = "private"
        estado["publishAt"] = publicar_en.strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        estado["privacyStatus"] = "public"
    return {
        "snippet": {
            "title": pub["titulo"],
            "description": pub["descripcion"],
            "tags": pub.get("tags", []),
            "categoryId": str(pub.get("categoria", 28)),
            "defaultLanguage": ctx["idioma"],
            "defaultAudioLanguage": ctx["idioma"],
        },
        "status": estado,
    }


# ----------------------------------------------------------------------------- llamadas con reintentos

def con_reintentos(fn, descripcion: str):
    from googleapiclient.errors import HttpError
    for intento in range(REINTENTOS):
        try:
            return fn()
        except HttpError as e:
            codigo = e.resp.status
            if codigo in (500, 502, 503, 504) and intento < REINTENTOS - 1:
                pausa = min(2 ** intento, 64) + random.random()
                print(f"  {descripcion}: HTTP {codigo}, reintento {intento + 1}/{REINTENTOS} en {pausa:.0f} s")
                time.sleep(pausa)
                continue
            if codigo == 403 and b"quotaExceeded" in (e.content or b""):
                raise SystemExit("Cuota diaria agotada (quotaExceeded). Se reinicia a medianoche, hora del Pacifico.")
            raise
        except (ConnectionError, TimeoutError, socket.timeout, OSError) as e:
            if intento == REINTENTOS - 1:
                raise
            pausa = min(2 ** intento, 64) + random.random()
            print(f"  {descripcion}: {type(e).__name__}, reintento {intento + 1}/{REINTENTOS} en {pausa:.0f} s")
            time.sleep(pausa)


def subir_video(yt, ctx: dict, cuerpo: dict) -> str:
    from googleapiclient.http import MediaFileUpload
    medio = MediaFileUpload(str(ctx["video"]), mimetype="video/mp4", chunksize=CHUNK, resumable=True)
    peticion = yt.videos().insert(part="snippet,status", body=cuerpo, media_body=medio,
                                  notifySubscribers=False)
    respuesta = None
    while respuesta is None:
        estado, respuesta = con_reintentos(peticion.next_chunk, "videos.insert")
        if estado:
            print(f"  subiendo... {int(estado.progress() * 100)} %")
    return respuesta["id"]


def guardar_bd(pieza_id: str, yt_id: str, publicar_en: str | None, estado: str, piezas_estado: str | None = None,
               titulo: str | None = None) -> None:
    con = db()
    con.execute("INSERT INTO publicaciones(pieza_id, youtube_id, publicar_en, estado) VALUES(?,?,?,?) "
                "ON CONFLICT(pieza_id) DO UPDATE SET youtube_id=excluded.youtube_id, "
                "publicar_en=excluded.publicar_en, estado=excluded.estado",
                (pieza_id, yt_id, publicar_en, estado))
    if piezas_estado:
        con.execute("UPDATE piezas SET estado=?, titulo=COALESCE(?, titulo) WHERE id=?", (piezas_estado, titulo, pieza_id))
    con.commit()
    con.close()


# ----------------------------------------------------------------------------- principal

def publicar(carpeta: Path, publicar_en_txt: str | None, publico: bool, simular: bool) -> int:
    ctx, bloqueos, avisos = validar(carpeta)
    print(f"Pieza: {ctx['pieza_id']}")
    for a in avisos:
        print(f"  AVISO: {a}")
    if bloqueos:
        print("NO SE SUBE. Bloqueos:")
        for b in bloqueos:
            print(f"  - {b}")
        return 1
    print("Validacion OK: revision aprobada, Comite hasta jeison aprobado, hash igual al revisado, sin publicar antes.")

    if publico:
        publicar_en = None
    elif publicar_en_txt:
        publicar_en = parsear_fecha(publicar_en_txt)
    else:
        publicar_en = proxima_hora_pico()
    if publicar_en and publicar_en < ahora() + dt.timedelta(minutes=15):
        print(f"NO SE SUBE: publishAt {publicar_en.isoformat()} debe ser futuro (al menos 15 min).")
        return 1

    cuerpo = cuerpo_video(ctx, publicar_en)
    parcial = ctx["fila"] and ctx["fila"][2] == "subido_parcial"
    plan = [] if parcial else ["videos.insert"]
    if "miniatura" in ctx:
        plan.append("thumbnails.set")
    if "srt" in ctx:
        plan.append("captions.insert")
    necesaria = sum(COSTO[m] for m in plan)
    limite = int(config_cupos().get("cuota_diaria", CUOTA_DIARIA))
    usada = cuota_usada_hoy()
    tope_subidas = int(config_cupos().get("subidas_diarias", SUBIDAS_DIARIAS))
    subidas = subidas_hoy()
    nuevas = 0 if parcial else 1
    print(f"Cuota: unidades usadas hoy {usada}, necesarias {necesaria} ({', '.join(plan)}), limite {limite}. "
          f"Subidas (cupo propio de videos.insert) hoy {subidas}/{tope_subidas}.")
    if usada + necesaria > limite:
        print("NO SE SUBE: no cabe en la cuota diaria de unidades. Reintentar despues de medianoche (hora del Pacifico).")
        return 1
    if subidas + nuevas > tope_subidas:
        print("NO SE SUBE: se agoto el cupo diario de subidas. Reintentar despues de medianoche (hora del Pacifico).")
        return 1

    if simular:
        mostrar = json.loads(json.dumps(cuerpo))
        mostrar["snippet"]["description"] = mostrar["snippet"]["description"][:80] + "..."
        print("SIMULACION (sin red). Cuerpo de videos.insert:")
        print(json.dumps(mostrar, ensure_ascii=False, indent=2))
        print(f"Video: {ctx['video']} sha256={ctx['sha256'][:8]}...{ctx['sha256'][-6:]}")
        print(f"Miniatura: {ctx.get('miniatura', 'no hay')} | Subtitulos SRT: {ctx.get('srt', 'no hay')}")
        return 0

    yt = construir_servicio()
    if parcial:
        yt_id = ctx["fila"][0]
    else:
        print("Subiendo video (reanudable)...")
        try:
            yt_id = subir_video(yt, ctx, cuerpo)
        except Exception as e:
            anotar_fallo = f"{type(e).__name__}: {e}"
            anotar_cuota("videos.insert", ctx["pieza_id"], False, anotar_fallo)
            raise
        anotar_cuota("videos.insert", ctx["pieza_id"], True, yt_id)
        guardar_bd(ctx["pieza_id"], yt_id, cuerpo["status"].get("publishAt"), "subido_parcial")
        print(f"Subido: https://youtube.com/watch?v={yt_id}")

    if "miniatura" in ctx:
        from googleapiclient.http import MediaFileUpload
        try:
            con_reintentos(lambda: yt.thumbnails().set(videoId=yt_id,
                           media_body=MediaFileUpload(str(ctx["miniatura"]))).execute(), "thumbnails.set")
            anotar_cuota("thumbnails.set", ctx["pieza_id"], True, yt_id)
        except Exception as e:
            anotar_cuota("thumbnails.set", ctx["pieza_id"], False, str(e))
            print(f"  AVISO: miniatura no subida ({e}). Se puede reintentar sin resubir el video.")
    if "srt" in ctx:
        from googleapiclient.http import MediaFileUpload
        try:
            cuerpo_sub = {"snippet": {"videoId": yt_id, "language": ctx["idioma"], "name": "", "isDraft": False}}
            con_reintentos(lambda: yt.captions().insert(part="snippet", body=cuerpo_sub,
                           media_body=MediaFileUpload(str(ctx["srt"]), mimetype="application/octet-stream")).execute(),
                           "captions.insert")
            anotar_cuota("captions.insert", ctx["pieza_id"], True, yt_id)
        except Exception as e:
            anotar_cuota("captions.insert", ctx["pieza_id"], False, str(e))
            print(f"  AVISO: subtitulos no subidos ({e}).")

    programado = bool(publicar_en)
    estado = "programado" if programado else "publicado"
    guardar_bd(ctx["pieza_id"], yt_id, cuerpo["status"].get("publishAt"), estado,
               "programada" if programado else "publicada", ctx["pub"]["titulo"])
    cuando = cuerpo["status"].get("publishAt", "ahora (publico)")
    registrar(ctx["pieza_id"], "publicador", True, f"youtube {yt_id}",
              f"Subido por API (videos.insert) {ahora().isoformat(timespec='minutes')}: https://youtube.com/shorts/{yt_id}, "
              f"{estado}, publishAt {cuando}, archivo {ctx['video'].name} SHA256 {ctx['sha256'][:8]}...{ctx['sha256'][-6:]}.")
    print(f"LISTO: id {yt_id}, {estado}, {cuando}. Guardado en la BD y en el Comite.")
    return 0


def construir_servicio():
    from googleapiclient.discovery import build
    return build("youtube", "v3", credentials=credenciales(), cache_discovery=False)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Publica una pieza aprobada con la YouTube Data API v3")
    ap.add_argument("carpeta", nargs="?", help="carpeta de la pieza (ruta o id dentro de C:\\OficinaYT\\media)")
    ap.add_argument("--publicar-en", help="ISO 8601; sin zona = hora del Este. Por defecto: proxima hora pico")
    ap.add_argument("--publico", action="store_true", help="publicar de inmediato, sin publishAt")
    ap.add_argument("--simular", action="store_true", help="validar y mostrar el cuerpo, sin red")
    ap.add_argument("--autorizar", action="store_true", help="flujo OAuth de escritorio (una sola vez)")
    a = ap.parse_args()
    if a.autorizar:
        autorizar()
        return
    if not a.carpeta:
        ap.error("falta la carpeta de la pieza")
    carpeta = Path(a.carpeta)
    if not carpeta.is_dir():
        carpeta = MEDIA / a.carpeta
    if not carpeta.is_dir():
        raise SystemExit(f"No existe la carpeta: {a.carpeta}")
    sys.exit(publicar(carpeta.resolve(), a.publicar_en, a.publico, a.simular))


if __name__ == "__main__":
    main()
