"""Reportes del análisis: resumen en consola, JSON y HTML (RF09)."""

import json
from html import escape
from pathlib import Path

LINEA_DOBLE = "=" * 48
LINEA = "-" * 48


# ---------------------------------------------------------------------------
# Consola
# ---------------------------------------------------------------------------

def consola(resultado, archivos_generados=(), maximo=None, escribir=print):
    r, p = resultado["resumen"], resultado["proyecto"]
    escribir(LINEA_DOBLE)
    escribir("VULNMINER - SECURITY SCAN")
    escribir(LINEA_DOBLE)
    escribir("")
    escribir(f"Proyecto: {p['nombre']}")
    escribir(f"Estandares: {', '.join(p['estandares'])}")
    escribir("")
    escribir(f"Microservicios identificados: {r['microservicios']}")
    for s in resultado["microservicios"]:
        tec = ", ".join(s["tecnologias"]) or ("configuracion comun" if s.get("es_raiz_del_proyecto")
                                              else "sin framework reconocido")
        extra = f", {len(s['archivos_no_soportados'])} no soportados" if s["archivos_no_soportados"] else ""
        escribir(f"  - {s['nombre']} ({tec}): {s['archivos_analizados']} archivos{extra}, "
                 f"{s['hallazgos']} hallazgos")
    escribir(f"Archivos analizados: {r['archivos_analizados']}")
    if r["archivos_no_soportados"]:
        escribir(f"Archivos en lenguajes no soportados por el modelo: {r['archivos_no_soportados']}")
    escribir(f"Hallazgos potenciales: {r['hallazgos']}")
    if r["por_severidad"]:
        escribir("  " + ", ".join(f"{k}: {v}" for k, v in r["por_severidad"].items()))
    if r["por_estado"]:
        escribir("  " + ", ".join(f"{k}: {v}" for k, v in r["por_estado"].items()))

    hallazgos = resultado["hallazgos"]
    mostrar = hallazgos if maximo is None else hallazgos[:maximo]
    for h in mostrar:
        escribir("")
        escribir(LINEA)
        escribir(f"HALLAZGO {h['id'].split('-')[1]}")
        escribir(LINEA)
        escribir("")
        escribir(f"Servicio: {h['servicio']}")
        escribir(f"Archivo: {h['archivo']}")
        escribir(f"Linea: {h['linea']}")
        escribir("")
        if h["owasp2025"]:
            escribir(f"OWASP Top 10: {h['owasp2025']['codigo']}")
        if h["api2023"]:
            escribir(f"OWASP API: {h['api2023']['codigo']}")
        if h["cwe"]:
            escribir(f"CWE: {h['cwe']['id']}")
        elif h["cwe_sugerido"]:
            escribir(f"CWE sugerido: {h['cwe_sugerido']['id']} (confianza {h['confianza_categoria']:.2f})")
        escribir("")
        escribir("Problema potencial:")
        escribir(h["descripcion"])
        escribir("")
        escribir(f"Evidencia: {h['evidencia']['codigo']}")
        escribir("")
        escribir(f"Confianza del modelo: {h['confianza']:.2f}")
        escribir(f"Severidad estimada: {h['severidad']}")
        escribir(f"Estado: {h['estado']}")
    if maximo is not None and len(hallazgos) > maximo:
        escribir("")
        escribir(f"... y {len(hallazgos) - maximo} hallazgos mas (ver los reportes).")

    if archivos_generados:
        escribir("")
        escribir(LINEA)
        escribir("REPORTES GENERADOS")
        escribir(LINEA)
        escribir("")
        for a in archivos_generados:
            escribir(str(a))
    escribir("")
    escribir(LINEA_DOBLE)


def veredicto(resultado, escribir=print):
    """Resultado general según la política del pipeline (APROBADO, RECHAZADO o ERROR)."""
    r, c = resultado.get("resultado"), resultado.get("contexto") or {}
    if not r:
        return
    escribir("")
    escribir(f"RESULTADO: {r['estado']} (codigo de salida {r['codigo_salida']})")
    escribir(r["motivo"])
    if r.get("advertencias"):
        escribir(f"Advertencias (no bloquean): {r['advertencias']}")
    if c.get("modo") == "diff":
        escribir(f"Modo diff: {len(c.get('archivos_cambiados') or [])} archivos cambiados")
    for h in resultado["hallazgos"]:
        if h.get("bloqueante"):
            cat = " · ".join(x["codigo"] for x in (h["owasp2025"], h["api2023"]) if x)
            escribir(f"  BLOQUEANTE {h['id']}: {h['severidad']} · {cat} · {(h['cwe'] or h['cwe_sugerido'])['id']} · "
                     f"{h['ruta_en_proyecto']}:{h['linea']}")
    escribir(LINEA_DOBLE)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def guardar_json(resultado, ruta):
    Path(ruta).write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

CSS = """
:root{--bg:#f7f7f5;--panel:#fff;--texto:#22211d;--suave:#6b6a64;--borde:#e3e2dc;--codigo:#f1f0ea;
--acento:#2a78d6;--critica:#b3261e;--alta:#e0602b;--media:#c79100;--baja:#4f8a3a;--marca:#fff3c4}
@media (prefers-color-scheme:dark){:root{--bg:#161614;--panel:#1f1f1c;--texto:#ecebe6;--suave:#a3a29b;
--borde:#34332e;--codigo:#262622;--acento:#6aa6ef;--marca:#4a3f12}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--texto);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}
.sub{color:var(--suave);margin:0}
.tarjetas{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:20px}
.tarjeta{background:var(--panel);border:1px solid var(--borde);border-radius:10px;padding:12px 14px}
.tarjeta b{display:block;font-size:26px}.tarjeta span{color:var(--suave);font-size:13px}
.aviso{background:var(--panel);border-left:4px solid var(--acento);padding:10px 14px;margin-top:16px;
border-radius:6px;color:var(--suave);font-size:14px}
.tabla{overflow-x:auto;background:var(--panel);border:1px solid var(--borde);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--borde);vertical-align:top}
th{color:var(--suave);font-weight:600;font-size:13px}tr:last-child td{border-bottom:0}
tr.clic{cursor:pointer}tr.clic:hover{background:var(--codigo)}
.dos{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media (max-width:820px){.dos{grid-template-columns:1fr}}
.filtros{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.filtros select,.filtros input{font:inherit;padding:6px 8px;border:1px solid var(--borde);border-radius:6px;
background:var(--panel);color:var(--texto);max-width:100%}
.filtros input{flex:1;min-width:180px}
details.h{background:var(--panel);border:1px solid var(--borde);border-radius:10px;margin-bottom:8px}
details.h summary{cursor:pointer;padding:10px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;
list-style:none}
details.h summary::-webkit-details-marker{display:none}
.cuerpo{padding:0 14px 14px;border-top:1px solid var(--borde)}
.etq{font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid var(--borde);white-space:nowrap}
.sev{color:#fff;border:0;font-weight:600}.Critica{background:var(--critica)}.Alta{background:var(--alta)}
.Media{background:var(--media)}.Baja{background:var(--baja)}
.ruta{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.conf{color:var(--suave);font-size:13px;margin-left:auto}
pre{background:var(--codigo);padding:10px;border-radius:6px;overflow-x:auto;font-size:13px;margin:6px 0}
pre .m{background:var(--marca);display:inline-block;min-width:100%}
dl{display:grid;grid-template-columns:190px 1fr;gap:6px 14px;margin:12px 0 0}
dt{color:var(--suave);font-size:13px}dd{margin:0}
@media (max-width:640px){dl{grid-template-columns:1fr}dt{margin-top:6px}}
.vacio{color:var(--suave);padding:16px}
.bloq{background:var(--critica);color:#fff;border:0;font-weight:600}
.veredicto{margin-top:16px;padding:12px 16px;border-radius:10px;border:2px solid var(--baja);background:var(--panel)}
.veredicto.RECHAZADO,.veredicto.ERROR{border-color:var(--critica)}.veredicto b{font-size:18px}
"""

JS = """
const f={s:document.getElementById('f-servicio'),c:document.getElementById('f-categoria'),
v:document.getElementById('f-severidad'),e:document.getElementById('f-estado'),t:document.getElementById('f-texto')};
function filtrar(){let n=0;document.querySelectorAll('details.h').forEach(d=>{
const ok=(!f.s.value||d.dataset.servicio===f.s.value)&&(!f.c.value||d.dataset.categorias.split(' ').includes(f.c.value))
&&(!f.v.value||d.dataset.severidad===f.v.value)&&(!f.e.value||d.dataset.estado===f.e.value)
&&(!f.t.value||d.textContent.toLowerCase().includes(f.t.value.toLowerCase()));
d.style.display=ok?'':'none';if(ok)n++});document.getElementById('n-visibles').textContent=n}
Object.values(f).forEach(x=>x.addEventListener('input',filtrar));
document.querySelectorAll('tr[data-filtro]').forEach(tr=>tr.addEventListener('click',()=>{
const [campo,valor]=tr.dataset.filtro.split('=');Object.values(f).forEach(x=>x.value='');f[campo].value=valor;
filtrar();document.getElementById('hallazgos').scrollIntoView({behavior:'smooth'})}));
"""


def _e(x):
    return escape(str(x)) if x is not None else ""


BLOQUEANTE_HTML = '<span class="etq bloq">Bloqueante</span>'


def _hallazgo_html(h):
    cats = [c["codigo"] for c in (h["owasp2025"], h["api2023"]) if c]
    etiquetas = "".join(f'<span class="etq">{_e(c)}</span>' for c in cats) or \
        '<span class="etq">sin categoría</span>'
    cwe = h["cwe"] or h["cwe_sugerido"]
    contexto = "\n".join(
        (f'<span class="m">{l["linea"]:>5} | {_e(l["codigo"])}</span>' if l["linea"] == h["linea"]
         else f'{l["linea"]:>5} | {_e(l["codigo"])}') for l in h["evidencia"]["contexto"])
    filas = [
        ("Descripción", _e(h["descripcion"])),
        ("OWASP Top 10:2025", _e(f"{h['owasp2025']['codigo']} · {h['owasp2025']['nombre']}") if h["owasp2025"] else "—"),
        ("OWASP API Security 2023", _e(f"{h['api2023']['codigo']} · {h['api2023']['nombre']}") if h["api2023"] else "—"),
        ("CWE" if h["cwe"] else "CWE sugerido", _e(f"{cwe['id']} · {cwe['nombre']}") if cwe else "—"),
        ("Ubicación", f'<span class="ruta">{_e(h["ruta_en_proyecto"])}:{h["linea"]}</span> '
                      f'(fragmento <code>{_e(h["fragmento"]["nombre"])}</code>, líneas '
                      f'{h["fragmento"]["linea_inicio"]}–{h["fragmento"]["linea_fin"]})'),
        ("Evidencia", f"<pre>{contexto}</pre>"),
        ("Patrones detectados", _e(", ".join(h["evidencia"]["patrones"]) or "—")),
        ("Términos con más peso", _e(", ".join(h["evidencia"]["terminos_relevantes"]) or "—")),
        ("Confianza del modelo", f"{h['confianza']:.2f} (detección) · {h['confianza_categoria']:.2f} (categoría)"),
        ("Severidad estimada", f"<b>{_e(h['severidad'])}</b>. {_e(h['justificacion_severidad'])}"),
        ("Recomendación", _e(h["recomendacion"])),
        ("Estado", _e(h["estado"]) + (" · requiere validación dinámica o revisión manual"
                                       if h["requiere_revision_manual"] else "")),
    ]
    cuerpo = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in filas)
    return (f'<details class="h" data-servicio="{_e(h["servicio"])}" data-categorias="{_e(" ".join(cats))}" '
            f'data-severidad="{_e(h["severidad"])}" data-estado="{_e(h["estado"])}">'
            f'<summary><b>{_e(h["id"])}</b><span class="etq sev {_e(h["severidad"])}">{_e(h["severidad"])}</span>'
            f'{BLOQUEANTE_HTML if h.get("bloqueante") else ""}'
            f'{etiquetas}<span>{_e(h["descripcion"])}</span>'
            f'<span class="ruta">{_e(h["servicio"])} · {_e(h["archivo"])}:{h["linea"]}</span>'
            f'<span class="conf">confianza {h["confianza"]:.2f}</span></summary>'
            f'<div class="cuerpo"><dl>{cuerpo}</dl></div></details>')


def _tabla_categorias(titulo, categorias):
    if not categorias:
        return ""
    filas = []
    for c in categorias:
        estado = "evaluada" if c["evaluada"] else f"no evaluada: {c['motivo_no_evaluada'] or 'sin datos de entrenamiento'}"
        atributo = f' class="clic" data-filtro="c={_e(c["codigo"])}"' if c["hallazgos"] else ""
        filas.append(f"<tr{atributo}><td><b>{_e(c['codigo'])}</b></td><td>{_e(c['nombre'])}</td>"
                     f"<td>{c['hallazgos']}</td><td>{_e(estado)}</td></tr>")
    return (f'<div><h3>{_e(titulo)}</h3><div class="tabla"><table><thead><tr><th>Código</th><th>Categoría</th>'
            f'<th>Hallazgos</th><th>Estado</th></tr></thead><tbody>{"".join(filas)}</tbody></table></div></div>')


def _veredicto_html(resultado):
    r, c = resultado.get("resultado"), resultado.get("contexto") or {}
    if not r:
        return ""
    datos = [("Commit", c.get("commit")), ("Pull request", c.get("pull_request") and f"#{c['pull_request']}"),
             ("Autor", c.get("autor")),
             ("Ramas", c.get("rama_origen") and f"{c['rama_origen']} → {c.get('rama_destino') or '?'}"),
             ("Modo", c.get("modo"))]
    extra = " · ".join(f"{k}: {_e(v)}" for k, v in datos if v)
    return (f'<div class="veredicto {_e(r["estado"])}"><b>{_e(r["estado"])}</b> · {_e(r["motivo"])}'
            f'{f"<br><span class=sub>{extra}</span>" if extra else ""}</div>')


def guardar_html(resultado, ruta):
    r, p, m = resultado["resumen"], resultado["proyecto"], resultado["herramienta"]["modelo"]
    hallazgos = resultado["hallazgos"]
    tarjetas = [("Microservicios", r["microservicios"]), ("Archivos analizados", r["archivos_analizados"]),
                ("Fragmentos", r["fragmentos_analizados"]), ("Hallazgos", r["hallazgos"])]
    tarjetas += [(f"Severidad {k}", v) for k, v in r["por_severidad"].items()]
    tarjetas_html = "".join(f'<div class="tarjeta"><b>{v}</b><span>{_e(k)}</span></div>' for k, v in tarjetas)

    servicios = "".join(
        f'<tr class="clic" data-filtro="s={_e(s["nombre"])}"><td><b>{_e(s["nombre"])}</b></td>'
        f'<td class="ruta">{_e(s["ruta"])}</td><td>{_e(", ".join(s["tecnologias"]) or "—")}</td>'
        f'<td>{_e(", ".join(s["lenguajes"]) or "—")}</td><td>{s["archivos_analizados"]}</td>'
        f'<td>{len(s["archivos_no_soportados"])}</td><td><b>{s["hallazgos"]}</b></td></tr>'
        for s in resultado["microservicios"])

    def opciones(valores):
        return "".join(f'<option value="{_e(v)}">{_e(v)}</option>' for v in valores)

    cats = sorted({c["codigo"] for h in hallazgos for c in (h["owasp2025"], h["api2023"]) if c},
                  key=lambda c: (c.startswith("API"), int(c.split(":")[0].lstrip("API").lstrip("A"))))
    filtros = (
        f'<div class="filtros"><select id="f-servicio"><option value="">Todos los servicios</option>'
        f'{opciones(s["nombre"] for s in resultado["microservicios"])}</select>'
        f'<select id="f-categoria"><option value="">Todas las categorías</option>{opciones(cats)}</select>'
        f'<select id="f-severidad"><option value="">Todas las severidades</option>'
        f'{opciones(r["por_severidad"])}</select>'
        f'<select id="f-estado"><option value="">Todos los estados</option>{opciones(r["por_estado"])}</select>'
        f'<input id="f-texto" type="search" placeholder="Buscar en hallazgos"></div>')
    lista = "".join(_hallazgo_html(h) for h in hallazgos) or '<p class="vacio">No se encontraron hallazgos.</p>'

    html = f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnMiner · {_e(p['nombre'])}</title><style>{CSS}</style></head>
<body><main>
<h1>VulnMiner · reporte de seguridad</h1>
<p class="sub">Proyecto <b>{_e(p['nombre'])}</b> · {_e(p['fecha_analisis'].replace('T', ' '))} ·
{_e(' y '.join(p['estandares']))}</p>
<p class="sub">Modelo: detección con {_e(m['deteccion']['algoritmo'] if m['deteccion'] else '')},
tipificación con {_e(m['tipificacion']['algoritmo'] if m['tipificacion'] else '')}
(entrenado el {_e(m['fecha_entrenamiento'])}); umbral de detección {m['umbral_vulnerable']},
umbral de categoría {m['umbral_categoria']}.</p>
{_veredicto_html(resultado)}
<div class="tarjetas">{tarjetas_html}</div>
<div class="aviso">{_e(resultado['aviso'])}</div>

<h2>Microservicios</h2>
<div class="tabla"><table><thead><tr><th>Servicio</th><th>Ruta</th><th>Tecnologías</th><th>Lenguajes</th>
<th>Archivos analizados</th><th>No soportados</th><th>Hallazgos</th></tr></thead><tbody>{servicios}</tbody></table></div>

<h2>Categorías OWASP</h2>
<div class="dos">{_tabla_categorias('OWASP Top 10:2025', resultado['categorias']['owasp2025'])}
{_tabla_categorias('OWASP API Security Top 10:2023', resultado['categorias']['api2023'])}</div>

<h2 id="hallazgos">Hallazgos (<span id="n-visibles">{len(hallazgos)}</span> de {len(hallazgos)})</h2>
{filtros}
{lista}
</main><script>{JS}</script></body></html>
"""
    Path(ruta).write_text(html, encoding="utf-8")
