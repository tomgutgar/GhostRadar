"""Genera el informe en Markdown, JSON o HTML a partir del resultado del escaneo.

Un "bundle" es lo que produce la CLI: la hora y una lista de hosts, cada uno con
su resultado de nmap, sus recomendaciones (ya ordenadas) y sus exploits.
"""
import html
import json
from datetime import datetime

_VERIFY_LABEL = {
    "VULNERABLE": "✔ CONFIRMADA por NSE",
    "LIKELY": "~ PROBABLE (NSE)",
    "NOT": "✖ NSE no la confirmó",
}


def _edb_url(edb_id):
    clean_id = str(edb_id or "").strip()
    return f"https://www.exploit-db.com/exploits/{clean_id}" if clean_id.isdigit() else ""


def _md_cell(value):
    """Escapa pipes, saltos de línea y '<' (HTML embebido, o un <wordlist> que
    el visor se tragaría como etiqueta) en texto que va a Markdown."""
    return (str(value).replace("\r", " ").replace("\n", " ")
            .replace("|", r"\|").replace("<", "&lt;"))


def _cve_links_md(cves):
    return ", ".join(f"[{c}](https://nvd.nist.gov/vuln/detail/{c})" for c in cves)


def build_bundle(hosts):
    return {
        "generated": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
        "tool": "GhostRadar",
        "hosts": hosts,
    }


def to_json(bundle):
    return json.dumps(bundle, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- Markdown ---

def to_markdown(bundle):
    lines = ["# Informe GhostRadar", "", f"Generado: {bundle['generated']}", "",
             "> GhostRadar triaja y verifica; **no explota**. Los comandos de PoC son "
             "sugerencias para ejecutar a mano, solo contra sistemas autorizados.", ""]
    for host in bundle["hosts"]:
        lines += _markdown_host(host)
    lines.append("---")
    lines.append("_Notas manuales:_")
    lines.append("")
    return "\n".join(lines)


def _markdown_host(host):
    result = host["result"]
    recs = host["recommendations"]
    exploits_by_port = host.get("exploits_by_port", {})
    vuln_by_port = host.get("vuln_by_port", {})
    scripts_by_port = {
        p["port"]: p.get("scripts", []) for p in result["ports"] if p.get("scripts")
    }

    lines = [f"## Host {result['ip']}", ""]
    if not result.get("up", True):
        lines += ["_El host no respondió / no se detectaron puertos._", ""]
        return lines

    for msg in host.get("warnings", []):
        lines += [f"> **Aviso:** {msg}", ""]
    lines += ["### Puertos detectados", ""]
    lines += ["| Puerto | Proto | Estado | Servicio | Producto | Versión |",
              "|---|---|---|---|---|---|"]
    for p in result["ports"]:
        lines.append(
            f"| {_md_cell(p['port'])} | {_md_cell(p['protocol'])} | {_md_cell(p['state'])} | "
            f"{_md_cell(p['service'])} | {_md_cell(p['product'])} | {_md_cell(p['version'])} |"
        )
    lines.append("")

    lines += ["### Recomendaciones (de mayor a menor riesgo)", ""]
    for r in recs:
        lines.append(f"#### Puerto {r['port']} — {_md_cell(r['friendly_service'])}  ·  riesgo: **{r['risk'].upper()}**")
        if r.get("verified") in _VERIFY_LABEL:
            lines.append(f"- **Verificación:** {_VERIFY_LABEL[r['verified']]}")
        lines.append(f"- **Sugerencia:** {_md_cell(r['suggestion'])}")
        lines.append(f"- **Por qué:** {r['reason']}")

        for s in scripts_by_port.get(r["port"], []):
            first = s["output"].splitlines()[0] if s["output"] else ""
            lines.append(f"- **nmap -sC ya comprobó:** {_md_cell(first)}")
            lines.append(f"    _(repetir: `nmap --script {s['id']} {result['ip']}`)_")

        for f in vuln_by_port.get(r["port"], []):
            if f["state"] in ("VULNERABLE", "LIKELY"):
                first = f["output"].splitlines()[0].strip() if f["output"] else f["id"]
                lines.append(f"- **NSE `{f['id']}`:** {_md_cell(first)}")

        for e in exploits_by_port.get(r["port"], []):
            url = _edb_url(e["edb_id"])
            edb = f"[{e['edb_id']}]({url})" if url else (e["edb_id"] or "(sin EDB-ID)")
            cves = (" — " + _cve_links_md(e["cves"])) if e["cves"] else ""
            lines.append(f"- **Exploit público:** {edb} {_md_cell(e['title'])}{cves}")
            if e.get("manual"):
                manual = " · ".join(f"`{c}`" for c in e["manual"])
                lines.append(f"    _(revisar/copiar el PoC a mano: {manual})_")
        lines.append("")
    return lines


# -------------------------------------------------------------------- HTML ---

_HTML_CSS = """
:root{--bg:#0d0d0d;--fg:#e6e6e6;--accent:#39ff6a;--line:#262626}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}
h1,h2{color:var(--accent)} h2{border-bottom:1px solid var(--line);padding-bottom:.3rem;margin-top:2.5rem}
table{border-collapse:collapse;width:100%;margin:1rem 0} th,td{border:1px solid var(--line);padding:.4rem .6rem;text-align:left}
th{background:#1a1a1a} code{background:#1a1a1a;padding:.1rem .3rem;border-radius:3px}
.rec{border-left:3px solid var(--line);padding:.2rem 1rem;margin:1rem 0}
.r-baja{border-color:#39ff6a}.r-media{border-color:#ffcc33}.r-alta{border-color:#ff6633}.r-critica{border-color:#ff3344}
.tag{font-weight:700;font-size:.8rem;padding:.1rem .4rem;border-radius:3px;color:#000}
.t-baja{background:#39ff6a}.t-media{background:#ffcc33}.t-alta{background:#ff6633}.t-critica{background:#ff3344;color:#fff}
.muted{color:#888}
"""


def to_html(bundle):
    e = html.escape
    out = ["<!doctype html><html lang='es'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           "<title>Informe GhostRadar</title>",
           f"<style>{_HTML_CSS}</style></head><body>",
           "<h1>Informe GhostRadar</h1>",
           f"<p class='muted'>Generado: {e(bundle['generated'])}</p>"]

    for host in bundle["hosts"]:
        result = host["result"]
        out.append(f"<h2>Host {e(result['ip'])}</h2>")
        if not result.get("up", True):
            out.append("<p class='muted'>El host no respondió / sin puertos.</p>")
            continue

        for msg in host.get("warnings", []):
            out.append(f"<p><b>Aviso:</b> {e(msg)}</p>")
        out.append("<table><tr><th>Puerto</th><th>Proto</th><th>Estado</th>"
                   "<th>Servicio</th><th>Producto</th><th>Versión</th></tr>")
        for p in result["ports"]:
            out.append(
                f"<tr><td>{e(str(p['port']))}</td><td>{e(p['protocol'])}</td><td>{e(p['state'])}</td>"
                f"<td>{e(p['service'])}</td><td>{e(p['product'])}</td><td>{e(p['version'])}</td></tr>"
            )
        out.append("</table>")

        exploits_by_port = host.get("exploits_by_port", {})
        vuln_by_port = host.get("vuln_by_port", {})
        for r in host["recommendations"]:
            risk = e(str(r["risk"]))
            out.append(f"<div class='rec r-{risk}'>")
            out.append(f"<p><b>Puerto {e(str(r['port']))} — {e(r['friendly_service'])}</b> "
                       f"<span class='tag t-{risk}'>{risk.upper()}</span></p>")
            if r.get("verified") in _VERIFY_LABEL:
                out.append(f"<p><b>Verificación:</b> {e(_VERIFY_LABEL[r['verified']])}</p>")
            out.append(f"<p><b>Sugerencia:</b> <code>{e(r['suggestion'])}</code></p>")
            out.append(f"<p class='muted'>{e(r['reason'])}</p>")
            for f in vuln_by_port.get(r["port"], []):
                if f["state"] in ("VULNERABLE", "LIKELY"):
                    first = f["output"].splitlines()[0].strip() if f["output"] else f["id"]
                    out.append(f"<p><b>NSE <code>{e(f['id'])}</code>:</b> {e(first)}</p>")
            for ex in exploits_by_port.get(r["port"], []):
                url = _edb_url(ex["edb_id"])
                if url:
                    edb = f"[<a href='{e(url)}'>{e(ex['edb_id'])}</a>]"
                elif ex["edb_id"]:
                    edb = f"[{e(ex['edb_id'])}]"
                else:
                    edb = "(sin EDB-ID)"
                cves = ""
                if ex["cves"]:
                    links = ", ".join(
                        f"<a href='https://nvd.nist.gov/vuln/detail/{e(c)}'>{e(c)}</a>"
                        for c in ex["cves"])
                    cves = " — " + links
                out.append(f"<p><b>Exploit público:</b> {edb} {e(ex['title'])}{cves}</p>")
                if ex.get("manual"):
                    manual = " · ".join(f"<code>{e(c)}</code>" for c in ex["manual"])
                    out.append(f"<p class='muted'>Revisar/copiar el PoC a mano: {manual}</p>")
            out.append("</div>")

    out.append("</body></html>")
    return "\n".join(out)


FORMATS = {"markdown": (to_markdown, "md"), "json": (to_json, "json"), "html": (to_html, "html")}


def render(bundle, fmt):
    func, _ext = FORMATS[fmt]
    return func(bundle)
