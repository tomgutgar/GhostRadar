"""Interfaz de línea de comandos de GhostRadar.

Escanea uno o varios objetivos, cruza cada servicio con reglas y exploits
públicos, lo pinta ordenado por riesgo en la terminal y, si quieres, genera un
informe en Markdown/JSON/HTML.
"""
import argparse
import concurrent.futures
import sys
import threading

from . import active, engine, terminal
from . import exploits as exploits_mod
from . import report as report_mod
from .scanner import SCAN_LEVELS, ScanCancelled, ScanError, nmap_available

RISK_CHOICES = ["baja", "media", "alta", "critica"]


def _build_parser():
    levels = ", ".join(f"{k} ({v['label']})" for k, v in SCAN_LEVELS.items())
    p = argparse.ArgumentParser(
        prog="ghostradar",
        description="Triage de pentest automatizado desde la terminal. "
                    "Escanea con nmap, cruza con searchsploit y prioriza por riesgo.",
        epilog="Úsalo solo contra sistemas para los que tengas autorización.",
    )
    p.add_argument("targets", nargs="*", metavar="OBJETIVO",
                   help="IP(s) o host(s) a escanear. Varios -> escaneo concurrente.")
    p.add_argument("--tui", action="store_true",
                   help="Abrir la interfaz interactiva de terminal (TUI) y salir.")
    p.add_argument("-l", "--level", choices=list(SCAN_LEVELS), default="estandar",
                   help=f"Profundidad del escaneo. Opciones: {levels}. (por defecto: estandar)")
    p.add_argument("--from-xml", metavar="ARCHIVO.xml",
                   help="En vez de escanear, analiza un XML de nmap que ya tengas (un host).")
    p.add_argument("--no-exploits", action="store_true",
                   help="No consultar searchsploit (más rápido, sin cruce de exploits).")
    p.add_argument("--verify", action="store_true",
                   help="Confirmar vulnerabilidades con los scripts NSE de nmap "
                        "(categoría vuln, no intrusivos). Más lento; escaneo en vivo.")
    p.add_argument("--min-risk", choices=RISK_CHOICES, default="baja",
                   help="Mostrar/incluir solo recomendaciones de este riesgo o superior.")
    p.add_argument("-f", "--format", choices=list(report_mod.FORMATS), default="markdown",
                   help="Formato del informe con --out. (por defecto: markdown)")
    p.add_argument("-o", "--out", metavar="ARCHIVO",
                   help="Guardar el informe en este archivo.")
    p.add_argument("-c", "--concurrency", type=int, default=4, metavar="N",
                   help="Objetivos a escanear en paralelo. (por defecto: 4)")
    p.add_argument("-t", "--timeout", type=int, default=600, metavar="SEGS",
                   help="Tiempo máximo por escaneo de nmap. (por defecto: 600)")
    p.add_argument("--active", action="store_true",
                   help="Modo activo: al terminar cada escaneo, muestra cada comando "
                        "sugerido (enumeración de la regla / PoC de searchsploit) y "
                        "pide confirmación antes de ejecutarlo. Nunca ejecuta sin tu OK.")
    p.add_argument("--active-log", metavar="ARCHIVO",
                   help="Con --active, añade cada comando y su salida a este archivo.")
    return p


def _process_target(target, args, cancel_event=None):
    """Escanea (o lee XML) un objetivo y devuelve el dict de host para el bundle."""
    return engine.analyze(
        target, level=args.level, from_xml=args.from_xml,
        do_exploits=not args.no_exploits, min_risk=args.min_risk, timeout=args.timeout,
        do_verify=args.verify, cancel_event=cancel_event,
    )


def _print_host(host):
    result = host["result"]
    print()
    print(terminal.color(f"═══ {result['ip']} ", "brightgreen", "bold"))
    if not result.get("up", True):
        terminal.warn("El host no respondió / no se detectaron puertos.")
        return

    for msg in host.get("warnings", []):
        terminal.warn(msg)

    open_ports = [p for p in result["ports"] if p["state"] == "open"]
    terminal.info(f"{len(open_ports)} puerto(s) abierto(s) de {len(result['ports'])} vistos.")

    recs = host["recommendations"]
    if not recs:
        terminal.info("Nada que mostrar con el filtro de riesgo actual.")
        return

    show_verify = any(r.get("verified") is not None for r in recs)
    vuln_by_port = host.get("vuln_by_port", {})

    headers = ["Puerto", "Riesgo", "Servicio", "Producto", "Exploits"]
    if show_verify:
        headers.append("Verif.")
    rows = []
    for r in recs:
        prod = (r["product"] + " " + r["version"]).strip() or "-"
        row = [
            str(r["port"]),
            terminal.risk_tag(r["risk"]),
            r["friendly_service"],
            prod,
            str(r["exploit_count"]) if r["exploit_count"] else "-",
        ]
        if show_verify:
            row.append(terminal.verify_tag(r.get("verified")))
        rows.append(row)
    print(terminal.table(headers, rows))

    # Detalle por recomendación.
    for r in recs:
        print()
        print(f"  {terminal.color('Puerto ' + str(r['port']), 'bold')} "
              f"[{terminal.risk_tag(r['risk'])}] — {r['friendly_service']}")
        print(f"    {terminal.color('→', 'cyan')} {r['suggestion']}")
        print(f"    {terminal.color('por qué:', 'gray')} {r['reason']}")

        if r.get("verified") is not None:
            print(f"    {terminal.color('NSE:', 'cyan')} vulnerabilidad "
                  f"{terminal.verify_tag(r['verified'])}")
            for f in vuln_by_port.get(r["port"], []):
                if f["state"] in ("VULNERABLE", "LIKELY"):
                    first = f["output"].splitlines()[0].strip() if f["output"] else f["id"]
                    print(f"      {terminal.color('·', 'gray')} {f['id']}: {first}")

        for e in host["exploits_by_port"].get(r["port"], []):
            cves = (" " + ", ".join(e["cves"])) if e["cves"] else ""
            print(f"    {terminal.color('exploit:', 'brightred')} [{e['edb_id']}] {e['title']}{cves}")
            if e.get("manual"):
                print(f"      {terminal.color('revisar a mano:', 'gray')} {'  |  '.join(e['manual'])}")


def _validate(args):
    """Devuelve un código de error (1/2) si algo impide arrancar, o None si todo ok."""
    if not args.targets:
        terminal.error("Indica al menos un objetivo. Usa -h para ayuda.")
        return 2
    if args.concurrency < 1:
        terminal.error("--concurrency debe ser al menos 1.")
        return 2
    if args.timeout < 1:
        terminal.error("--timeout debe ser al menos 1 segundo.")
        return 2
    if args.from_xml and len(args.targets) > 1:
        terminal.error("--from-xml analiza un solo host; pasa un único objetivo (etiqueta).")
        return 2
    if args.verify and args.from_xml:
        terminal.error("--verify necesita escanear el host en vivo; no se combina con --from-xml.")
        return 2
    if args.verify and not nmap_available():
        terminal.error("nmap no está instalado o no está en el PATH (necesario para --verify).")
        return 1
    if not args.from_xml and not nmap_available():
        terminal.error("nmap no está instalado o no está en el PATH.")
        return 1
    if not args.no_exploits and not exploits_mod.searchsploit_available():
        terminal.warn("searchsploit no encontrado: sigo sin cruce de exploits.")
    return None


def _run_scans(args):
    """Escaneo concurrente. Devuelve (results, errors) por objetivo."""
    results, errors = {}, {}
    targets = list(dict.fromkeys(args.targets))
    cancel_event = threading.Event()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.concurrency))
    try:
        futures = {pool.submit(_process_target, t, args, cancel_event): t for t in targets}
        for fut in concurrent.futures.as_completed(futures):
            t = futures[fut]
            try:
                results[t] = fut.result()
            except (ScanError, ScanCancelled) as e:
                errors[t] = str(e)
            except Exception as e:  # noqa: BLE001 - un objetivo roto no tumba el resto
                errors[t] = f"error inesperado: {e}"
    except KeyboardInterrupt:
        cancel_event.set()
        for fut in futures:
            fut.cancel()
        pool.shutdown(wait=True)
        raise
    else:
        pool.shutdown(wait=True)
    return results, errors


def _write_report(args, hosts):
    bundle = report_mod.build_bundle(hosts)
    text = report_mod.render(bundle, args.format)
    try:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as e:
        terminal.error(f"No pude escribir el informe: {e}")
        return False
    print()
    terminal.ok(f"Informe ({args.format}) guardado en {args.out}")
    return True


def main(argv=None):
    # En Windows, con la salida redirigida, Python usa cp1252 y revienta con '═'.
    for stream in (sys.stdout, sys.stderr):
        if (getattr(stream, "encoding", "") or "").lower() not in ("utf-8", "utf8"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass
    args = _build_parser().parse_args(argv)

    if args.tui:
        from .tui import run as run_tui
        return run_tui(log_path=args.active_log)

    bad = _validate(args)
    if bad is not None:
        return bad

    try:
        results, errors = _run_scans(args)
    except KeyboardInterrupt:
        terminal.error("Interrumpido por el usuario.")
        return 130

    hosts = []
    for t in dict.fromkeys(args.targets):  # imprimir en el orden pedido, sin duplicados
        if t in results:
            _print_host(results[t])
            if args.active:
                active.run_active(results[t], log_path=args.active_log)
            hosts.append(results[t])
        elif t in errors:
            print()
            print(terminal.color(f"═══ {t} ", "red", "bold"))
            terminal.error(errors[t])

    if args.out and hosts and not _write_report(args, hosts):
        return 1

    return 0 if hosts else 1


if __name__ == "__main__":
    sys.exit(main())
