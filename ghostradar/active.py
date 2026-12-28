"""Modo activo: recorre las alertas de un host y, para cada comando sugerido,
lo muestra, pide confirmación explícita y solo lo ejecuta si el usuario dice
que sí. Nunca ejecuta nada sin esa confirmación — GhostRadar no dispara
nada por su cuenta.

Los únicos comandos que puede sugerir son los que ya generaban `rules.py`
(enumeración no intrusiva: smbclient -L, showmount -e, snmpwalk, rpcinfo...)
y `exploits.py` (leer o copiar el PoC con searchsploit -x/-m, nunca el PoC en
sí). Este módulo no añade comandos nuevos ni de explotación.
"""
import datetime
import shlex
import subprocess

from . import terminal


def timestamp():
    return datetime.datetime.now().isoformat(timespec="seconds")


def _log(log_fh, line):
    if log_fh:
        log_fh.write(line + "\n")
        log_fh.flush()


def _confirm(prompt):
    try:
        return input(prompt).strip().lower() in ("s", "si", "sí", "y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _run_one(command, log_fh):
    """Muestra, pide confirmación y ejecuta un comando. Loguea el resultado."""
    printable = " ".join(shlex.quote(c) for c in command)
    print(f"    {terminal.color('comando sugerido:', 'cyan')} {printable}")
    ts = timestamp()
    if not _confirm(f"    {terminal.color('¿ejecutar?', 'yellow')} [s/N] "):
        terminal.info("    omitido.")
        _log(log_fh, f"{ts}  OMITIDO  {printable}")
        return
    _log(log_fh, f"{ts}  EJECUTA  {printable}")
    try:
        proc = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60, check=False,
        )
    except KeyboardInterrupt:  # Ctrl+C corta el comando, no pierde el informe
        terminal.warn("    interrumpido.")
        _log(log_fh, f"{ts}  ERROR    interrumpido")
        return
    except FileNotFoundError:
        terminal.warn(f"    comando no encontrado: {command[0]}")
        _log(log_fh, f"{ts}  ERROR    comando no encontrado: {command[0]}")
        return
    except OSError as e:
        terminal.warn(f"    no pude ejecutar {command[0]}: {e}")
        _log(log_fh, f"{ts}  ERROR    {e}")
        return
    except subprocess.TimeoutExpired:
        terminal.warn("    tiempo agotado (60s).")
        _log(log_fh, f"{ts}  ERROR    timeout")
        return
    out = (proc.stdout or "") + (proc.stderr or "")
    print(terminal.strip_controls(out).rstrip() or terminal.color("    (sin salida)", "gray"))
    _log(log_fh, out.rstrip())
    _log(log_fh, f"{ts}  FIN      código {proc.returncode}")


def commands_for_rec(host, rec):
    """Comandos sugeridos para el puerto de `rec`: la enumeración no intrusiva
    de la regla de servicio (si la hay) + leer/copiar el PoC de cada exploit
    de searchsploit encontrado para ese puerto. Reutilizado por la CLI y el TUI.
    """
    commands = []
    if rec.get("command"):
        commands.append(rec["command"])
    for e in host["exploits_by_port"].get(rec["port"], []):
        for manual in e.get("manual", []):
            commands.append(shlex.split(manual))
    return commands


def run_active(host, log_path=None):
    """Recorre las recomendaciones de un host (orden ya fijado por riesgo) y,
    para cada comando sugerido (regla de servicio o PoC de searchsploit),
    pregunta antes de ejecutarlo.
    """
    recs = host["recommendations"]
    if not recs:
        return

    log_fh = None
    if log_path:
        try:
            log_fh = open(log_path, "a", encoding="utf-8")
        except OSError as e:
            terminal.warn(f"No pude abrir el log {log_path}: {e}")
    try:
        ip = host["result"]["ip"]
        print()
        print(terminal.color(f"── modo activo: {ip} ──", "magenta", "bold"))
        _log(log_fh, f"\n== modo activo: {ip} ==")

        for r in recs:
            commands = commands_for_rec(host, r)
            if not commands:
                continue

            print(f"\n  puerto {r['port']} [{terminal.risk_tag(r['risk'])}] "
                  f"{r['friendly_service']}")
            for cmd in commands:
                _run_one(cmd, log_fh)
    finally:
        if log_fh:
            log_fh.close()
