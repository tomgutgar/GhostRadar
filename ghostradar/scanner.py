"""Lanza nmap y parsea su XML. También sabe leer un XML que ya tengas.

Lo que devuelve un escaneo es un dict:
    {"target": "10.0.0.1", "ip": "10.0.0.1", "up": True, "ports": [ ... ]}
Si el XML trae más hosts activos (p. ej. un CIDR), "omitted_hosts" dice cuántos.
Cada puerto:
    {"port": 80, "protocol": "tcp", "state": "open",
     "service": "http", "product": "Apache", "version": "2.4.49", "scripts": [...]}
"""
import os
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

from .terminal import strip_controls

# Niveles de escaneo. Mismos tres de siempre, pero documentados.
SCAN_LEVELS = {
    "rapido": {
        "label": "Rápido",
        "description": "Versiones de servicio en los 1000 puertos comunes. Primer vistazo.",
        "args": ["-T4", "-sV"],
    },
    "estandar": {
        "label": "Estándar",
        "description": "Añade los scripts básicos (-sC): banners y comprobaciones comunes.",
        "args": ["-T4", "-sC", "-sV"],
    },
    "completo": {
        "label": "Completo",
        "description": "TODOS los puertos (-p-), scripts, detección de SO y traceroute (-A). Lento.",
        "args": ["-T4", "-A", "-p-"],
    },
}


class ScanError(RuntimeError):
    """Algo falló al escanear (nmap ausente, error de nmap, XML inválido)."""


class ScanCancelled(RuntimeError):
    """El usuario abortó el escaneo: el subproceso fue terminado."""


def nmap_available():
    return shutil.which("nmap") is not None


def validate_target(target):
    """Valida que el objetivo no pueda inyectar opciones a nmap ni contenga basura."""
    if not isinstance(target, str) or not target.strip():
        raise ScanError("Objetivo vacío o inválido.")
    if target != target.strip() or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in target):
        raise ScanError(f"Objetivo inválido (contiene espacios o caracteres de control): {target!r}")
    if target.startswith("-"):
        raise ScanError(f"Objetivo inválido (no puede empezar por '-'): {target!r}")
    return target


def nmap_cmd(args, xml_path, target):
    """Línea de nmap. Sin --noninteractive, nmap lee /dev/tty: le roba teclas al
    TUI y deja el terminal sin eco si lo matamos. IPv6 literal necesita -6."""
    ipv6 = ["-6"] if ":" in target else []
    return ["nmap", "--noninteractive", *ipv6, *args, "-oX", xml_path, target]


def _terminate(proc):
    """Mata el subproceso y espera a que muera, sin propagar errores."""
    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001 - matar es best-effort
        pass


def run_cancellable(cmd, timeout, cancel_event=None):
    """Ejecuta `cmd` pudiendo cancelarlo (mata el proceso) o agotar el timeout.

    stdout se descarta (nmap ya escribe el XML a fichero) y stderr va a un
    temporal para no bloquear el pipe en escaneos con mucha salida. Devuelve
    (returncode, stderr_text). Lanza ScanCancelled si `cancel_event` se activa,
    o subprocess.TimeoutExpired si se pasa de tiempo.
    """
    fd, err_path = tempfile.mkstemp(suffix=".err", prefix="ghostradar_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as errf:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=errf, text=True)
            start = time.monotonic()
            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    _terminate(proc)
                    raise ScanCancelled("Escaneo cancelado por el usuario.")
                if time.monotonic() - start > timeout:
                    _terminate(proc)
                    raise subprocess.TimeoutExpired(cmd, timeout)
                time.sleep(0.15)
        with open(err_path, "r", encoding="utf-8", errors="replace") as fh:
            return proc.returncode, fh.read()
    finally:
        try:
            os.remove(err_path)
        except OSError:
            pass


def run_nmap(target, level="estandar", timeout=600, extra_args=None, cancel_event=None):
    """Escanea `target` y devuelve el dict de resultado.

    timeout en segundos: si nmap se pasa, se corta y se lanza ScanError en vez
    de colgar el programa para siempre. Si `cancel_event` se activa durante el
    escaneo, se mata nmap y se lanza ScanCancelled.
    """
    if not nmap_available():
        raise ScanError("nmap no está instalado o no está en el PATH.")
    validate_target(target)
    if level not in SCAN_LEVELS:
        raise ScanError(f"Nivel de escaneo desconocido: {level!r}")

    args = list(SCAN_LEVELS[level]["args"])
    if extra_args:
        args += list(extra_args)

    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ghostradar_")
    os.close(fd)
    try:
        rc, err = run_cancellable(nmap_cmd(args, xml_path, target), timeout, cancel_event)
        if rc != 0:
            raise ScanError(err.strip() or f"nmap salió con código {rc}")
        if "No targets were specified" in err:  # p. ej. DNS fallido: nmap sale con 0
            raise ScanError(err.strip())
        return parse_nmap_xml(xml_path, target=target)
    except subprocess.TimeoutExpired:
        raise ScanError(f"nmap superó el tiempo límite ({timeout}s) escaneando {target}.") from None
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


def parse_nmap_xml(path, target=None):
    """Parsea un XML de nmap. Tolera host caído / sin puertos."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, FileNotFoundError, OSError) as e:
        raise ScanError(f"No pude leer el XML de nmap: {e}") from e

    hosts = root.findall("host")
    alive = [h for h in hosts if h.find("status[@state='down']") is None]
    host = next(iter(alive or hosts), None)
    if host is None:
        # nmap corrió pero el host no respondió / no había nada que parsear.
        return {"target": target, "ip": target, "up": False, "ports": []}

    addr_el = host.find("address[@addrtype='ipv4']")
    if addr_el is None:
        addr_el = host.find("address[@addrtype='ipv6']")
    if addr_el is None:
        addr_el = host.find("address")
    ip = addr_el.get("addr") if addr_el is not None else (target or "?")

    status_el = host.find("status")
    if status_el is not None and status_el.get("state") == "down":
        return {"target": target or ip, "ip": ip, "up": False, "ports": []}

    ports_parent = host.find("ports")
    ports = []
    if ports_parent is not None:
        for port_el in ports_parent.findall("port"):
            try:
                port_num = int(port_el.get("portid"))
            except (TypeError, ValueError):
                continue
            service_el = port_el.find("service")
            state_el = port_el.find("state")
            scripts = [
                {"id": s.get("id", ""), "output": strip_controls(s.get("output")).strip()}
                for s in port_el.findall("script")
            ]
            svc = service_el.attrib if service_el is not None else {}
            name = strip_controls(svc.get("name"))
            if name == "http" and svc.get("tunnel") == "ssl":
                name = "https"  # con -sV nmap reporta HTTPS como http + túnel ssl
            ports.append({
                "port": port_num,
                "protocol": port_el.get("protocol", ""),
                "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
                "service": name,
                "product": strip_controls(svc.get("product")),
                "version": strip_controls(svc.get("version")),
                "scripts": scripts,
            })

    result = {"target": target or ip, "ip": ip, "up": True, "ports": ports}
    if len(alive) > 1:
        result["omitted_hosts"] = len(alive) - 1
    return result
