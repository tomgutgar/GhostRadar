"""Verificación NO intrusiva con los scripts NSE de nmap (categoría `vuln`).

Confirma si un servicio es *realmente* vulnerable, en vez de inferirlo solo por
la versión del banner. Esto es detección, no explotación: se excluyen de forma
explícita las categorías `exploit` (que lanzan el exploit) y `dos` (que pueden
tumbar el servicio). El humano sigue siendo quien decide explotar y contra qué.
"""
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from .scanner import (
    ScanError,
    nmap_available,
    nmap_cmd,
    run_cancellable,
    validate_target,
)
from .terminal import strip_controls

# Solo detección de vulnerabilidades. Nunca explotación ni denegación de servicio.
VULN_SCRIPT_SELECTOR = "vuln and not (dos or exploit)"


def _parse_state(output):
    """Interpreta la salida de un script NSE de la librería `vulns`.

    Devuelve 'VULNERABLE', 'LIKELY' (probable) o 'NOT' (no confirmado).
    """
    up = output.upper()
    if "STATE: VULNERABLE" in up:
        return "VULNERABLE"
    if "STATE: LIKELY VULNERABLE" in up or "LIKELY VULNERABLE" in up:
        return "LIKELY"
    # Respaldo para scripts que no usan la librería estándar.
    if "VULNERABLE" in up and "NOT VULNERABLE" not in up:
        return "VULNERABLE"
    return "NOT"


def _parse_vuln_xml(path):
    """Extrae los scripts vuln por puerto y a nivel de host del XML de nmap."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, FileNotFoundError, OSError) as e:
        raise ScanError(f"No pude leer el XML de verificación: {e}") from e

    by_port, host_level = {}, []
    host = root.find("host")
    if host is None:
        return by_port, host_level

    ports_parent = host.find("ports")
    if ports_parent is not None:
        for port_el in ports_parent.findall("port"):
            try:
                port_num = int(port_el.get("portid"))
            except (TypeError, ValueError):
                continue
            findings = []
            for s in port_el.findall("script"):
                out = strip_controls(s.get("output")).strip()
                findings.append({"id": s.get("id", ""), "output": out, "state": _parse_state(out)})
            if findings:
                by_port.setdefault(port_num, []).extend(findings)

    hostscript = host.find("hostscript")
    if hostscript is not None:
        for s in hostscript.findall("script"):
            out = strip_controls(s.get("output")).strip()
            host_level.append({"id": s.get("id", ""), "output": out, "state": _parse_state(out)})

    return by_port, host_level


def run_vuln_scripts(target, ports, timeout=600, cancel_event=None):
    """Lanza los scripts NSE `vuln` (no intrusivos) contra los puertos abiertos.

    Devuelve (by_port, host_level). Requiere escaneo en vivo: no se puede hacer
    sobre un XML ya existente porque los scripts tienen que hablar con el host.
    Si `cancel_event` se activa, se mata nmap y se lanza ScanCancelled.
    """
    if not nmap_available():
        raise ScanError("nmap no está instalado o no está en el PATH.")
    validate_target(target)
    open_ports = sorted({p["port"] for p in ports if p.get("state") == "open"})
    if not open_ports:
        return {}, []
    port_arg = ",".join(str(p) for p in open_ports)

    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ghostradar_vuln_")
    os.close(fd)
    try:
        rc, err = run_cancellable(
            nmap_cmd(["-sV", "-p", port_arg, "--script", VULN_SCRIPT_SELECTOR], xml_path, target),
            timeout, cancel_event)
        if rc != 0:
            raise ScanError(err.strip() or f"nmap (verify) salió con código {rc}")
        return _parse_vuln_xml(xml_path)
    except subprocess.TimeoutExpired:
        raise ScanError(f"La verificación NSE superó el tiempo límite ({timeout}s).") from None
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass
