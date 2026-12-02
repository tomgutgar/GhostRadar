"""Pipeline compartido por la CLI y la TUI: escanear -> reglas -> exploits -> rank.

Devuelve un dict de host:
    {"result": {...}, "recommendations": [...], "exploits_by_port": {...},
     "vuln_by_port": {...}, "vuln_host": [...]}
"""
from . import exploits as exploits_mod
from . import rules
from . import verify as verify_mod
from .scanner import parse_nmap_xml, run_nmap


def analyze(target, level="estandar", from_xml=None, do_exploits=True,
            min_risk="baja", timeout=600, do_verify=False, cancel_event=None):
    """Analiza un objetivo (escaneando o leyendo un XML) y devuelve el host dict.

    Si `do_verify`, lanza además los scripts NSE `vuln` (no intrusivos) para
    confirmar qué vulnerabilidades son reales y no solo inferidas por versión.
    `cancel_event` (threading.Event) permite abortar: mata nmap y lanza
    ScanCancelled.
    """
    if from_xml:
        result = parse_nmap_xml(from_xml, target=target)
    else:
        result = run_nmap(target, level=level, timeout=timeout, cancel_event=cancel_event)

    recs = rules.get_recommendations(result["ports"], result["ip"])

    exploits_by_port = {}
    if do_exploits and result.get("up", True):
        exploits_by_port = exploits_mod.exploits_for_ports(
            result["ports"], cancel_event=cancel_event)
        rules.apply_exploit_risk(recs, exploits_by_port)

    vuln_by_port, vuln_host = {}, []
    if do_verify and result.get("up", True):
        vuln_by_port, vuln_host = verify_mod.run_vuln_scripts(
            result["ip"], result["ports"], timeout=timeout, cancel_event=cancel_event)
        rules.apply_verification(recs, vuln_by_port)

    threshold = rules.RISK_ORDER[min_risk]
    recs = [r for r in recs if rules.RISK_ORDER[r["risk"]] >= threshold]
    recs = rules.sort_by_risk(recs)

    return {
        "result": result,
        "recommendations": recs,
        "exploits_by_port": exploits_by_port,
        "vuln_by_port": vuln_by_port,
        "vuln_host": vuln_host,
    }
