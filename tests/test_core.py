"""Checks runnables sin red: parser, reglas, scoring e informe.

Ejecuta:  python -m pytest    (o)    python tests/test_core.py
No llama a nmap ni a searchsploit; usa un XML de ejemplo.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ghostradar import exploits, report, rules, verify
from ghostradar.scanner import parse_nmap_xml

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
      </port>
      <port protocol="tcp" portid="9999">
        <state state="closed"/>
        <service name="raraavis"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

HOST_DOWN_XML = '<?xml version="1.0"?><nmaprun></nmaprun>'


def _write(text):
    fd, path = tempfile.mkstemp(suffix=".xml")
    os.close(fd)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def test_parse_basic():
    path = _write(SAMPLE_XML)
    try:
        r = parse_nmap_xml(path, target="10.0.0.5")
    finally:
        os.remove(path)
    assert r["ip"] == "10.0.0.5"
    assert r["up"] is True
    assert len(r["ports"]) == 3
    ftp = r["ports"][0]
    assert ftp["port"] == 21 and ftp["service"] == "ftp" and ftp["product"] == "vsftpd"


def test_parse_host_down():
    path = _write(HOST_DOWN_XML)
    try:
        r = parse_nmap_xml(path, target="1.2.3.4")
    finally:
        os.remove(path)
    assert r["up"] is False
    assert r["ports"] == []


def test_recommendations_skip_closed():
    path = _write(SAMPLE_XML)
    try:
        r = parse_nmap_xml(path, target="10.0.0.5")
    finally:
        os.remove(path)
    recs = rules.get_recommendations(r["ports"], r["ip"])
    # El puerto cerrado 9999 no debe aparecer; sí los dos abiertos.
    ports = {rec["port"] for rec in recs}
    assert ports == {21, 80}


def test_exploit_bumps_to_critica_and_sorts_first():
    recs = [
        {"port": 80, "service": "http", "friendly_service": "web", "product": "", "version": "",
         "suggestion": "x", "reason": "y", "command": None, "risk": "baja", "exploit_count": 0},
        {"port": 21, "service": "ftp", "friendly_service": "ftp", "product": "vsftpd", "version": "2.3.4",
         "suggestion": "x", "reason": "y", "command": None, "risk": "alta", "exploit_count": 0},
    ]
    fake_exploits = {21: [{"edb_id": "17491", "title": "vsftpd backdoor", "cves": ["CVE-2011-2523"]}]}
    rules.apply_exploit_risk(recs, fake_exploits)
    assert next(r for r in recs if r["port"] == 21)["risk"] == "critica"
    ordered = rules.sort_by_risk(recs)
    assert ordered[0]["port"] == 21  # crítica primero


def test_min_risk_order():
    assert rules.RISK_ORDER["critica"] > rules.RISK_ORDER["alta"] > rules.RISK_ORDER["baja"]


def test_report_formats_render():
    path = _write(SAMPLE_XML)
    try:
        r = parse_nmap_xml(path, target="10.0.0.5")
    finally:
        os.remove(path)
    recs = rules.sort_by_risk(rules.get_recommendations(r["ports"], r["ip"]))
    bundle = report.build_bundle([{"result": r, "recommendations": recs, "exploits_by_port": {}}])

    md = report.render(bundle, "markdown")
    assert "10.0.0.5" in md and "Recomendaciones" in md

    js = report.render(bundle, "json")
    assert '"ip": "10.0.0.5"' in js

    html_out = report.render(bundle, "html")
    assert "<html" in html_out and "10.0.0.5" in html_out


def test_verify_parse_state():
    assert verify._parse_state("  VULNERABLE:\n    State: VULNERABLE") == "VULNERABLE"
    assert verify._parse_state("State: LIKELY VULNERABLE") == "LIKELY"
    assert verify._parse_state("State: NOT VULNERABLE") == "NOT"
    assert verify._parse_state("") == "NOT"


def test_apply_verification_marks_and_bumps_risk():
    recs = [
        {"port": 80, "risk": "baja", "verified": None},
        {"port": 22, "risk": "media", "verified": None},
        {"port": 21, "risk": "alta", "verified": None},
        {"port": 25, "risk": "media", "verified": None},
    ]
    vuln = {
        80: [{"id": "a", "output": "", "state": "VULNERABLE"}],
        22: [{"id": "b", "output": "", "state": "LIKELY"}],
        21: [{"id": "c", "output": "", "state": "NOT"}],
        # 25 no aparece: queda sin verificar (None)
    }
    rules.apply_verification(recs, vuln)
    by_port = {r["port"]: r for r in recs}
    assert by_port[80]["verified"] == "VULNERABLE" and by_port[80]["risk"] == "critica"
    assert by_port[22]["verified"] == "LIKELY" and by_port[22]["risk"] == "alta"
    assert by_port[21]["verified"] == "NOT" and by_port[21]["risk"] == "alta"  # no baja
    assert by_port[25]["verified"] is None


def test_manual_commands():
    assert exploits.manual_commands("45233") == ["searchsploit -x 45233", "searchsploit -m 45233"]
    assert exploits.manual_commands("") == []


def test_report_includes_verification_and_links():
    host = {
        "result": {"ip": "10.0.0.9", "up": True, "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http",
             "product": "Apache", "version": "2.4.49", "scripts": []}]},
        "recommendations": [{"port": 80, "service": "http", "friendly_service": "web",
            "product": "Apache", "version": "2.4.49", "suggestion": "x", "reason": "y",
            "command": None, "risk": "critica", "exploit_count": 1, "verified": "VULNERABLE"}],
        "exploits_by_port": {80: [{"title": "Path Traversal", "path": "p", "edb_id": "50383",
            "cves": ["CVE-2021-41773"], "manual": exploits.manual_commands("50383")}]},
        "vuln_by_port": {80: [{"id": "http-vuln", "output": "State: VULNERABLE", "state": "VULNERABLE"}]},
        "vuln_host": [],
    }
    bundle = report.build_bundle([host])
    for fmt in ("markdown", "html"):
        txt = report.render(bundle, fmt)
        assert "CONFIRMADA" in txt
        assert "nvd.nist.gov/vuln/detail/CVE-2021-41773" in txt
        assert "exploit-db.com/exploits/50383" in txt
        assert "searchsploit -m 50383" in txt


def test_suggestion_fills_real_ip_and_port():
    ports = [
        {"port": 80, "state": "open", "service": "http", "product": "", "version": ""},
        {"port": 445, "state": "open", "service": "netbios-ssn", "product": "", "version": ""},
        {"port": 1234, "state": "open", "service": "raro", "product": "", "version": ""},
    ]
    recs = {r["port"]: r for r in rules.get_recommendations(ports, "192.168.37.148")}
    # http: gobuster/nikto deben llevar la IP real, sin el placeholder.
    assert "192.168.37.148" in recs[80]["suggestion"]
    assert "<ip>" not in recs[80]["suggestion"]
    # DEFAULT_RULE: <puerto> y <ip> rellenados.
    assert "192.168.37.148" in recs[1234]["suggestion"]
    assert "1234" in recs[1234]["suggestion"]
    assert "<puerto>" not in recs[1234]["suggestion"]
    # El command precalculado sigue con la IP real.
    assert recs[445]["command"] == ["smbclient", "-L", "//192.168.37.148/", "-N"]


def test_run_cancellable_kills_process():
    import subprocess
    import threading
    import time
    from ghostradar import scanner

    # Proceso largo que cancelamos enseguida: debe morir, no esperar.
    ev = threading.Event()
    threading.Timer(0.3, ev.set).start()
    t0 = time.monotonic()
    try:
        scanner.run_cancellable(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=30, cancel_event=ev)
        assert False, "debería haberse cancelado"
    except scanner.ScanCancelled:
        assert time.monotonic() - t0 < 3

    # Un returncode != 0 se refleja junto con stderr.
    rc, err = scanner.run_cancellable(
        [sys.executable, "-c", "import sys; sys.stderr.write('x'); sys.exit(2)"], timeout=10)
    assert rc == 2 and "x" in err


def _run_all():
    checks = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in checks:
        fn()
        print(f"  ok  {fn.__name__}")
    print(f"\n{len(checks)} checks pasados.")


def test_tui_logo_and_icon_are_aligned():
    from ghostradar import tui
    assert len({len(ln) for ln in tui.LOGO}) == 1          # todas las filas igual de anchas
    assert all(len(set(len(g) for g in rows)) == 1 for rows in tui._GLYPHS.values())
    assert tui.ICON[0].strip(tui._BLANK) and tui.ICON[-1].strip(tui._BLANK)  # sin filas vacías
    assert any(ln[:1].strip(tui._BLANK) for ln in tui.ICON)  # pegado a la izquierda


def test_tui_scan_error_is_reported_not_crash():
    # Regresión: el recuadro animado pisaba el dict del resultado y un
    # ScanError (p. ej. nmap no instalado) tumbaba el TUI.
    import time
    from ghostradar import tui
    from ghostradar.scanner import ScanError

    class Scr:
        def getmaxyx(self): return 30, 100
        def getch(self): return -1
        def addstr(self, *a): pass
        erase = refresh = nodelay = border = attron = attroff = addstr

    def boom(*a, **k):
        time.sleep(0.3)  # que dé tiempo a pintar algún fotograma
        raise ScanError("nmap no está instalado o no está en el PATH.")

    saved = tui.engine.analyze
    tui.engine.analyze = boom
    try:
        app = tui.Tui(Scr())
        app.form["target"] = "10.0.0.5"
        assert app.scanning_screen() == "results"
        assert app.host is None and "nmap" in app.message
    finally:
        tui.engine.analyze = saved


if __name__ == "__main__":
    _run_all()
