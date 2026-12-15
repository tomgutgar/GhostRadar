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


def test_validate_target():
    from ghostradar.scanner import ScanError, validate_target

    for ok in ("10.0.0.5", "192.168.1.0/24", "scanme.nmap.org", "2001:db8::1", "10.0.0.1-5"):
        assert validate_target(ok) == ok

    for bad in ("", "   ", "-iL", "--script=vuln", "10.0.0.1 -oN /tmp/x", "10.0.0.1\n", "10.0.0.1\x00"):
        try:
            validate_target(bad)
            assert False, f"debería rechazar {bad!r}"
        except ScanError:
            pass


def test_parse_xml_status_down_mac_and_bad_port():
    xml_down = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="down" reason="no-response"/>
        <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
        <address addr="10.0.0.99" addrtype="ipv4"/>
      </host>
    </nmaprun>"""
    path = _write(xml_down)
    try:
        r = parse_nmap_xml(path, target="10.0.0.99")
    finally:
        os.remove(path)
    assert r["up"] is False and r["ip"] == "10.0.0.99" and r["ports"] == []

    xml_mixed = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
        <address addr="10.0.0.7" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="bad"><state state="open"/></port>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
        </ports>
      </host>
    </nmaprun>"""
    path = _write(xml_mixed)
    try:
        r = parse_nmap_xml(path, target="host")
    finally:
        os.remove(path)
    assert r["up"] is True and r["ip"] == "10.0.0.7"
    assert [p["port"] for p in r["ports"]] == [22]


def test_exploits_sanitization_and_filtering():
    assert exploits._sanitize_term("--mirror") == "mirror"
    assert exploits._sanitize_term("  -u\n\r") == "u"
    assert exploits._sanitize_term("---") == ""
    assert exploits.manual_commands("45233; rm -rf /") == []
    assert exploits.manual_commands("abc") == []

    raw = '{"RESULTS_EXPLOIT":[{"Title":"X","Path":"p","EDB-ID":"123","Codes":" CVE-2021-41773 ; BAD ; CVE-2020-12345;CVE-not-valid"}]}'
    parsed = exploits._parse(raw)
    assert len(parsed) == 1
    assert parsed[0]["cves"] == ["CVE-2021-41773", "CVE-2020-12345"]
    assert parsed[0]["manual"] == ["searchsploit -x 123", "searchsploit -m 123"]

    # exploits_for_ports no debe consultar puertos cerrados.
    called = []
    saved = exploits.find_exploits
    exploits.find_exploits = lambda prod, ver="": called.append((prod, ver)) or []
    try:
        exploits.exploits_for_ports([
            {"port": 21, "state": "closed", "product": "vsftpd", "version": "2.3.4"},
            {"port": 80, "state": "open", "product": "Apache", "version": "2.4.49"},
        ])
    finally:
        exploits.find_exploits = saved
    assert called == [("Apache", "2.4.49")]


def test_verify_mixed_state_and_xml():
    assert verify._parse_state("State: LIKELY VULNERABLE\nState: VULNERABLE") == "VULNERABLE"

    xml = """<?xml version="1.0"?>
    <nmaprun><host><ports>
      <port protocol="tcp" portid="bad"><script id="x" output="State: VULNERABLE"/></port>
      <port protocol="tcp" portid="80"><script id="s1" output="State: LIKELY VULNERABLE"/></port>
      <port protocol="udp" portid="80"><script id="s2" output="State: VULNERABLE"/></port>
    </ports></host></nmaprun>"""
    path = _write(xml)
    try:
        by_port, host_level = verify._parse_vuln_xml(path)
    finally:
        os.remove(path)
    assert host_level == []
    assert [f["id"] for f in by_port[80]] == ["s1", "s2"]


def test_rules_rejects_unsafe_target_command():
    ports = [{"port": 445, "state": "open", "service": "microsoft-ds", "product": "", "version": ""}]
    recs = rules.get_recommendations(ports, "--evil-flag")
    assert recs[0]["command"] is None


def test_report_escapes_markdown_and_html():
    host = {
        "result": {"ip": "10.0.0.1", "up": True, "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http",
             "product": "A|B\nC", "version": "1.0", "scripts": []}]},
        "recommendations": [{"port": 80, "service": "http", "friendly_service": "web",
            "product": "A|B", "version": "1.0", "suggestion": "x", "reason": "y",
            "command": None, "risk": "alta'><script>", "exploit_count": 0, "verified": None}],
        "exploits_by_port": {80: [{"title": "T", "path": "p", "edb_id": "bad'id", "cves": [], "manual": []}]},
    }
    bundle = report.build_bundle([host])
    md = report.render(bundle, "markdown")
    assert r"A\|B C" in md
    assert "exploit-db.com" not in md

    html_out = report.render(bundle, "html")
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out
    assert "exploit-db.com" not in html_out


def test_term_screen_sanitizes_control_chars():
    import io
    from ghostradar import term

    scr = term.Screen(io.StringIO())
    scr.addstr(0, 0, "ok\x1b[31m\r\n\x07!")
    rendered = "".join(ch for ch, _ in scr.cells[0][:12])
    assert "\x1b" not in rendered and "\r" not in rendered and "\n" not in rendered and "\x07" not in rendered
    assert rendered.startswith("ok ") and "!" in rendered


def test_tui_safe_report_name():
    from ghostradar import tui

    assert tui._safe_report_name("10.0.0.5") == "informe-10.0.0.5.md"
    assert tui._safe_report_name("2001:db8::1") == "informe-2001_db8_1.md"
    assert tui._safe_report_name("../../.bashrc") == "informe-bashrc.md"
    assert "/" not in tui._safe_report_name("../../etc/passwd")


def test_cli_validate_rejects_bad_numeric_args():
    from ghostradar import cli

    parser = cli._build_parser()
    assert cli._validate(parser.parse_args(["10.0.0.1", "-c", "0", "--from-xml", "x.xml", "--no-exploits"])) == 2
    assert cli._validate(parser.parse_args(["10.0.0.1", "-t", "0", "--from-xml", "x.xml", "--no-exploits"])) == 2


def test_active_commands_for_rec():
    from ghostradar import active

    host = {
        "exploits_by_port": {
            445: [{"manual": ["searchsploit -x 42315", "searchsploit -m 42315"]}],
        },
    }
    rec = {"port": 445, "command": ["smbclient", "-L", "//10.0.0.5/", "-N"]}
    cmds = active.commands_for_rec(host, rec)
    assert cmds == [
        ["smbclient", "-L", "//10.0.0.5/", "-N"],
        ["searchsploit", "-x", "42315"],
        ["searchsploit", "-m", "42315"],
    ]


def load_tests(loader, tests, pattern):
    import unittest

    suite = unittest.TestSuite()
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            suite.addTest(unittest.FunctionTestCase(fn, description=name))
    return suite


if __name__ == "__main__":
    _run_all()
