"""Checks runnables sin red: parser, reglas, scoring e informe.

Ejecuta:  python -m pytest    (o)    python tests/test_core.py
No llama a nmap ni a searchsploit; usa un XML de ejemplo.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exploitradar import report, rules
from exploitradar.scanner import parse_nmap_xml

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


def _run_all():
    checks = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in checks:
        fn()
        print(f"  ok  {fn.__name__}")
    print(f"\n{len(checks)} checks pasados.")


if __name__ == "__main__":
    _run_all()
