"""Reglas por servicio: qué probar en cada uno y por qué, con nivel de riesgo.

Las reglas se eligen por el NOMBRE del servicio que reporta nmap, no por puerto
fijo (así SMB en 445 o en 139 cae en la misma regla). Si no hay regla, se usa
DEFAULT_RULE y se deja constancia de que hay que mirarlo a mano.

Niveles de riesgo, de menor a mayor: baja < media < alta < critica.
"critica" se reserva para cuando searchsploit encuentra un exploit público real.
"""

RISK_ORDER = {"baja": 1, "media": 2, "alta": 3, "critica": 4}


def _cmd(*parts):
    return list(parts)


RULES_BY_SERVICE = {
    "ftp": {
        "tool": "comprobar login anónimo (ftp <ip>, usuario 'anonymous')",
        "reason": "muchos servidores FTP mal configurados permiten acceso sin contraseña",
        "command": None, "risk": "alta",
    },
    "ssh": {
        "tool": "buscar exploits conocidos para la versión detectada (searchsploit)",
        "reason": "una versión antigua de SSH puede tener vulnerabilidades públicas conocidas",
        "command": None, "risk": "media",
    },
    "telnet": {
        "tool": "probar credenciales por defecto, o fuerza bruta controlada con hydra",
        "reason": "telnet viaja todo en texto plano (incluidas contraseñas), fácil de interceptar",
        "command": None, "risk": "alta",
    },
    "smtp": {
        "tool": "enumerar usuarios: smtp-user-enum, o a mano con nc <ip> 25 (VRFY/EXPN)",
        "reason": "muchos servidores de correo revelan qué usuarios existen antes de autenticar",
        "command": None, "risk": "media",
    },
    "domain": {
        "tool": "probar transferencia de zona: dig axfr @<ip> <dominio>",
        "reason": "un DNS mal configurado puede filtrar todos sus registros internos de golpe",
        "command": None, "risk": "media",
    },
    "http": {
        "tool": "gobuster dir -u http://<ip>:<puerto> -w <wordlist>  /  nikto -h <ip> -p <puerto>",
        "reason": "hay un servidor web: se pueden descubrir rutas ocultas o vulnerabilidades conocidas",
        "command": None, "risk": "baja",
    },
    "https": {
        "tool": "gobuster dir -u https://<ip>:<puerto> -w <wordlist> -k  /  nikto -h <ip> -p <puerto> -ssl",
        "reason": "mismo motivo que HTTP, pero cifrado",
        "command": None, "risk": "baja",
    },
    "netbios-ssn": {
        "tool": "smbclient -L //<ip>/ -N",
        "reason": "SMB mal configurado puede permitir listar o leer carpetas compartidas sin credenciales",
        "command": _cmd("smbclient", "-L", "//{ip}/", "-N"), "risk": "alta",
    },
    "microsoft-ds": {
        "tool": "smbclient -L //<ip>/ -N",
        "reason": "mismo servicio SMB, reportado con otro nombre según la versión",
        "command": _cmd("smbclient", "-L", "//{ip}/", "-N"), "risk": "alta",
    },
    "mysql": {
        "tool": "mysql -h <ip> -u root (probar sin contraseña)",
        "reason": "MySQL accesible desde fuera puede permitir acceso remoto si no está bien protegido",
        "command": None, "risk": "alta",
    },
    "postgresql": {
        "tool": "psql -h <ip> -U postgres (probar contraseña por defecto o vacía)",
        "reason": "credenciales por defecto son comunes en bases de datos expuestas",
        "command": None, "risk": "alta",
    },
    "ms-wbt-server": {
        "tool": "comprobar credenciales por defecto, o fuerza bruta controlada (hydra/crowbar)",
        "reason": "RDP expuesto es un vector de acceso inicial muy común si las credenciales son débiles",
        "command": None, "risk": "alta",
    },
    "nfs": {
        "tool": "showmount -e <ip>",
        "reason": "NFS mal configurado puede permitir montar carpetas remotas sin autenticación",
        "command": _cmd("showmount", "-e", "{ip}"), "risk": "alta",
    },
    "snmp": {
        "tool": "snmpwalk -c public -v1 <ip>",
        "reason": "SNMP con el community string por defecto ('public') filtra mucha información",
        "command": _cmd("snmpwalk", "-c", "public", "-v1", "{ip}"), "risk": "alta",
    },
    "rpcbind": {
        "tool": "rpcinfo -p <ip>",
        "reason": "revela qué otros servicios RPC (como NFS) están activos, útil para mapear",
        "command": _cmd("rpcinfo", "-p", "{ip}"), "risk": "media",
    },
    "irc": {
        "tool": "conectarse y revisar la versión del servidor",
        "reason": "algunas versiones de servidores IRC han tenido backdoors famosos",
        "command": None, "risk": "media",
    },
    "exec": {
        "tool": "rexec/rsh — probar ejecución remota (confía en la IP de origen)",
        "reason": "los servicios 'r' heredados autentican por IP de origen (.rhosts), fáciles de abusar",
        "command": None, "risk": "alta",
    },
    "login": {
        "tool": "rlogin -l root <ip> (si hay .rhosts mal configurado)",
        "reason": "rlogin es el equivalente antiguo a SSH pero sin cifrado ni verificación real",
        "command": None, "risk": "alta",
    },
    "shell": {
        "tool": "rsh <ip> 'id' (probar ejecución remota directa)",
        "reason": "rsh ejecuta comandos remotos confiando en la IP de origen, sin autenticación real",
        "command": None, "risk": "alta",
    },
    # --- Añadidos en la versión pro ---
    "ldap": {
        "tool": "ldapsearch -x -H ldap://<ip> -b '' -s base  (probar bind anónimo)",
        "reason": "un LDAP con bind anónimo puede volcar toda la estructura del directorio",
        "command": None, "risk": "media",
    },
    "imap": {
        "tool": "revisar banner y probar login en claro (nc <ip> 143)",
        "reason": "IMAP sin TLS expone credenciales; versiones viejas tienen fallos conocidos",
        "command": None, "risk": "media",
    },
    "pop3": {
        "tool": "revisar banner y probar login en claro (nc <ip> 110)",
        "reason": "POP3 sin TLS expone credenciales en texto plano",
        "command": None, "risk": "media",
    },
    "vnc": {
        "tool": "vncviewer <ip>  /  nmap --script vnc-info <ip>",
        "reason": "VNC expuesto sin o con contraseña débil da escritorio remoto directo",
        "command": None, "risk": "alta",
    },
    "redis": {
        "tool": "redis-cli -h <ip> ping / info  (probar acceso sin auth)",
        "reason": "Redis sin autenticación permite leer/escribir datos y a veces RCE",
        "command": None, "risk": "alta",
    },
    "mongodb": {
        "tool": "mongosh --host <ip> --eval 'db.adminCommand({listDatabases:1})'",
        "reason": "MongoDB sin autenticación expone todas las bases de datos",
        "command": None, "risk": "alta",
    },
    "elasticsearch": {
        "tool": "curl http://<ip>:9200/_cat/indices",
        "reason": "Elasticsearch abierto suele exponer índices enteros sin autenticación",
        "command": None, "risk": "alta",
    },
}

DEFAULT_RULE = {
    "tool": "nmap -sC -sV -p<puerto> <ip>  (revisar el banner a mano)",
    "reason": "no hay una regla específica todavía para este servicio; investígalo manualmente",
    "command": None, "risk": "baja",
}

FRIENDLY_SERVICE_NAMES = {
    "ftp": "Transferencia de archivos (FTP)",
    "ssh": "Acceso remoto seguro (SSH)",
    "telnet": "Acceso remoto sin cifrar (Telnet)",
    "smtp": "Correo saliente (SMTP)",
    "domain": "Servidor de nombres (DNS)",
    "http": "Página web (HTTP)",
    "https": "Página web cifrada (HTTPS)",
    "netbios-ssn": "Carpetas compartidas (SMB)",
    "microsoft-ds": "Carpetas compartidas (SMB)",
    "mysql": "Base de datos (MySQL)",
    "postgresql": "Base de datos (PostgreSQL)",
    "ms-wbt-server": "Escritorio remoto (RDP)",
    "nfs": "Carpetas compartidas remotas (NFS)",
    "snmp": "Información del sistema (SNMP)",
    "rpcbind": "Servicios remotos activos (RPC)",
    "irc": "Chat (IRC)",
    "exec": "Ejecución remota antigua (rexec)",
    "login": "Inicio de sesión remoto antiguo (rlogin)",
    "shell": "Ejecución remota antigua (rsh)",
    "ldap": "Directorio (LDAP)",
    "imap": "Correo entrante (IMAP)",
    "pop3": "Correo entrante (POP3)",
    "vnc": "Escritorio remoto (VNC)",
    "redis": "Base de datos en memoria (Redis)",
    "mongodb": "Base de datos (MongoDB)",
    "elasticsearch": "Buscador/almacén (Elasticsearch)",
}


def _is_safe_target_arg(target_ip):
    """Comprueba que target_ip sea seguro como argumento de CLI (sin '-' inicial ni espacios)."""
    return (
        isinstance(target_ip, str)
        and bool(target_ip)
        and not target_ip.startswith("-")
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in target_ip)
    )


def get_recommendations(ports, target_ip):
    """Una recomendación por cada puerto abierto, con su riesgo y comando listo."""
    recs = []
    safe_target = _is_safe_target_arg(target_ip)
    for p in ports:
        if p["state"] != "open":
            continue
        key = (p["service"] or "").lower()
        rule = RULES_BY_SERVICE.get(key, DEFAULT_RULE)
        command = None
        if rule["command"] and safe_target:
            command = [arg.format(ip=target_ip) for arg in rule["command"]]
        # Rellena la IP y el puerto reales en la sugerencia para copiar/pegar.
        suggestion = (rule["tool"]
                      .replace("<ip>", target_ip)
                      .replace("<puerto>", str(p["port"])))
        recs.append({
            "port": p["port"],
            "service": p["service"],
            "friendly_service": FRIENDLY_SERVICE_NAMES.get(key, p["service"] or "?"),
            "product": p.get("product", ""),
            "version": p.get("version", ""),
            "suggestion": suggestion,
            "reason": rule["reason"],
            "command": command,
            "risk": rule["risk"],
            "exploit_count": 0,
            # None = sin verificar; 'VULNERABLE'/'LIKELY'/'NOT' tras --verify.
            "verified": None,
        })
    return recs


def apply_exploit_risk(recommendations, exploits_by_port):
    """Si un puerto tiene exploit público, su riesgo sube a 'critica'."""
    for r in recommendations:
        count = len(exploits_by_port.get(r["port"], []))
        r["exploit_count"] = count
        if count:
            r["risk"] = "critica"
    return recommendations


def apply_verification(recommendations, vuln_by_port):
    """Marca cada recomendación según la verificación NSE y ajusta el riesgo.

    - VULNERABLE confirmado -> riesgo 'critica'.
    - Probable (LIKELY)     -> riesgo 'alta' como mínimo.
    - Comprobado y nada     -> 'NOT' (baja el ruido: sabemos que NSE no lo vio).
    - Puerto sin comprobar  -> se queda en None.
    """
    for r in recommendations:
        states = {f["state"] for f in vuln_by_port.get(r["port"], [])}
        if "VULNERABLE" in states:
            r["verified"] = "VULNERABLE"
            r["risk"] = "critica"
        elif "LIKELY" in states:
            r["verified"] = "LIKELY"
            if RISK_ORDER[r["risk"]] < RISK_ORDER["alta"]:
                r["risk"] = "alta"
        elif states:  # hubo scripts pero ninguno marcó vulnerable
            r["verified"] = "NOT"
    return recommendations


def sort_by_risk(recommendations):
    """Ordena de más peligroso a menos; a igual riesgo, por número de puerto."""
    return sorted(
        recommendations,
        key=lambda r: (-RISK_ORDER.get(r["risk"], 0), r["port"]),
    )
