"""Colores ANSI y tablas en texto plano. Cero dependencias.

Si la salida no es una terminal (p. ej. se redirige a un archivo) o la variable
de entorno NO_COLOR existe, no se pintan colores: el texto sale limpio.
"""
import os
import re
import sys

_ENABLED = sys.stdout.isatty() and "NO_COLOR" not in os.environ

_CODES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "gray": "\033[90m",
    "brightred": "\033[91m",
    "brightgreen": "\033[92m",
}

# Color de cada nivel de riesgo, de menor a mayor.
RISK_COLOR = {
    "baja": "green",
    "media": "yellow",
    "alta": "red",
    "critica": "brightred",
}


_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_controls(text):
    """Quita caracteres de control (C0 salvo tab/salto de línea, y C1) de un texto
    remoto, para que un banner no pueda colar secuencias de escape en el terminal."""
    return _CTRL_RE.sub("", text or "")


def color(text, *names):
    if not _ENABLED or not names:
        return text
    prefix = "".join(_CODES[n] for n in names if n in _CODES)
    return f"{prefix}{text}{_CODES['reset']}"


def risk_tag(risk):
    """Devuelve el nivel de riesgo pintado y en mayúsculas (CRITICA, ALTA...)."""
    return color(risk.upper(), RISK_COLOR.get(risk, "gray"), "bold")


# Etiqueta del estado de verificación NSE de cada recomendación.
_VERIFY_TAG = {
    "VULNERABLE": ("confirmada", "brightred", "bold"),
    "LIKELY": ("probable", "yellow", "bold"),
    "NOT": ("no vista", "gray"),
    None: ("sin verif.", "gray"),
}


def verify_tag(state):
    text, *names = _VERIFY_TAG.get(state, _VERIFY_TAG[None])
    return color(text, *names)


def table(headers, rows):
    """Tabla monoespaciada simple. `rows` es lista de listas de strings.

    El coloreado de cada celda se respeta para el ancho visible (ignora los
    códigos ANSI al medir), así las columnas quedan alineadas aunque haya color.
    """
    def visible_len(s):
        # Longitud sin contar los códigos de escape ANSI.
        out, i = 0, 0
        while i < len(s):
            if s[i] == "\033":
                while i < len(s) and s[i] != "m":
                    i += 1
                i += 1
            else:
                out += 1
                i += 1
        return out

    cols = len(headers)
    widths = [visible_len(h) for h in headers]
    for row in rows:
        for i in range(cols):
            widths[i] = max(widths[i], visible_len(str(row[i])))

    def fmt(row, bold=False):
        cells = []
        for i in range(cols):
            cell = str(row[i])
            pad = widths[i] - visible_len(cell)
            text = cell + " " * pad
            cells.append(color(text, "bold") if bold else text)
        return "  ".join(cells)

    sep = "  ".join("-" * w for w in widths)
    lines = [fmt(headers, bold=True), color(sep, "gray")]
    lines += [fmt(r) for r in rows]
    return "\n".join(lines)


def info(msg):
    print(color("[*] ", "cyan") + msg)


def ok(msg):
    print(color("[+] ", "green") + msg)


def warn(msg):
    print(color("[!] ", "yellow") + msg, file=sys.stderr)


def error(msg):
    print(color("[x] ", "red") + msg, file=sys.stderr)
