"""Interfaz de terminal (TUI) de GhostRadar, con curses (stdlib).

Pantallas: portada animada (Gengar + logo) -> formulario -> escaneando -> resultados.
Comparte el mismo motor que la CLI (ghostradar.engine).
"""
import curses
import os
import random
import shlex
import shutil
import subprocess
import sys
import threading
import time

from . import active, engine, report
from .rules import RISK_ORDER
from .scanner import SCAN_LEVELS, ScanCancelled, ScanError

# Tu icono de radar, pintado en morado en la portada.
_ICON_RAW = r"""⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠢⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡄⠀⠀⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣷⡀⠀⠀⠑⢄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣧⠀⠀⠀⠀⠑⢄⠀⠀⠀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⡠⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣿⣿⣇⠀⠀⠀⠀⠀⠑⢄⣰⠉⠢⣀⠐⡀⢀⣀⠤⠐⠂⠉⠀⡼⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⢠⣀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣆⠀⠀⠀⠀⠀⠀⠙⠀⠀⠈⠀⠈⠁⠀⠀⠀⠀⠀⣼⠁⠀⣀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⢴⣶⣾⣿⡟⠲⢤⣀⠀⠀⠀⣿⣿⣿⣿⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢨⣟⣁⣀⣀⣀⣀⣀⣀⣀⣀⡀⠀⠀⠀⠀⠀⢀⠀
⠀⣨⣿⣿⣷⣄⠀⠈⠑⠢⠄⠛⠛⠿⠧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣠⣤⠞⠁
⠈⠉⠻⣿⣿⣿⣷⣄⠀⣤⣤⣤⣶⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣶⣿⡷⠂⠀⠀⠀⠀⢀⣀⣤⣶⣿⡿⠟⠁⠀⠀
⠀⠀⠀⠈⢿⣿⣿⣿⣧⣿⣿⣿⡟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣴⣿⣿⣿⣿⠞⠁⣀⣤⣴⣾⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠘⣿⣿⣿⣿⣿⣿⣿⣿⣷⣶⠆⢃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⣴⣿⣿⣿⣿⣿⣿⣷⣾⣿⣿⣿⣿⣿⣿⠟⠉⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠘⣿⣿⣿⣿⣿⣿⣿⣿⡏⠀⠀⢆⠀⠀⢀⠀⠀⠀⠀⠀⠀⣨⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⡀⠀⠀⢈⣶⣶⣾⣿⣦⣤⠄⠀⠀⢠⣿⣿⣿⡿⠟⢻⣿⣿⣿⣿⣿⣿⣿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⣸⣿⣿⣿⣿⣿⡿⣿⣿⣷⣄⠀⠀⠘⣿⣿⣿⣿⣿⣿⣁⣴⣿⡿⠟⠉⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⠒⠒⠒⠤⠤⠤⠀⢀⣀⡀⠀⠀⠀
⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⡇⠈⢻⣿⣿⣿⣶⣶⣿⣿⣿⣿⣿⣿⡿⠛⠙⠃⠀⠀⠀⢠⣿⣿⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠷⣀⠀⠀
⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⡇⠀⡸⠉⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣤⣄⣀⣀⣠⣴⣿⣿⣿⣿⣿⣿⣿⣥⣤⣀⠀⠀⠀⠀⠀⠀⠀⣀⡌⠁⠀⠀
⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣷⡀⡇⠀⠀⠀⡸⠙⠻⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣟⠋⠁⠀⣀⣠⡤⠖⠚⠉⠉⠁⠀⠀⠀
⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣦⡀⠀⢀⠃⠀⠀⠀⠀⠀⢩⠉⠉⠉⠉⢻⠉⠉⣩⣿⣿⣿⣿⣿⣿⣿⣿⡷⠾⠛⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣜⡀⠀⠀⠀⠀⠀⡘⠀⠀⠀⠀⣼⣠⣾⣿⣿⣿⣿⣿⣿⣿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣦⣤⣤⣇⣀⣀⣤⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⠏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠈⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠸⣿⣿⣿⣿⠉⠙⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠃⠀⠀⠀⠀⠀⠉⠻⣿⣿⣿⣿⠿⠿⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⠏⠀⠀⠈⢿⣿⣿⣿⣿⣿⣿⣿⣿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢿⣿⣿⣿⣿⣿⠟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠻⠿⠟⠋⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀""".splitlines()

_BLANK = " ⠀"  # espacio normal y braille vacío


def _trim(lines):
    """Quita filas/columnas vacías alrededor del dibujo para centrarlo de verdad."""
    rows = [ln.rstrip(_BLANK) for ln in lines]
    while rows and not rows[0]:
        rows.pop(0)
    while rows and not rows[-1]:
        rows.pop()
    left = min(len(r) - len(r.lstrip(_BLANK)) for r in rows if r)
    return [r[left:] for r in rows]


ICON = _trim(_ICON_RAW)
ICON_W = max(map(len, ICON))

# Letras "ANSI Shadow": relleno █ en el morado de Gengar y sombra ╗═║ en morado oscuro.
_GLYPHS = {
    "G": [" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "H": ["██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "S": ["███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
}


def _banner(word):
    return ["".join(_GLYPHS[c][row] for c in word) for row in range(6)]


def _logo():
    top, bottom = _banner("GHOST"), _banner("RADAR")
    width = max(len(top[0]), len(bottom[0]))
    return [ln.center(width) for ln in top + [""] + bottom]


LOGO = _logo()
LOGO_W = len(LOGO[0])
SUBTITLE = "» triage de pentest · nmap + searchsploit · modo fantasma «"
_SPIN = "⣾⣽⣻⢿⡿⣟⣯⣷"

# Pares de color de curses.
(P_PURPLE, P_BAJA, P_MEDIA, P_ALTA, P_CRIT, P_SEL, P_DIM, P_TITLE,
 P_GHOST) = range(1, 10)
_RISK_PAIR = {"baja": P_BAJA, "media": P_MEDIA, "alta": P_ALTA, "critica": P_CRIT}
_FIELDS = ["target", "xml", "level", "exploits", "verify", "min_risk"]
_RISKS = ["baja", "media", "alta", "critica"]


def _init_colors():
    curses.start_color()
    curses.use_default_colors()
    purple = 141 if curses.COLORS >= 256 else curses.COLOR_MAGENTA
    curses.init_pair(P_PURPLE, purple, -1)
    curses.init_pair(P_BAJA, curses.COLOR_GREEN, -1)
    curses.init_pair(P_MEDIA, curses.COLOR_YELLOW, -1)
    curses.init_pair(P_ALTA, curses.COLOR_RED, -1)
    curses.init_pair(P_CRIT, curses.COLOR_RED, -1)
    curses.init_pair(P_SEL, curses.COLOR_BLACK, purple)
    curses.init_pair(P_DIM, curses.COLOR_WHITE, -1)
    curses.init_pair(P_TITLE, purple, -1)
    curses.init_pair(P_GHOST, 54 if curses.COLORS >= 256 else curses.COLOR_MAGENTA, -1)


def _draw_sprite(scr, y, x, line, attr):
    """Pinta solo los trozos con tinta: las celdas vacías (espacio o braille
    vacío) no se tocan, así se ve el fondo del terminal y no un recuadro."""
    i = 0
    while i < len(line):
        if line[i] in _BLANK:
            i += 1
            continue
        j = i
        while j < len(line) and line[j] not in _BLANK:
            j += 1
        _addstr(scr, y, x + i, line[i:j], attr)
        i = j


def _draw_logo_line(scr, y, x, line):
    """Pinta una fila del logo (portada ANSI): █ en morado, la sombra más oscura."""
    i = 0
    while i < len(line):
        solid = line[i] == "█"
        j = i
        while j < len(line) and (line[j] == "█") == solid:
            j += 1
        if line[i:j].strip():
            _addstr(scr, y, x + i, line[i:j], "purple_bold" if solid else "shadow")
        i = j


def _addstr(scr, y, x, text, attr=0):
    """addstr que nunca revienta si se sale de la pantalla."""
    h, w = scr.getmaxyx()
    if 0 <= y < h and x < w:
        try:
            scr.addstr(y, x, text[: max(0, w - x - 1)], attr)
        except curses.error:
            pass


# ------------------------------------------------------------------ portada
# Se pinta ANTES de arrancar curses y con ANSI a mano: el curses de Windows
# (PDCurses) convierte el "fondo por defecto" en negro explícito, y cada
# carácter de Gengar salía con su recuadro. Aquí solo se cambia el color de
# letra y nunca el fondo, así se ve el terminal detrás, como un PNG.
_SGR = {"purple": "38;5;141", "purple_bold": "1;38;5;141", "purple_dim": "2;38;5;141",
        "shadow": "38;5;91", "ghost": "38;5;54", "dim": "37"}


class _AnsiCanvas:
    """Lienzo con la interfaz mínima de una ventana curses (getmaxyx, erase,
    addstr, refresh) para reutilizar _addstr y compañía."""

    def __init__(self, out):
        self.out = out
        self.size = None

    def getmaxyx(self):
        return self.h, self.w

    def erase(self):
        self.w, self.h = shutil.get_terminal_size()
        if (self.w, self.h) != self.size:
            self.out.write("\033[2J")  # si cambia el tamaño, limpia restos
            self.size = (self.w, self.h)
        self.cells = [[(" ", None)] * self.w for _ in range(self.h)]

    def addstr(self, y, x, text, style=None):
        row = self.cells[y]
        for i, ch in enumerate(text):
            if 0 <= x + i < self.w:
                row[x + i] = (ch, style)

    def refresh(self):
        parts = []
        for r, row in enumerate(self.cells):
            parts.append(f"\033[{r + 1};1H\033[0m")
            cur = None
            for ch, st in row[: self.w - 1]:  # la última columna, nunca: evita scroll
                st = None if ch == " " else st
                if st != cur:
                    parts.append(f"\033[0;{_SGR[st]}m" if st else "\033[0m")
                    cur = st
                parts.append(ch)
        parts.append("\033[0m")
        self.out.write("".join(parts))
        self.out.flush()


def _console_write(text):
    """Escribe en el búfer de consola ACTIVO de Windows (CONOUT$). PDCurses usa
    su propio búfer: lo que va por sys.stdout cae en el original y solo se ve
    al salir. Activa las secuencias VT mientras escribe y deja el modo como estaba."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    handle = k32.CreateFileW("CONOUT$", 0xC0000000, 3, None, 3, 0, None)  # R/W, compartido, OPEN_EXISTING
    if handle in (None, wintypes.HANDLE(-1).value):
        return
    try:
        mode = wintypes.DWORD()
        k32.GetConsoleMode(handle, ctypes.byref(mode))
        # PDCurses deja su búfer sin PROCESSED_OUTPUT (0x1): sin él, VT (0x4) no
        # interpreta nada y las secuencias saldrían como texto.
        k32.SetConsoleMode(handle, mode.value | 0x0001 | 0x0004)
        written = wintypes.DWORD()
        k32.WriteConsoleW(handle, text, len(text), ctypes.byref(written), None)
        k32.SetConsoleMode(handle, mode.value)
    finally:
        k32.CloseHandle(handle)


class _AnsiOverlay:
    """Pinta encima de curses (Windows) con ANSI: solo color de letra, fondo
    intacto. DECSC/DECRC (ESC 7 / ESC 8) guardan y devuelven cursor y colores,
    así PDCurses no se entera de que alguien ha escrito por medio."""

    def __init__(self, h, w):
        self.h, self.w = h, w
        self.parts = ["7"]

    def getmaxyx(self):
        return self.h, self.w

    def addstr(self, y, x, text, style):
        self.parts.append(f"[{y + 1};{x + 1}H[0;{_SGR[style]}m{text}")

    def flush(self):
        _console_write("".join(self.parts) + "8")


def _raw_keys():
    """Pone stdin en modo carácter a carácter (POSIX). Devuelve cómo restaurarlo."""
    if os.name == "nt":
        return lambda: None
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    return lambda: termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _key_pressed():
    """¿Hay alguna tecla pulsada? La consume (flechas incluidas) sin bloquear."""
    if os.name == "nt":
        import msvcrt
        hit = msvcrt.kbhit()
        while msvcrt.kbhit():
            msvcrt.getwch()
        return hit
    import select
    ready = select.select([sys.stdin], [], [], 0)[0]
    if ready:
        os.read(sys.stdin.fileno(), 64)
    return bool(ready)


# Fotogramas de la intro (a 40 ms cada uno): Gengar se materializa,
# el logo entra con un barrido y el subtítulo se teclea solo.
_GHOST_END, _LOGO_START, _SUB_START, _INTRO = 30, 24, 40, 62


def _draw_splash(scr, t, noise):
    scr.erase()
    h, w = scr.getmaxyx()
    gh, lh = len(ICON), len(LOGO)
    logo, lw = LOGO, LOGO_W
    show_ghost = True
    if h >= gh + lh + 5 and w > max(ICON_W, lw):      # apilado
        gy, gx = (h - gh - lh - 5) // 2, (w - ICON_W) // 2
        ly, lx = gy + gh + 1, (w - lw) // 2
    elif w > ICON_W + lw + 4 and h >= gh:              # lado a lado
        gy, gx = (h - gh) // 2, (w - ICON_W - lw - 4) // 2
        ly, lx = (h - lh - 4) // 2, gx + ICON_W + 4
    else:                                              # solo el logo
        show_ghost = False
        if not (h >= lh + 4 and w > lw):
            logo, lw = ["GHOSTRADAR"], 12
        ly, lx = (h - len(logo) - 4) // 2, (w - lw) // 2
    cx = lx + lw // 2

    if show_ghost:
        # Materializarse: cada celda aparece al superar su umbral aleatorio;
        # las que aún no, parpadean como estática. Ya en reposo, de vez en
        # cuando un "glitch" lo desplaza y lo ensucia un fotograma.
        p = min(1.0, t / _GHOST_END)
        glitch = t > _INTRO and t % 55 in (0, 1)
        dx = random.choice((-2, 2)) if glitch else 0
        for i, line in enumerate(ICON):
            out = []
            for j, ch in enumerate(line):
                r = noise[i][j]
                if ch in _BLANK:
                    out.append(" ")
                elif r < p and not (glitch and random.random() < 0.08):
                    out.append(ch)
                elif r < p + 0.3:
                    out.append(chr(0x2801 + random.randrange(255)))
                else:
                    out.append(" ")
            _draw_sprite(scr, gy + i, gx + dx, "".join(out),
                         "purple_bold" if p >= 1 else "purple")

    sweep = (t - _LOGO_START) * 4
    if sweep > 0:
        for i, line in enumerate(logo):
            if logo is LOGO:
                _draw_logo_line(scr, ly + i, lx, line[:sweep])
            else:
                _addstr(scr, ly + i, lx, line[:sweep], "purple_bold")
            if sweep < lw and line.strip():
                _addstr(scr, ly + i, lx + sweep, "▓▒░", "purple")

    by = ly + len(logo) + 1
    n = max(0, (t - _SUB_START) * 3)
    if n:
        sub = SUBTITLE[:n] + ("▌" if n < len(SUBTITLE) else "")
        _addstr(scr, by, cx - len(SUBTITLE) // 2, sub, "dim")
    if t >= _INTRO:
        prompt = "[ pulsa una tecla para infiltrarte ]"
        _addstr(scr, by + 2, cx - len(prompt) // 2, prompt,
                "purple_bold" if (t // 10) % 2 else "purple_dim")
    scr.refresh()


def splash():
    """Intro animada. Una tecla durante la animación la salta; otra, entra."""
    out = sys.stdout
    if not out.isatty():
        return
    if os.name == "nt":
        os.system("")  # activa las secuencias ANSI en la consola clásica de Windows
    noise = [[random.random() for _ in line] for line in ICON]
    out.write("\033[?1049h\033[?25l\033[2J")  # pantalla alternativa, sin cursor
    restore = _raw_keys()
    try:
        canvas, t = _AnsiCanvas(out), 0
        while True:
            _draw_splash(canvas, t, noise)
            if _key_pressed():
                if t >= _INTRO:
                    break
                t = _INTRO
                continue
            time.sleep(0.04)
            t += 1
    finally:
        restore()
        out.write("\033[0m\033[?25h\033[?1049l")
        out.flush()


class Tui:
    def __init__(self, scr, log_fh=None):
        self.scr = scr
        self.log_fh = log_fh
        self.form = {"target": "", "xml": "", "level": "estandar",
                     "exploits": True, "verify": False, "min_risk": "baja"}
        self.field = 0
        self.host = None       # último resultado completo
        self.sel = 0           # fila seleccionada en resultados
        self.view_filter = "baja"
        self.message = ""
        self._ghost_pos = None  # dónde está pintado el Gengar del formulario

    def _getkey(self):
        """getch normalizando flechas. Evita que una flecha (ESC[...) se tome
        por un ESC suelto de 'salir' en terminales que no fusionan la secuencia."""
        k = self.scr.getch()
        if k != 27:
            return k
        self.scr.nodelay(True)
        nxt = self.scr.getch()
        if nxt == -1:
            self.scr.nodelay(False)
            return 27  # ESC de verdad
        result = -1
        if nxt in (ord("["), ord("O")):
            result = {65: curses.KEY_UP, 66: curses.KEY_DOWN,
                      67: curses.KEY_RIGHT, 68: curses.KEY_LEFT}.get(self.scr.getch(), -1)
        self.scr.nodelay(False)
        return result

    # ----------------------------------------------------------------- marco
    def _chrome(self, title, hint=""):
        """Marco morado común: título arriba, reloj/prompt a la derecha y
        ayuda de teclas en el borde de abajo."""
        h, w = self.scr.getmaxyx()
        attr = curses.color_pair(P_PURPLE)
        self.scr.attron(attr)
        try:
            self.scr.border()
        except curses.error:
            pass
        self.scr.attroff(attr)
        _addstr(self.scr, 0, 2, "╡ ", attr)
        _addstr(self.scr, 0, 4, "GHOSTRADAR", curses.color_pair(P_PURPLE) | curses.A_BOLD)
        _addstr(self.scr, 0, 16, f" :: {title} ╞", curses.color_pair(P_TITLE) | curses.A_BOLD)
        tag = f"╡ ghost@radar {time.strftime('%H:%M:%S')} ╞"
        if w > len(title) + len(tag) + 26:
            _addstr(self.scr, 0, w - len(tag) - 2, tag, curses.color_pair(P_GHOST) | curses.A_BOLD)
        if hint:
            _addstr(self.scr, h - 1, 2, f"╡ {hint} ╞", curses.color_pair(P_DIM))

    # ------------------------------------------------------------- formulario
    def _draw_form(self):
        h, w = self.scr.getmaxyx()
        # Gengar vigilando a la derecha, en morado oscuro, si cabe.
        ghost = ((h - len(ICON)) // 2, w - ICON_W - 3) if (
            h >= len(ICON) + 2 and w >= 84 + ICON_W) else None
        overlay = ghost and os.name == "nt"
        if ghost != self._ghost_pos:
            # Se movió o desaparece: repintado completo para borrar el anterior,
            # que en Windows curses no conoce (va pintado por encima con ANSI).
            self.scr.clear()
            self._ghost_pos = ghost
        self.scr.erase()
        if ghost and not overlay:  # ncurses respeta el fondo del terminal
            for i, line in enumerate(ICON):
                _draw_sprite(self.scr, ghost[0] + i, ghost[1], line, curses.color_pair(P_GHOST))
        self._chrome("nuevo escaneo",
                     "↑↓ campo · ←→/espacio cambiar · escribir texto · ENTER escanear · ESC salir")
        _addstr(self.scr, 1, 4, "ghost@radar", curses.color_pair(P_PURPLE) | curses.A_BOLD)
        _addstr(self.scr, 1, 15, ":~$ ./ghostradar --configurar", curses.color_pair(P_DIM))
        rows = [
            ("Objetivo(s)", self.form["target"] or "(escribe una IP/host)"),
            ("XML nmap (opcional)", self.form["xml"] or "(vacío = escanear con nmap)"),
            ("Nivel", f"< {SCAN_LEVELS[self.form['level']]['label']} >"),
            ("Cruzar exploits", "< sí >" if self.form["exploits"] else "< no >"),
            ("Verificar (NSE)", "< sí >" if self.form["verify"] else "< no >"),
            ("Riesgo mínimo", f"< {self.form['min_risk']} >"),
        ]
        for i, (label, value) in enumerate(rows):
            on = i == self.field
            attr = curses.color_pair(P_SEL) | curses.A_BOLD if on else curses.A_NORMAL
            _addstr(self.scr, 3 + i * 2, 3, "▶" if on else " ", curses.color_pair(P_PURPLE) | curses.A_BOLD)
            _addstr(self.scr, 3 + i * 2, 4, f"{label:>20}",
                    curses.color_pair(P_TITLE) | curses.A_BOLD if on else curses.color_pair(P_DIM))
            _addstr(self.scr, 3 + i * 2, 24, " ░ ", curses.color_pair(P_GHOST))
            _addstr(self.scr, 3 + i * 2, 27, f" {value} ", attr)
        _addstr(self.scr, 15, 4, "▓▒░ el fantasma solo mira: los PoC nunca se lanzan solos ░▒▓",
                curses.color_pair(P_GHOST) | curses.A_BOLD)
        if self.message:
            _addstr(self.scr, 17, 4, f"[!] {self.message}", curses.color_pair(P_ALTA) | curses.A_BOLD)
        self.scr.refresh()
        if overlay:
            # PDCurses pinta cada carácter con fondo negro explícito: en Windows,
            # Gengar va por encima con ANSI, como en la portada.
            ov = _AnsiOverlay(h, w)
            for i, line in enumerate(ICON):
                _draw_sprite(ov, ghost[0] + i, ghost[1], line, "ghost")
            ov.flush()

    def _edit_text(self, key):
        name = _FIELDS[self.field]
        if key in (curses.KEY_BACKSPACE, 127, 8):
            self.form[name] = self.form[name][:-1]
        elif 32 <= key < 127:
            self.form[name] += chr(key)

    def _cycle(self, key):
        name = _FIELDS[self.field]
        step = 1 if key in (curses.KEY_RIGHT, ord(" ")) else -1
        if name == "level":
            keys = list(SCAN_LEVELS)
            self.form["level"] = keys[(keys.index(self.form["level"]) + step) % len(keys)]
        elif name == "min_risk":
            self.form["min_risk"] = _RISKS[(_RISKS.index(self.form["min_risk"]) + step) % len(_RISKS)]
        elif name == "exploits":
            self.form["exploits"] = not self.form["exploits"]
        elif name == "verify":
            self.form["verify"] = not self.form["verify"]

    def form_screen(self):
        """Devuelve 'scan' para lanzar, o 'quit'."""
        while True:
            self._draw_form()
            key = self._getkey()
            if key in (27,):  # ESC
                return "quit"
            if key in (10, 13):  # ENTER
                if self.form["target"] or self.form["xml"]:
                    self.message = ""
                    self._ghost_pos = None
                    self.scr.clear()  # que no se quede Gengar pintado en la siguiente pantalla
                    return "scan"
                self.message = "Pon al menos un objetivo (o un XML)."
            elif key in (curses.KEY_UP, curses.KEY_BTAB):
                self.field = (self.field - 1) % len(_FIELDS)
            elif key in (curses.KEY_DOWN, 9):  # TAB
                self.field = (self.field + 1) % len(_FIELDS)
            elif _FIELDS[self.field] in ("level", "exploits", "verify", "min_risk"):
                self._cycle(key)
            else:
                self._edit_text(key)

    # ------------------------------------------------------------- escaneando
    def scanning_screen(self):
        """Lanza el análisis en un hilo y anima mientras. Devuelve 'results'.

        Durante el escaneo, `q`/`ESC` lo cancela: mata nmap y vuelve al formulario.
        """
        box = {}
        cancel_event = threading.Event()

        def worker():
            try:
                box["host"] = engine.analyze(
                    self.form["target"] or "xml",
                    level=self.form["level"],
                    from_xml=self.form["xml"] or None,
                    do_exploits=self.form["exploits"],
                    # --verify necesita escanear en vivo: se ignora con XML.
                    do_verify=self.form["verify"] and not self.form["xml"],
                    min_risk="baja",  # guardamos todo; filtramos en la vista
                    cancel_event=cancel_event,
                )
            except ScanCancelled:
                box["cancelled"] = True
            except ScanError as e:
                box["error"] = str(e)
            except Exception as e:  # noqa: BLE001
                box["error"] = f"error inesperado: {e}"

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        self.scr.nodelay(True)
        frame = 0
        cancelling = False
        started = time.monotonic()
        target = self.form["target"] or self.form["xml"]
        while th.is_alive():
            self.scr.erase()
            h, w = self.scr.getmaxyx()
            # Fondo: volcado hexadecimal que cae, en morado oscuro.
            for _ in range(max(1, w * h // 40)):
                _addstr(self.scr, random.randrange(1, max(2, h - 1)),
                        random.randrange(1, max(2, w - 3)),
                        f"{random.randrange(256):02x}", curses.color_pair(P_GHOST))
            self._chrome("escaneando", "q / ESC para cancelar")
            spin = _SPIN[frame % len(_SPIN)]
            verb = "cancelando" if cancelling else "gengar acecha"
            msg = f"{spin} {verb} {target} {spin}"
            bar_w = 30
            pos = frame % (2 * (bar_w - 6))
            pos = pos if pos < bar_w - 6 else 2 * (bar_w - 6) - pos
            bar = "░" * pos + "▓▓▓▓▓▓" + "░" * (bar_w - 6 - pos)
            info = (f"nivel {SCAN_LEVELS[self.form['level']]['label']} · "
                    f"{int(time.monotonic() - started)}s")
            inner = max(len(msg), bar_w, len(info)) + 4
            box = ["╔" + "═" * inner + "╗"]
            box += ["║" + s.center(inner) + "║" for s in ("", msg, "", bar, info, "")]
            box += ["╚" + "═" * inner + "╝"]
            top = (h - len(box)) // 2
            for i, line in enumerate(box):
                attr = curses.color_pair(P_ALTA if cancelling else P_PURPLE) | curses.A_BOLD
                _addstr(self.scr, top + i, (w - len(line)) // 2, line, attr)
            self.scr.refresh()
            curses.napms(120)
            frame += 1
            if not cancelling and self.scr.getch() in (ord("q"), ord("Q"), 27):
                cancel_event.set()
                cancelling = True
        self.scr.nodelay(False)
        th.join()

        if box.get("cancelled"):
            self.host = None
            self.message = "Escaneo cancelado."
            return "form"
        if "error" in box:
            self.host = None
            self.message = box["error"]
        else:
            self.host = box["host"]
            self.view_filter = self.form["min_risk"]
            self.sel = 0
        return "results"

    # -------------------------------------------------------------- resultados
    def _visible_recs(self):
        if not self.host:
            return []
        thr = RISK_ORDER[self.view_filter]
        return [r for r in self.host["recommendations"] if RISK_ORDER[r["risk"]] >= thr]

    def _draw_results(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        if not self.host:
            self._chrome("sin señal", "n nuevo escaneo · q salir")
            _addstr(self.scr, 2, 3, "[x] El escaneo falló:", curses.color_pair(P_ALTA) | curses.A_BOLD)
            _addstr(self.scr, 3, 7, self.message or "sin datos")
            self.scr.refresh()
            return
        ip = self.host["result"]["ip"]
        self._chrome(f"objetivo {ip}",
                     "↑↓ mover · f filtro · e ejecutar sugerido · g informe · n nuevo · q salir")
        recs = self._visible_recs()
        self.sel = max(0, min(self.sel, len(recs) - 1)) if recs else 0

        # Recuento por riesgo, del más grave al más leve.
        x = 3
        for risk in reversed(_RISKS):
            n = sum(1 for r in self.host["recommendations"] if r["risk"] == risk)
            badge = f"[{risk.upper()} {n}]"
            _addstr(self.scr, 1, x, badge, curses.color_pair(_RISK_PAIR[risk]) | curses.A_BOLD)
            x += len(badge) + 1
        _addstr(self.scr, 1, x + 1, f"filtro ≥ {self.view_filter}", curses.color_pair(P_DIM))

        _addstr(self.scr, 2, 2, f"  {'PUERTO':<7}{'RIESGO':<9}{'SERVICIO':<34}{'EXPL':<5}",
                curses.color_pair(P_TITLE) | curses.A_BOLD | curses.A_UNDERLINE)
        list_h = h - 11
        start = max(0, self.sel - list_h + 1)
        for i, r in enumerate(recs[start:start + list_h]):
            y = 3 + i
            idx = start + i
            pair = curses.color_pair(_RISK_PAIR[r["risk"]])
            attr = curses.color_pair(P_SEL) if idx == self.sel else pair
            if r["risk"] == "critica" and idx != self.sel:
                attr |= curses.A_BOLD
            mark = "▶ " if idx == self.sel else "  "
            line = (f"{mark}{r['port']:<7}{r['risk'].upper():<9}"
                    f"{r['friendly_service'][:33]:<34}"
                    f"{(r['exploit_count'] or '-')!s:<5}")
            _addstr(self.scr, y, 2, line, attr)

        self._draw_detail(recs, h, w)
        if self.message:
            _addstr(self.scr, h - 2, 2, self.message, curses.color_pair(P_ALTA) | curses.A_BOLD)
        self.scr.refresh()

    def _draw_detail(self, recs, h, w):
        y0 = h - 7
        _addstr(self.scr, y0 - 1, 1, "░▒▓" + "─" * (w - 8) + "▓▒░", curses.color_pair(P_GHOST))
        if not recs:
            _addstr(self.scr, y0, 2, "(nada con el filtro actual: "
                    f"riesgo ≥ {self.view_filter})", curses.color_pair(P_DIM))
            return
        r = recs[self.sel]
        prod = (r["product"] + " " + r["version"]).strip() or "-"
        _addstr(self.scr, y0, 2, f"Puerto {r['port']} — {r['friendly_service']}  [{prod}]",
                curses.color_pair(_RISK_PAIR[r["risk"]]) | curses.A_BOLD)
        suggestion = f"→ {r['suggestion']}"
        if r.get("verified") is not None:
            label = {"VULNERABLE": "[NSE: CONFIRMADA]", "LIKELY": "[NSE: probable]",
                     "NOT": "[NSE: no vista]"}.get(r["verified"], "")
            suggestion += f"   {label}"
        _addstr(self.scr, y0 + 1, 2, suggestion)
        _addstr(self.scr, y0 + 2, 2, f"  {r['reason']}", curses.color_pair(P_DIM))
        exps = self.host["exploits_by_port"].get(r["port"], [])
        if exps:
            e = exps[0]
            cves = (" " + ", ".join(e["cves"])) if e["cves"] else ""
            extra = f"  (+{len(exps) - 1} más)" if len(exps) > 1 else ""
            _addstr(self.scr, y0 + 3, 2, f"» exploit: [{e['edb_id']}] {e['title']}{cves}{extra}",
                    curses.color_pair(P_CRIT))
            # El PoC NO se dispara solo: se deja el comando para revisarlo a mano.
            if e.get("manual"):
                _addstr(self.scr, y0 + 4, 2, "a mano: " + "  |  ".join(e["manual"]),
                        curses.color_pair(P_DIM))

    # --------------------------------------------------------- ejecutar en vivo
    def _confirm_overlay(self, prompt):
        """Overlay de una línea. True = sí, False = no/omitir, None = cancelar todo."""
        h, w = self.scr.getmaxyx()
        _addstr(self.scr, h - 1, 2, " " * (w - 4))
        _addstr(self.scr, h - 1, 2, f"{prompt} [s/N/q=cancelar] ",
                curses.color_pair(P_ALTA) | curses.A_BOLD)
        self.scr.refresh()
        while True:
            k = self.scr.getch()
            if k in (ord("s"), ord("S")):
                return True
            if k in (ord("q"), ord("Q"), 27):
                return None
            if k in (ord("n"), ord("N"), 10, 13):
                return False

    def _draw_live_pane(self, cmd, lines, running, code=None):
        """Panel de salida en vivo del comando: un 'tmux' casero con curses,
        sin dependencia externa — se repinta con las líneas nuevas mientras
        el proceso corre."""
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        printable = " ".join(shlex.quote(c) for c in cmd)
        if running:
            hint = "ejecutando… q/ESC para matar el proceso"
        else:
            hint = f"terminado, código {code} — pulsa una tecla para continuar"
        self._chrome("shell en vivo", hint)
        _addstr(self.scr, 1, 3, "ghost@radar:~$ ", curses.color_pair(P_PURPLE) | curses.A_BOLD)
        _addstr(self.scr, 1, 18, printable[: w - 21], curses.color_pair(P_PURPLE))
        body_h = h - 4
        for i, line in enumerate(lines[-body_h:]):
            _addstr(self.scr, 2 + i, 3, line[: w - 5])
        self.scr.refresh()

    def _live_run(self, cmd):
        """Lanza `cmd` y refresca el panel con su salida línea a línea en
        cuanto llega. 60s de tope; q/ESC lo mata antes. Si hay log abierto,
        queda constancia con el mismo formato que --active en la CLI."""
        printable = " ".join(shlex.quote(c) for c in cmd)
        ts = active.timestamp()
        active._log(self.log_fh, f"{ts}  EJECUTA  {printable}")
        lines = []
        done = {}

        def worker():
            try:
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1,
                )
            except FileNotFoundError:
                lines.append(f"[x] comando no encontrado: {cmd[0]}")
                done["code"] = -1
                return
            done["proc"] = proc
            for line in proc.stdout:
                lines.append(line.rstrip())
            proc.wait()
            done["code"] = proc.returncode

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        self.scr.nodelay(True)
        start = time.monotonic()
        while th.is_alive():
            if time.monotonic() - start > 60 and done.get("proc"):
                done["proc"].kill()
            self._draw_live_pane(cmd, lines, running=True)
            if self.scr.getch() in (ord("q"), ord("Q"), 27) and done.get("proc"):
                done["proc"].kill()
            curses.napms(80)
        self.scr.nodelay(False)
        th.join()
        self._draw_live_pane(cmd, lines, running=False, code=done.get("code"))
        active._log(self.log_fh, "\n".join(lines))
        active._log(self.log_fh, f"{active.timestamp()}  FIN      código {done.get('code')}")
        self.scr.getch()

    def _run_active_for_selected(self):
        """Tecla 'e': comandos sugeridos del puerto seleccionado, uno a uno,
        con confirmación — igual que --active en la CLI, pero viendo la
        salida en vivo en pantalla además de (si hay --active-log) en el log."""
        recs = self._visible_recs()
        if not recs:
            return
        rec = recs[self.sel]
        commands = active.commands_for_rec(self.host, rec)
        if not commands:
            self.message = "Sin comando sugerido para este puerto."
            return
        active._log(self.log_fh, f"\n== TUI puerto {rec['port']} ({self.host['result']['ip']}) ==")
        for cmd in commands:
            printable = " ".join(shlex.quote(c) for c in cmd)
            answer = self._confirm_overlay(f"¿ejecutar: {printable}?")
            if answer is None:
                break
            if answer:
                self._live_run(cmd)
            else:
                active._log(self.log_fh, f"{active.timestamp()}  OMITIDO  {printable}")
        self.message = ""

    def _save_report(self):
        if not self.host:
            return
        bundle = report.build_bundle([self.host])
        path = os.path.abspath(f"informe-{self.host['result']['ip']}.md")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(report.to_markdown(bundle))
            self.message = f"[+] Informe guardado en: {path}"
        except OSError as e:
            self.message = f"[x] No pude guardar: {e}"

    def results_screen(self):
        """Devuelve 'form' (nuevo) o 'quit'."""
        while True:
            self._draw_results()
            key = self._getkey()
            recs = self._visible_recs()
            if key in (ord("q"), 27):
                return "quit"
            if key == ord("n"):
                self.message = ""
                return "form"
            if key in (curses.KEY_UP, ord("k")) and self.sel > 0:
                self.sel -= 1
            elif key in (curses.KEY_DOWN, ord("j")) and self.sel < len(recs) - 1:
                self.sel += 1
            elif key == ord("f"):
                self.view_filter = _RISKS[(_RISKS.index(self.view_filter) + 1) % len(_RISKS)]
                self.sel = 0
            elif key == ord("g"):
                self._save_report()
            elif key == ord("e"):
                self._run_active_for_selected()


def _loop(scr, log_fh=None):
    curses.curs_set(0)
    _init_colors()
    scr.keypad(True)
    app = Tui(scr, log_fh)
    screen = "form"
    while screen != "quit":
        if screen == "form":
            screen = app.form_screen()
            if screen == "scan":
                screen = app.scanning_screen()
        elif screen == "results":
            screen = app.results_screen()


def run(log_path=None):
    # ESCDELAY corto: así ESC sale al instante y las flechas (que llegan como
    # una ráfaga ESC[...) no se confunden con un ESC suelto de "salir".
    os.environ.setdefault("ESCDELAY", "25")
    log_fh = open(log_path, "a", encoding="utf-8") if log_path else None
    try:
        splash()
        curses.wrapper(_loop, log_fh)
    except KeyboardInterrupt:
        pass
    finally:
        if log_fh:
            log_fh.close()
    return 0
