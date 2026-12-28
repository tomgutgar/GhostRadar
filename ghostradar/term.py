"""Pantalla de terminal mínima con ANSI, en lugar de curses.

Por qué existe: el curses de Windows (PDCurses) pinta un fondo negro explícito
en cada celda, así que la app tapaba el fondo del terminal (transparencias e
imágenes incluidas). Aquí cada celda sin fondo propio sale con el fondo por
defecto del terminal; solo lleva fondo lo que lo pide (p. ej. la selección).

Imita la parte de curses que usa el TUI (ventana con getmaxyx/erase/addstr/
refresh/getch, pares de color, A_BOLD, KEY_*), sin dependencias.
"""
import os
import shutil
import sys
import time

A_NORMAL, A_BOLD, A_DIM, A_UNDERLINE = 0, 1, 2, 4
KEY_DOWN, KEY_UP, KEY_LEFT, KEY_RIGHT, KEY_BACKSPACE, KEY_BTAB = 258, 259, 260, 261, 263, 353
_PAIR_SHIFT = 8
_pairs = {}  # número de par -> parámetros SGR de color ("38;5;141", ...)


class error(Exception):
    pass


def init_pair(n, sgr):
    _pairs[n] = sgr


def color_pair(n):
    return n << _PAIR_SHIFT


def napms(ms):
    time.sleep(ms / 1000)


def _sgr(attr):
    codes = [c for bit, c in ((A_BOLD, "1"), (A_DIM, "2"), (A_UNDERLINE, "4")) if attr & bit]
    if attr >> _PAIR_SHIFT in _pairs:
        codes.append(_pairs[attr >> _PAIR_SHIFT])
    # Siempre desde 0: nada se hereda de la celda anterior, y sin color de
    # fondo explícito el terminal pone el suyo.
    return "\033[0;" + ";".join(codes) + "m" if codes else "\033[0m"


# ------------------------------------------------------------------ teclado
if os.name == "nt":
    import msvcrt

    # Teclas especiales: llegan como "\x00"/"\xe0" + código.
    _WIN_KEYS = {"H": KEY_UP, "P": KEY_DOWN, "K": KEY_LEFT, "M": KEY_RIGHT, "\x0f": KEY_BTAB}

    def _read_key(block):
        if not block and not msvcrt.kbhit():
            return -1
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            return _WIN_KEYS.get(msvcrt.getwch(), -1)
        if ch == "\x03":
            raise KeyboardInterrupt
        return ord(ch)

    def _raw_mode():
        os.system("")  # activa las secuencias ANSI (VT) en la consola de Windows
        return lambda: None
else:
    import select
    import termios
    import tty

    def _read_key(block):
        if not block and not select.select([sys.stdin], [], [], 0)[0]:
            return -1
        b = os.read(sys.stdin.fileno(), 1)
        return b[0] if b else -1

    def _raw_mode():
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        tty.setcbreak(fd)  # tecla a tecla y sin eco; Ctrl+C sigue funcionando
        return lambda: termios.tcsetattr(fd, termios.TCSADRAIN, old)


# ------------------------------------------------------------------ pantalla
class Screen:
    def __init__(self, out):
        self.out = out
        self._size = None
        self._prev = []      # filas ya enviadas, para reenviar solo lo que cambia
        self._block = True
        self._attr = 0
        self.erase()

    def getmaxyx(self):
        return self.h, self.w

    def erase(self):
        w, h = shutil.get_terminal_size()
        if (w, h) != self._size:  # cambió el tamaño: limpiar restos y repintar todo
            self._size, self.w, self.h, self._prev = (w, h), w, h, []
            self.out.write("\033[0m\033[2J")
        self.cells = [[(" ", 0)] * self.w for _ in range(self.h)]

    def clear(self):
        self._prev = []
        self.erase()

    def addstr(self, y, x, text, attr=0):
        if not 0 <= y < self.h:
            raise error("fuera de la pantalla")
        row = self.cells[y]
        for i, ch in enumerate(text):
            if 0 <= x + i < self.w:
                # Evita inyección de secuencias ANSI/control desde banners o salidas.
                safe_ch = " " if ord(ch) < 32 or 127 <= ord(ch) < 160 else ch
                row[x + i] = (safe_ch, attr)

    def attron(self, attr):
        self._attr = attr

    def attroff(self, attr):
        self._attr = 0

    def border(self):
        h, w, a = self.h, self.w, self._attr
        if h < 2 or w < 2:
            return
        for x in range(1, w - 1):
            self.cells[0][x] = self.cells[h - 1][x] = ("─", a)
        for y in range(1, h - 1):
            self.cells[y][0] = self.cells[y][w - 1] = ("│", a)
        self.cells[0][0], self.cells[0][w - 1] = ("┌", a), ("┐", a)
        self.cells[h - 1][0], self.cells[h - 1][w - 1] = ("└", a), ("┘", a)

    def nodelay(self, flag):
        self._block = not flag

    def keypad(self, flag):
        pass

    def getch(self):
        return _read_key(self._block)

    def refresh(self):
        parts, rows = [], []
        for y, row in enumerate(self.cells):
            if y == self.h - 1:
                row = row[:-1]  # la esquina inferior derecha, nunca: haría scroll
            line, cur = [], None
            for ch, attr in row:
                if attr != cur:
                    line.append(_sgr(attr))
                    cur = attr
                line.append(ch)
            line = "".join(line)
            rows.append(line)
            if y >= len(self._prev) or self._prev[y] != line:
                parts.append(f"\033[{y + 1};1H{line}\033[0m")
        self._prev = rows
        if parts:
            self.out.write("".join(parts))
            self.out.flush()


def wrapper(func, *args):
    """Como curses.wrapper: pantalla alternativa, sin cursor y teclado tecla a
    tecla mientras corre `func(screen, *args)`; todo se restaura al salir."""
    out = sys.stdout
    restore = _raw_mode()
    out.write("\033[?1049h\033[?25l\033[2J")
    out.flush()
    try:
        return func(Screen(out), *args)
    finally:
        restore()
        out.write("\033[0m\033[?25h\033[?1049l")
        out.flush()
