# ExploitRadar Pro

> Triage de pentest automatizado **desde la terminal**. Le das una o varias IPs,
> lanza `nmap`, cruza cada servicio con exploits públicos (`searchsploit`) y te
> dice, puerto a puerto y **ordenado por riesgo**, qué probar y por qué.

Reescritura CLI de [ExploitRadar](https://github.com/Cld3r0n/ExploitRadar)
(que era una GUI de escritorio). Mismo cerebro — reglas por servicio + cruce con
exploits — pero scriptable, concurrente y sin ventana.

- **Cero dependencias.** Solo la librería estándar de Python (3.8+).
- **Scriptable.** Salida en color para humanos, informe en Markdown / JSON / HTML.
- **Concurrente.** Escanea varios objetivos a la vez.
- **Robusto.** Timeouts, host caído controlado, y si falta `nmap`/`searchsploit`
  te lo dice en vez de reventar.

> ⚠️ Úsalo **solo** contra sistemas para los que tengas autorización explícita.

## Instalación

Necesitas `nmap` y (opcional, para el cruce de exploits) `searchsploit` en el PATH.

```bash
pip install .
# o sin instalar:
python -m exploitradar --help
```

## TUI (interfaz interactiva)

```bash
exploitradar --tui      # o el comando dedicado:
exploitradar-tui

# con log del modo activo (ver más abajo)
exploitradar --tui --active-log sesion.log
```

Portada con el radar en morado → formulario (objetivo, nivel, XML, exploits,
riesgo) → escaneo con spinner → tabla navegable por riesgo con detalle por puerto.
Teclas: `↑↓`/`jk` mover · `←→`/espacio cambiar opción · `f` filtro de riesgo ·
`e` modo activo · `g` guardar informe · `n` nuevo escaneo · `q`/`ESC` salir.
Solo `curses` (stdlib; en Windows se instala `windows-curses` automáticamente).

**Modo activo (`e`):** sobre el puerto seleccionado, recorre sus comandos
sugeridos (misma lista que `--active` en la CLI) y por cada uno pregunta
`[s/N/q]` antes de lanzarlo. Al confirmar, un panel muestra la salida del
proceso línea a línea mientras corre (un "tmux" casero hecho con el propio
`curses`, sin dependencia nueva); `q`/`ESC` lo mata, y hay un tope de 60s.
Con `--active-log ARCHIVO` (el mismo flag que la CLI) cada comando, su
salida y su código de salida quedan también en ese archivo.

## Uso (CLI)

```bash
# Escaneo estándar de un host, informe en Markdown
exploitradar 10.10.10.5 -o informe.md

# Varios hosts en paralelo, escaneo completo, informe HTML
exploitradar 10.10.10.5 10.10.10.6 -l completo -f html -o informe.html

# Solo lo importante: riesgo alto o crítico
exploitradar 10.10.10.5 --min-risk alta

# Sin tocar la red: analiza un XML de nmap que ya tengas
exploitradar lab --from-xml escaneo.xml

# Rápido y sin consultar searchsploit
exploitradar 10.10.10.5 -l rapido --no-exploits

# Confirmar vulnerabilidades con los scripts NSE de nmap (no intrusivos)
exploitradar 10.10.10.5 --verify --min-risk alta

# Modo activo: al terminar el escaneo, te pregunta puerto a puerto si quieres
# ejecutar cada comando sugerido (y lo deja logueado)
exploitradar 10.10.10.5 --active --active-log sesion.log
```

### Opciones

| Opción | Qué hace |
|---|---|
| `-l, --level` | `rapido` (-sV) · `estandar` (-sC -sV) · `completo` (-A -p-) |
| `--from-xml ARCHIVO` | Analiza un XML de nmap existente en vez de escanear |
| `--no-exploits` | No consultar searchsploit |
| `--verify` | Confirmar vulns con los scripts NSE `vuln` de nmap (no intrusivos; escaneo en vivo, más lento) |
| `--min-risk` | Mostrar solo `baja`/`media`/`alta`/`critica` o superior |
| `-f, --format` | Formato del informe: `markdown` · `json` · `html` |
| `-o, --out` | Guardar informe en archivo |
| `-c, --concurrency` | Objetivos en paralelo (por defecto 4) |
| `-t, --timeout` | Segundos máximos por escaneo (por defecto 600) |
| `--active` | Modo activo: pregunta antes de ejecutar cada comando sugerido (nunca sin confirmación) |
| `--active-log ARCHIVO` | Con `--active`, añade cada comando y su salida a este archivo |

El color se desactiva solo si rediriges la salida o defines `NO_COLOR`.

## Cómo prioriza el riesgo

`baja < media < alta < critica`. Cada servicio tiene una regla con su riesgo
base (ver `exploitradar/rules.py`). **Si `searchsploit` encuentra un exploit
público para la versión detectada, ese puerto sube a `critica`** y se ordena el
primero: el color es una conclusión, no un adorno.

Con `--verify`, nmap lanza sus scripts NSE de detección (`vuln`, excluyendo
`dos` y `exploit`) y cada recomendación se marca como **confirmada**, **probable**
o **no vista**: así distingues lo que es vulnerable de verdad de lo que solo se
infiere por la versión. Una vuln confirmada sube a `critica`.

> **ExploitRadar triaja y verifica; no explota.** Para los exploits encontrados
> deja a mano el comando (`searchsploit -x/-m <id>`) para que tú revises el PoC
> y decidas, siempre dentro de tu alcance autorizado. **`--active` no cambia
> esto:** solo automatiza mostrar cada comando sugerido (enumeración o lectura
> del PoC) y preguntar antes de lanzarlo — sin tu "sí" explícito no se ejecuta
> nada. Sigue sin haber disparo automático sin confirmación: eso convertiría
> la herramienta en un arma autónoma.

## Arquitectura

```
exploitradar/
  scanner.py   nmap: lanzar + parsear XML (tolera host caído)
  rules.py     reglas por servicio, nombres amigables, scoring de riesgo
  exploits.py  searchsploit con caché; degrada a vacío si no está
  report.py    informe en markdown / json / html
  terminal.py  color ANSI y tablas (stdlib)
  cli.py       argparse + orquestación concurrente
```

## Tests

```bash
python tests/test_core.py     # o: python -m pytest
```

No tocan la red (usan un XML de ejemplo): parser, reglas, scoring e informe.

## Qué cambió respecto al original

- GUI Tkinter → CLI. Fuera `gui.py`, generadores de icono/banner e instalador `.desktop`.
- Núcleo refactorizado en módulos reutilizables + paquete `pip` con comando `exploitradar`.
- Nuevo: multi-host concurrente, `--from-xml`, filtro `--min-risk`, informe JSON/HTML,
  más reglas de servicio (LDAP, Redis, MongoDB, VNC, Elasticsearch, IMAP/POP3…),
  CVEs extraídos de searchsploit, timeouts y degradación elegante, y tests.

## Licencia

MIT (ver `LICENSE`). Fork de ExploitRadar de Cld3r0n.
