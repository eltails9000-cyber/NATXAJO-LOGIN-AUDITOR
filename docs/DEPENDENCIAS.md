# Dependencias y versiones probadas

## Ejecución

El proyecto tiene una única dependencia de ejecución: `dnspython`. La usa solo la verificación DNS TXT de
los objetivos (`src/natxajo_auditor/pruebas/verificacion.py`). El resto usa solo la biblioteca estándar de
Python 3.11 o posterior (`requires-python = ">=3.11"`).

Sin `dnspython` instalado, la verificación DNS falla con un mensaje que lo indica. La verificación HTTP y el
resto de la aplicación no lo necesitan: el módulo se importa de forma diferida.

| Paquete | Rango declarado | Versión fijada | Comprobación |
|---|---|---|---|
| dnspython | `>=2.9.2,<3` | 2.9.2 | Según la página del índice PyPI (consulta de lectura del 2026-12-13), publicada el 2026-11-03. Instalada y usada en el entorno de validación (Linux, Python 3.13.18) con un servidor DNS local. La resolución DNS pública real no se ha probado: no se consulta ningún dominio externo. |

## Desarrollo: rangos declarados

Los rangos están en `pyproject.toml`, en `[project.optional-dependencies]`, en el extra `dev`.

| Herramienta | Rango declarado | Versión probada |
|---|---|---|
| pytest | `>=9.1,<10` | 9.1.1 |
| ruff | `>=0.16,<0.17` | 0.16.9 |
| mypy | `>=2.3,<3` | 2.3.1 |
| pyyaml | `>=6.0.3,<7` | 6.0.3 |

Criterio: el rango incluye solo versiones que se han ejecutado en este repositorio. Los límites
inferiores anteriores (pytest 8.0, ruff 0.6 y mypy 1.11) se retiraron porque no se han probado. Un
rango se amplía así: se ejecuta la suite con la nueva versión, se actualiza `requirements-dev.lock`
y se comprueba `tests/test_dependencias.py`.

`pyyaml` lo importa `tests/test_windows_integracion.py` para leer el workflow de Windows. No es una
dependencia de ejecución. No se ha comprobado su instalación desde el índice ni su compatibilidad
con Windows ni con Python 3.11 en este entorno.

## Bloqueo: `requirements-dev.lock`

El fichero fija la versión exacta de las herramientas y de sus dependencias: diecisiete paquetes de
Python más `ruff`, que es un binario sin dependencias. Trece son de `dev`, tres son del extra
opcional `pruebas-gui` (`playwright`, `greenlet` y `pyee`) y uno, `dnspython`, es de ejecución. Se calculó desde los metadatos
instalados, con los marcadores evaluados para Python 3.11 en Linux y en Windows. `colorama` solo se
instala en Windows.

Se usa como restricciones de instalación:

```bash
python -m pip install -c requirements-dev.lock -e ".[dev]"
```

Las restricciones solo se aplican a los paquetes que pip instala. Por eso `.[dev]` no instala
Playwright aunque el bloqueo lo fije.

**Limitación pendiente:** el bloqueo no fija hashes de los artefactos. Un bloqueo con hashes exige
generarlo con acceso al índice de paquetes (`pip-compile --generate-hashes` o `uv lock`). El entorno
de desarrollo no tenía acceso al índice, así que no se pudo generar.

`tests/test_dependencias.py` comprueba que el bloqueo fija cada herramienta dentro de su rango, que
cada entrada es una versión exacta, que `dnspython` es la única dependencia de ejecución, declarada con rango y fijada en el bloqueo, y que el
extra `pruebas-gui` está fijado en el bloqueo con sus dependencias.

## Pruebas GUI (opcional)

Las pruebas `tests/test_gui_*.py` recorren la interfaz en Chromium con Playwright. Playwright no es
una dependencia de ejecución ni forma parte de `dev`. Es el extra opcional `pruebas-gui`, con la
versión fijada en `pyproject.toml` y en `requirements-dev.lock`:

| Paquete | Versión fijada | Origen | Ejecutado en |
|---|---|---|---|
| playwright | 1.63.0 | extra `pruebas-gui` | Python 3.13.18, Linux |
| greenlet | 3.5.6 | dependencia de playwright | Python 3.13.18, Linux |
| pyee | 13.0.1 | dependencia de playwright | Python 3.13.18, Linux |

Instalación (la primera vez requiere acceso al índice de paquetes y a la descarga de Chromium):

```bash
python -m pip install -c requirements-dev.lock -e ".[dev,pruebas-gui]"
python -m playwright install chromium
```

Ejecución:

```bash
python -m pytest tests/test_gui_navegador.py -rs   # recorrido de las páginas en Chromium
python -m pytest -rs                                # suite completa
```

Qué ocurre si falta algo:

- **Sin Playwright**, cada módulo que lo importa se omite durante la recogida, con el motivo
  `could not import 'playwright.sync_api'`. Son cinco módulos y diez pruebas, y esas diez pruebas no
  se ejecutan. El resumen de `-rs` cuenta módulos, no pruebas, y muestra solo la primera ubicación del
  grupo. Las pruebas GUI que no usan el navegador siguen ejecutándose.
- **Con Playwright y sin Chromium**, cada prueba de navegador se omite en ejecución con el motivo
  `Chromium no disponible`.

Sin Playwright, la cobertura de la interfaz en navegador **no está completa**. No debe presentarse
como completa un resultado en el que esas diez pruebas no se han ejecutado.

Límites de esta verificación:

Compatibilidad con Python 3.11 y Windows. Ninguna fila es una prueba ejecutada. Cada una indica su fuente:

| Paquete | Python 3.11 | Windows | Estado |
|---|---|---|---|
| playwright 1.63.0 | Metadatos instalados: `Requires-Python >=3.10`. Compatibilidad teórica. | Sin comprobar. El historial de PyPI lista 8 archivos para esta versión, pero sus nombres no se han podido leer, así que no se sabe si hay wheel `win_amd64`. El wheel instalado aquí incluye `playwright/driver/node`, que es un ejecutable ELF de Linux, y no hay ningún `node.exe`. | NOT TESTED |
| greenlet 3.5.6 | Metadatos: `Requires-Python >=3.10`. La página del proyecto en PyPI lista `greenlet-3.5.6-cp311-cp311-win_amd64.whl`. | Mismo wheel, indicado por el índice. | NOT TESTED. Dato del índice, no instalado |
| pyee 13.0.1 | Wheel `py3-none-any` según el wheel instalado. `Requires-Python >=3.8`. | No depende de la plataforma. | NOT TESTED. Compatibilidad teórica |

La información de PyPI proviene de una consulta de lectura a la página pública del proyecto (copia
almacenada del 2026-12-09). No es una descarga de wheels ni una instalación. Para confirmarla en
Windows con Python 3.11, sin instalar nada, se puede descargar solo los wheels en una carpeta vacía.
El comando no se ha ejecutado:

```powershell
python -m pip download --only-binary=:all: --no-deps --platform win_amd64 --python-version 3.11 -d C:\pruebas-wheels greenlet==3.5.6 playwright==1.63.0 pyee==13.0.1
```

Anomalía sin resolver: el wheel de playwright 1.63.0 instalado en el entorno de desarrollo se etiqueta
`py3-none-any`, pero contiene un binario de Linux. La etiqueta y el contenido no coinciden, y no se ha
podido explicar desde aquí. Hasta comprobar el wheel de Windows, no se puede afirmar que el extra
`pruebas-gui` funcione en Windows.

No se ha cambiado ninguna versión. No hay evidencia de incompatibilidad que lo justifique. Si
`pip download` no encuentra un wheel `win_amd64` de playwright 1.63.0, la decisión será de versión y
se tomará entonces.

- Con Python 3.11 no hay en este entorno ningún intérprete que pueda ejecutar estas pruebas: el
  `greenlet` instalado es un binario cp313 de Linux, y el intérprete 3.11 no tiene pytest.
- Nada de esto se ha probado en Windows.
- La CI no ejecuta estas pruebas. El workflow `windows.yml` instala solo `.[dev]`. Una ejecución
  específica de GUI en CI queda pendiente hasta investigar por qué los trabajos actuales no se inician
  (ver `docs/PRUEBAS_WINDOWS.md`, sección 12).

## Estado de la verificación

Estado de la última sesión de verificación. Un estado `NOT TESTED` significa que no se ejecutó.

| Comprobación | Entorno | Estado |
|---|---|---|
| Suite completa | Python 3.13.18, Linux, con Playwright y Chromium | PASS. Las omitidas son de Windows o PowerShell, y su motivo consta en `-rs`. |
| Suite completa | Python 3.11.18 | NOT TESTED. El intérprete del sistema no tiene pytest y no hay acceso al índice para instalarlo. |
| Recogida sin Playwright | Python 3.13.18 con `import playwright` bloqueado (simulación) | Los cinco módulos GUI se omiten durante la recogida con su motivo. No es un entorno 3.11 sin Playwright. |
| Compilación de `src` y `tests` | Python 3.11.18, sin paquetes externos | PASS |
| Arranque del núcleo y parada | Python 3.11.18, solo biblioteca estándar (script de comprobación, no pytest) | PASS. Un consumidor registrado después del arranque se rechaza. |
| `ruff check`, `ruff format --check` | ruff 0.16.9 | PASS |
| `mypy --strict src` | mypy 2.3.1, `python_version = "3.11"` | PASS |
| Suite completa tras la fase 2 de autorizaciones | Python 3.13.18, Linux | PASS: 1966 pasadas, 16 omitidas (solo Windows o PowerShell), 0 fallidas. |
| Verificación HTTP y DNS de objetivos (`tests/test_verificacion_autorizaciones.py`) | Python 3.13.18, Linux | PASS, 35 pruebas. El HTTP usa el laboratorio HTTPS local; el DNS usa un resolutor TXT inyectado. Ningún host público se contacta. |
| Suite completa tras la validación final de la autorización | Python 3.13.18, Linux, venv con dnspython 2.9.2 y Playwright | PASS: 2012 pasadas, 16 omitidas (solo Windows o PowerShell), 0 fallidas, 0 con error (2028 recogidas). |
| Verificación DNS con `dnspython` real (`tests/test_dns_adaptador_real.py`) | Linux, Python 3.13.18, dnspython 2.9.2, servidor DNS local en 127.0.0.1 | PASS, 8 pruebas. Cubren la consulta del nombre exacto, la búsqueda por sufijos desactivada, los errores de red y el flujo de verificación completo. Resolución DNS pública real: NOT TESTED, a propósito, sin contactar dominios externos. |

Las cifras de versiones anteriores de este documento (302 casos y 61 archivos) no corresponden al
estado actual del repositorio. Una fila anterior de Python 3.11 usaba paquetes del entorno 3.13, así
que tampoco era una verificación válida. Ambas se retiran.

No está verificado:

- La instalación con `requirements-dev.lock` desde el índice, en un entorno vacío. Requiere red.
- La suite completa con Python 3.11 como intérprete (ver la tabla).
- Windows 10 y 11. Ver `docs/PRUEBAS_WINDOWS.md`.

## Reproducir la instalación limpia

Con acceso al índice:

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows; en Linux: source .venv/bin/activate
python -m pip install -c requirements-dev.lock -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
python -m mypy
```

Para incluir las pruebas GUI, sustituya la instalación por `-e ".[dev,pruebas-gui]"` y añada
`python -m playwright install chromium`.
