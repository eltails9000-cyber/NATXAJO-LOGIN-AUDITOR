# Procedimiento de pruebas en Windows 10 y 11

Estado: **pendiente de ejecución.** Este documento describe cómo verificar la plataforma en Windows.
Ningún resultado de esta página se ha obtenido en Windows. Hasta que se registre una ejecución con
el formulario de la sección 6, la compatibilidad con Windows no está verificada.

El procedimiento separa tres niveles, y cada resultado debe anotarse en el nivel que corresponde:

- **Automatizado:** `pytest`, Ruff y mypy. Se ejecutan igual en Linux y en Windows.
- **Lanzador y terminal:** comprobaciones manuales de `launcher.ps1` y de la interacción real.
- **Específico de Windows:** bloqueo de archivos, codificación de la consola y permisos.

## 1. Entornos a cubrir

| Entorno | Versión mínima | Versión de Python |
|---|---|---|
| Windows 10 | 22H2 | 3.11 y 3.13 |
| Windows 11 | 23H2 | 3.11 y 3.13 |

Python debe instalarse desde python.org o con `winget`. Anote la build exacta de Windows con
`winver` y la versión de SQLite con el comando de la sección 2.

## 2. Preparación

Abra PowerShell (no como administrador) y ejecute:

```powershell
# Versión de Windows
(Get-ComputerInfo).WindowsProductName
(Get-ComputerInfo).WindowsVersion

# Política de ejecución efectiva (anote el valor de CurrentUser)
Get-ExecutionPolicy -List

# Python disponible
py -0p
```

Obtenga el código en una carpeta con espacios y caracteres no ASCII, para probar rutas:

```powershell
New-Item -ItemType Directory -Force -Path "C:\Pruebas\natxajo árbol con espacios" | Out-Null
Set-Location "C:\Pruebas\natxajo árbol con espacios"
git clone https://github.com/eltails9000-cyber/natxajo-login-auditor .
git checkout instalacion-windows-powershell
git log --oneline -1   # debe mostrar el último commit de la rama instalacion-windows-powershell
```

Cree un entorno virtual para cada versión de Python. Use el ejecutable directamente para no depender
de la política de ejecución al activar el entorno:

```powershell
py -3.11 -m venv .venv311
.\.venv311\Scripts\python.exe -m pip install --upgrade pip
.\.venv311\Scripts\python.exe -m pip install -e ".[dev]"
```

Compruebe la versión de SQLite que usa ese Python:

```powershell
.\.venv311\Scripts\python.exe -c "import sqlite3, sys; print(sys.version); print(sqlite3.sqlite_version)"
```

La reversión de las migraciones 6 y 8 necesita SQLite 3.35 o posterior. Anote la versión.

## 3. Nivel automatizado

Ejecute las comprobaciones desde la carpeta del proyecto:

```powershell
.\.venv311\Scripts\python.exe -m pytest -p no:cacheprovider
.\.venv311\Scripts\python.exe -m ruff check .
.\.venv311\Scripts\python.exe -m ruff format --check .
.\.venv311\Scripts\python.exe -m mypy --strict src
```

Resultado esperado: la suite sin fallos, sin errores de Ruff ni de mypy. El número de pruebas y los
resultados de Linux con Python 3.13 y 3.11 de la pre-release 0.2.0-pre.1 están en
`docs/RELEASE_0.2.0_PRE.md`. Esa cifra no es un criterio de aprobación en Windows: los resultados de
Windows se anotan aparte.

Procedimiento automatizado: `scripts/validacion-windows.ps1`, ejecutado desde la raíz del clon con
`powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\validacion-windows.ps1`. Escribe el
resumen en `resultados-validacion\resumen.txt`. Esa carpeta no se versiona.
Repita con Python 3.13 (`py -3.13 -m venv .venv313`). Si una prueba falla solo en Windows, no la
marque como fallo de código sin antes revisar la causa: anótela con el mensaje completo.

Compruebe que las pruebas no dejan archivos ni bloqueos en la carpeta del proyecto:

```powershell
Get-ChildItem -Recurse -Force -File -Filter "*.db" | Where-Object { $_.FullName -notlike "*\.venv*" }
```

Anote las bases de datos que aparezcan. Las pruebas usan directorios temporales, así que no debe
aparecer ninguna fuera de `storage\`, y `storage\` no debe existir tras ejecutar solo `pytest`.

## 4. Lanzador y terminal

**4.1 Política de ejecución.** Con la política por defecto de un equipo cliente, `.\launcher.ps1`
puede no ejecutarse. Pruebe primero sin cambiar nada:

```powershell
.\launcher.ps1 --version
```

Anote si aparece el error de «ejecución de scripts deshabilitada». Después, con el comando del
README que no cambia la configuración del equipo:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\launcher.ps1 --version
```

Debe mostrar la versión y salir con código 0. Compruébelo con `$LASTEXITCODE`.

**4.2 Búsqueda de Python.** Con solo Python 3.13 instalado, el lanzador debe seleccionarlo. Con
solo Python 3.10 instalado, debe fallar con el mensaje de «Python 3.11 o posterior». Pruebe ambos
casos si el equipo lo permite.

**4.3 Primer arranque.** Con una carpeta limpia (sin `storage\` ni `config\`):

1. Ejecute `powershell -NoProfile -ExecutionPolicy Bypass -File .\launcher.ps1`.
2. Debe mostrarse un código de instalación una sola vez.
3. Pruebe un código erróneo cinco veces. Debe cortarse en el quinto intento.
4. Complete la instalación con el código correcto. Cierre la terminal.
5. Vuelva a abrir: no debe volver a pedir la instalación. Compruebe que `storage\natxajo.db` existe.
6. Inicie sesión, cree una empresa, cree una cuenta en ella y solicite un permiso temporal.
7. Revise la auditoría. Las operaciones de la empresa deben verse solo desde la plataforma o desde
   esa empresa.

**4.4 Interrupciones.** Durante una operación de la terminal, pulse Ctrl+C. Anote si aparece un
rastreo de error (es lo esperado, ver A-13 en `docs/AUDITORIA_ETAPA_2.md`). Después, reabra la
terminal y compruebe que la base no quedó dañada: vuelva a arrancar el lanzador como en el paso 4.3
y verifique que la instalación y las cuentas siguen ahí.

**4.5 Alias de la Microsoft Store.** Si el equipo tiene los alias de `python.exe` de la Microsoft
Store y ningún Python instalado, el lanzador debe fallar con el mensaje «no se encontró Python 3.11 o
posterior» y salir con código 1, sin abrir la Store ni quedarse esperando. Compruébelo con
`$LASTEXITCODE`.

**4.6 Rutas y argumentos.** Copie el proyecto a una carpeta con espacios y acentos (por ejemplo
`C:\Pruebas Ñandú\proyecto`) y ejecute el lanzador con `--version`. Debe funcionar y salir con
código 0. Con un `main.py` ausente, debe mostrar «no se encuentra main.py» y salir con código 1.

**4.7 Terminal de la etapa 4.** Con una cuenta administradora:

1. Evalúe un archivo JSON con la ruta entre comillas (opción 20).
2. Exporte el informe en los cuatro formatos (opción 23) y verifíquelos (opción 25).
3. Cree un archivo `*.tmp` antiguo en `config\` y ejecute la limpieza (opción 27). Primero debe
   mostrar el plan y pedir confirmación. Sin reautenticación reciente, la operación debe rechazarse
   y el archivo debe seguir ahí.
4. Abra los cuatro informes y compruebe que se leen bien en Windows.

**4.8 Plugins (opciones 29 a 33).** Pendiente de ejecución en Windows. La terminal no instala plugins
todavía: instale antes un paquete firmado con la API. Con una cuenta de plataforma administradora:

1. Consulte el estado (opción 29). El plugin debe aparecer deshabilitado, con su editor.
2. Ponga el plugin en cuarentena (opción 30) con un motivo. No debe pedir confirmación.
3. Intente liberar la cuarentena (opción 31) sin reautenticar. Debe rechazarse con «operación
   crítica: reautentique la sesión», y la cuarentena debe seguir.
4. Reautentique (opción 17), libere la cuarentena (opción 31) y responda «sí».
5. Actualice desde una carpeta con espacios y acentos, con la ruta entre comillas (opción 32), usando
   un paquete de versión mayor firmado por el mismo editor. El plugin debe quedar deshabilitado y con
   la versión anterior conservada.
6. Revierta (opción 33) respondiendo «no»: no debe cambiar nada. Repita respondiendo «sí»: debe volver
   a la versión anterior.
7. Anote si la copia retirada se borra de `storage\plugins\store\`. Si un programa tiene abierto un archivo de la
   copia, aplique el caso 5.4 y anote el mensaje exacto.

## 5. Específico de Windows

**5.1 Bloqueo de archivos.** Abra `config\app.json` en el Bloc de notas mientras la plataforma
guarda la configuración. Anote si la operación falla con un error claro y si el archivo queda
intacto (sin mitad de escritura). Cierre el Bloc de notas y repita.

**5.2 Codificación de la consola.** Compruebe la salida redirigida directamente, con caracteres del español y un símbolo fuera de
cp1252:

```powershell
.\.venv311\Scripts\python.exe -c "print('ñ á é ü → ✓')" > salida.txt
Get-Content .\salida.txt -Encoding Byte | Select-Object -First 20
```

Anote si el comando termina con `UnicodeEncodeError`. Repita con `$env:PYTHONUTF8 = "1"` en la
misma sesión y anote la diferencia. Después, ejecute el lanzador con la salida redirigida y revise
que los mensajes en español no se corrompen. Este caso es A-14.

**5.3 Permisos de la carpeta.** Revise qué cuentas pueden leer la base de datos y las copias:

```powershell
icacls .\storage
```

Anote si otras cuentas locales tienen acceso. La documentación recomienda restringir la carpeta del
proyecto a la cuenta que ejecuta la plataforma. Este paso no cambia nada: solo registra el estado.

**5.4 Plugins y copias bloqueadas.** Con un archivo de un plugin abierto por otro programa, intente
instalar o desinstalar ese plugin. Anote si la operación falla de forma cerrada (la plataforma queda
sin cambios) o si deja restos. Este caso es A-12.

**5.5 Ejecución repetida.** Ejecute `pytest` dos veces seguidas. Anote si aparece algún
`PermissionError` al limpiar directorios temporales.

**5.6 Bloqueo de instancia.** Con la plataforma abierta en una ventana, arranque una segunda
instancia desde otra. Anote si se rechaza con «Otra instancia de NATXAJO tiene abierta la base de
datos» y si `storage\natxajo.db` conserva la hora de modificación anterior. Cierre la primera y
compruebe que la segunda arranca. El bloqueo usa `msvcrt.locking`. Su prueba automática es
`tests/test_bloqueo_instancia.py::test_el_bloqueo_con_msvcrt_se_toma_y_se_libera_en_windows`, que
solo se ejecuta en Windows (en Linux aparece como omitida).

**5.7 Restauración desde la terminal (opción 35).** Hágalo solo en una instalación de prueba, nunca en
la real. Cree una copia, cambie algo en la plataforma, restaure la copia y anote: el mensaje de
reinicio, que la sesión termina, y que al volver a arrancar la base tiene el estado de la copia. Con la
base cerrada, la sustitución con `os.replace` debe funcionar; si Windows lo impide, la plataforma debe
dejar la base intacta y registrar `backup.restore_failed`. No hay prueba automática de la sustitución
en Windows: esta comprobación es manual.

## 6. Formulario de resultados

Copie este bloque y rellénelo con los resultados reales. No rellene un campo que no haya observado.

```text
Fecha de ejecución:
Persona que ejecuta:
Commit probado (git log -1):
Windows (WindowsProductName y WindowsVersion):
Python (versión y ruta):
SQLite (sqlite3.sqlite_version):
Política de ejecución efectiva:

Automatizado
- pytest:                       ___ aprobadas, ___ fallidas
- ruff check:                   sin errores / errores: ___
- ruff format --check:          sin cambios pendientes / ___
- mypy --strict src:            sin errores / errores: ___

Lanzador y terminal
- launcher sin Bypass:          funciona / falla con: ___
- launcher con Bypass:          funciona / falla con: ___
- Primer arranque y cinco intentos: ___
- Instalación y reapertura:     ___
- Empresa, cuenta, permiso, auditoría: ___

Específico de Windows
- Bloqueo de config\app.json (5.1):  ___
- Salida redirigida (5.2):           ___
- Permisos de storage (5.3):         ___
- Plugin con archivo bloqueado (5.4): ___
- pytest repetido (5.5):             ___

Incidencias y capturas de los mensajes exactos:
```

## 7. Plantilla de CI

El repositorio contiene `.github/workflows/windows.yml`, con los jobs `pruebas-windows` (PowerShell,
PowerShell 7 y CMD sobre `windows-latest`) e `instalacion`. Estado observado: las ejecuciones
registradas en GitHub el 9 de diciembre de 2026 terminan en `failure` en 0 segundos y sin jobs, así que
no hay un resultado válido que citar. Causa: `shell: ${{ matrix.shell }}` en los pasos, donde GitHub no
admite expresiones; el workflow se rechazaba entero. Ahora está en `defaults.run.shell` de cada job. Hasta que una ejecución de la CI
pase, las comprobaciones de Windows de este documento siguen pendientes.

El bloque siguiente es la plantilla original, conservada como referencia; el archivo real es
`.github/workflows/windows.yml`.

```yaml
name: windows
on: [pull_request]
jobs:
  test:
    runs-on: windows-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.13"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - run: python -m pip install -e ".[dev]"
      - run: python -c "import sqlite3; print(sqlite3.sqlite_version)"
      - run: python -m pytest -p no:cacheprovider
      - run: python -m ruff check .
      - run: python -m ruff format --check .
      - run: python -m mypy --strict src
```

Un resultado verde en esa plantilla es prueba automatizada en Windows. No sustituye a las
comprobaciones manuales de las secciones 4 y 5, que requieren interacción real con el lanzador y
la consola.

## 8. Interfaz gráfica (`--gui`)

Pruebas manuales pendientes en Windows. No se han ejecutado todavía.

- [ ] `python main.py --gui` imprime una dirección `http://127.0.0.1:<puerto>/` y abre el navegador.
- [ ] `python main.py --gui --sin-navegador` imprime la dirección y no abre el navegador.
- [ ] `python main.py --sin-navegador` sale con código 2 y un mensaje de uso.
- [ ] La pantalla de acceso entra con la cuenta de administrador y muestra el panel.
- [ ] Las once secciones abren sin errores en la consola del navegador (F12).
- [ ] Una operación crítica pide confirmación y, si corresponde, la contraseña.
- [ ] Ctrl+C en la consola detiene la interfaz y libera el puerto.
- [ ] `config\interfaz.json` con un valor no válido no impide arrancar y muestra un aviso.
- [ ] El menú lateral se abre y se cierra con el botón de menú en una ventana estrecha.

## 9. Motor HTTP, PATH, terminal, GUI y CI en Windows (etapas 5 y 5.1)

No ejecutado. Estas comprobaciones necesitan un equipo Windows o el runner `windows-latest`.

- [ ] La CI `windows.yml` pasa en `windows-latest` con `powershell`, `pwsh` y `cmd`.
- [ ] `natxajo.cmd forms list` desde CMD, desde otra carpeta, con la ruta completa del archivo.
- [ ] `natxajo.ps1 forms list` en Windows PowerShell 5.1.
- [ ] `natxajo.ps1 forms list` en PowerShell 7.
- [ ] `security headers` y `security tls` contra un laboratorio local: HTTP da FAIL en HSTS, y HTTPS con certificado
      autofirmado da FAIL en TLS con la causa «autofirmado».
- [ ] Con `autoridades.json` apuntando a la CA del laboratorio, `security tls` da PASS y lo indica.
- [ ] Ctrl+C durante una suite: la ejecución queda `cancelada` y lo ya evaluado se conserva.
- [ ] `scripts\instalar-natxajo.ps1 -Accion instalar -ModificarEntorno`, después `estado`, `actualizar` y `desinstalar`: los datos de
      `config`, `storage` y `reports` no cambian.
- [ ] PATH del usuario: tras `instalar`, `natxajo` funciona en una ventana nueva desde cualquier carpeta.
- [ ] PATH del usuario: una segunda `instalar` no duplica la entrada.
- [ ] PATH del usuario: `desinstalar` quita solo la entrada añadida y deja intactas las demás.
- [ ] PATH del usuario: el tipo del valor `Path` del usuario (REG_EXPAND_SZ) se conserva tras escribirlo.
- [ ] NATXAJO_HOME: si `NATXAJO_HOME` no existía, `instalar` la crea y `desinstalar` la retira. Si ya existía con
  otro valor, ni `instalar` ni `desinstalar` la cambian.
- [ ] Pruebas automáticas con PowerShell y clave desechable: `python -m pytest tests\test_entorno_usuario_windows.py -q`
  debe pasar. No toca el PATH real (usa `HKCU\Software\NATXAJO-Pruebas-<guid>`, que se borra al terminar).
- [ ] Criterio de Python: `python -m pytest tests\test_criterio_python_windows.py -q` debe pasar (las dos arquitecturas
  se simulan; no sustituye a probar un Python de 32 bits real).
- [ ] Windows Terminal y la terminal de VS Code: `python main.py` abre el menú y el submenú de pruebas HTTP.
- [ ] Editor de formularios en el navegador de Windows: crear, previsualizar y guardar un formulario.
- [ ] Riesgos conocidos: permisos POSIX (modo 0600 de la clave de firma) y enlaces simbólicos en tres pruebas.

## 10. Petición HTTP interactiva (etapa 5.3)

No ejecutado. Estas comprobaciones necesitan un equipo Windows.

- [ ] «Iniciar petición» abre el navegador predeterminado de Windows con la dirección del endpoint.
- [ ] Funciona con Google Chrome, Microsoft Edge, Brave y Mozilla Firefox como predeterminado.
- [ ] Sin Chrome instalado, la petición sigue y la dirección queda visible para abrirla a mano.
- [ ] La comprobación del servidor reintenta y se detiene al agotar los intentos.
- [ ] Cancelar no envía ningún POST.

## 11. Instalación nativa (install, lanzadores, diagnóstico y desinstalación)

Estado: **preparado, no ejecutado**. Este entorno no tiene Windows ni PowerShell, y el proxy bloquea la
descarga de PowerShell 7. Hasta que la CI de GitHub pase, ninguna de estas comprobaciones está aprobada.

| Comprobación | Preparada | Ejecutada |
|---|---|---|
| Forma de los scripts: BOM con acentos, sin sintaxis de PowerShell 7, sin PATH, sin cambio de carpeta, datos intactos | Sí: `tests/test_instalacion_windows.py` | Sí, en Linux (estática) |
| Análisis de los scripts con PowerShell (`ParseFile`) | Sí, en `tests/test_instalacion_windows.py` y `test_lanzador.py` | **No** (sin PowerShell aquí; la CI lo ejecuta) |
| Arranque real de la GUI y comprobación de `/` y `/static/app.js` | Sí: `test_la_gui_escribe_su_direccion_sin_bufer...` | Sí, en Linux con Python; en Windows, no |
| Job `instalacion` de CI (PowerShell 5.1 y PowerShell 7) | Sí: `.github/workflows/windows.yml` | **No** (pendiente de ver el resultado en GitHub Actions) |

Estado de la CI, consultado en solo lectura el 17 de diciembre de 2026: la última ejecución de
`windows.yml` en la rama (`9491923`, ejecución `50168272475`) y en `main` (`4108417`, ejecución `50168577001`)
terminaron en `failure` sin ningún job, sin check runs y sin anotaciones. El workflow es idéntico en ambas ramas
(mismo blob, `641c136`). Desde el repositorio no se puede ver la causa: el propietario debe revisar en GitHub la
página de la ejecución, la política de Actions de la cuenta u organización y la facturación. (Resuelto el 27 de
diciembre de 2026: era un error del workflow, ver la sección 7.) Hasta entonces, el
workflow no ha ejecutado ninguna prueba de Windows.

Comprobaciones de la CI del job `instalacion`, cuando se ejecute:

- [ ] Copia del proyecto en una ruta con espacios y `install.ps1` ejecutado desde ella.
- [ ] Segunda instalación sin pérdida de datos (`config`, `storage`, `reports` conservan su marca).
- [ ] `diagnostico.ps1` desde otra carpeta termina con código 0.
- [ ] `cli.ps1 --help` y `cli.ps1 --version` desde otra carpeta.
- [ ] `uninstall.ps1 -Confirmar` borra `.venv` y conserva los datos.
- [ ] El PATH del usuario no cambia en ningún paso.
- [ ] Reinstalación después de desinstalar.

Comprobaciones manuales pendientes en un equipo real:

- [ ] Windows 10 de 64 bits y Windows 11 de 64 bits.
- [ ] Python 3.11 de 64 bits instalado desde python.org con «Add python.exe to PATH».
- [ ] Solo con alias de la Microsoft Store: el instalador explica cómo desactivarlos.
- [ ] Sin Python: el instalador se detiene y muestra cómo instalarlo.
- [ ] Ruta con espacios y con caracteres especiales.
- [ ] `start.ps1` abre el navegador predeterminado (Chrome, Edge, Brave o Firefox).
- [ ] `start.ps1 -SinNavegador` muestra la dirección y `Ctrl+C` la detiene.
- [ ] `uninstall.ps1` pide `SI` y no borra datos.
- [ ] `scripts\instalar-natxajo.ps1` (legado) sigue modificando el PATH del usuario: no se usa en la instalación nueva.

## 12. Pendientes sin probar en Windows

Nada de esta sección está probado en Windows. El entorno de desarrollo no tiene PowerShell.

Verificado solo por lectura del código y por pruebas en Linux (fase 7): los scripts de PowerShell con texto no
ASCII llevan BOM UTF-8 (`scripts/validacion-windows.ps1`, `launcher.ps1`, `scripts/instalar-natxajo.ps1`), y
`natxajo.cmd` y `natxajo.ps1` usan fin de línea CRLF. Eso no sustituye a ejecutarlos en Windows PowerShell 5.1
ni en PowerShell 7.

- **Bloqueo de formularios con `msvcrt`.** El bloqueo de `formularios.json.lock` se toma con `msvcrt.locking`
  sobre el byte 0 y se libera con `LK_UNLCK`. Se libera también si el bloque falla, porque el archivo se
  cierra. No se ha ejecutado: falta comprobar que dos procesos se excluyen de verdad y que el bloqueo se
  libera cuando un proceso termina de forma abrupta.
- **Corte de sockets con `shutdown`.** El plazo total de las peticiones corta un socket bloqueado con
  `shutdown(SHUT_RDWR)` desde un hilo temporizador. En Windows no se sabe si un `recv` bloqueado en otro hilo
  devuelve de inmediato. Cortar un socket que no se conectó no lanza error (la prueba lo fija en Linux), pero
  eso no prueba el comportamiento de Windows.
- **Pruebas que se omiten.** Las de permisos POSIX se omiten fuera de POSIX. Las de enlaces simbólicos se
  omiten solo si el usuario no puede crearlos, y en Windows eso exige privilegios. Hay 16 pruebas omitidas en
  Linux, todas de Windows o de PowerShell.
- **Codificación de salida.** `validacion-windows.ps1` escribe con `Out-File -Encoding utf8`. En Windows
  PowerShell 5.1 eso añade BOM; en PowerShell 7 no. Un lector que no tolere ninguno de los dos puede fallar.

- **`diagnostico.ps1`: diferencia entre la rama y `main`.** En `instalacion-windows-powershell`, las
  líneas 146 y 149 usan `"config\pruebas\$nombre ..."`. En `main` (commit `6b950fe`, «Corregir
  interpolacion de variables en PowerShell 5.1») usan `"config\pruebas\${nombre} ..."`. En la línea 149,
  `$nombre:` va seguido de texto, y PowerShell 5.1 puede interpretarlo como una referencia con ámbito.
  La diferencia queda sin resolver. La rama no se sincroniza con `main` hasta que el script se pruebe
  en PowerShell 5.1 real.
- **CI `windows` sin trabajos.** La ejecución `48830692550`, de `e4321c3`, terminó en fallo con cero
  trabajos y cero segundos. `gh run view --json jobs` devuelve `"jobs":[]`. Ejecuciones anteriores
  muestran el mismo patrón. El workflow no se ha modificado. La causa parece estar en la configuración
  de GitHub Actions, que no es visible desde el repositorio. Mientras los trabajos no se ejecuten, no
  hay resultado de CI para Windows. La ejecución `48883047956`, de `0c6f97d`, tiene el mismo
  resultado. El endpoint de permisos de Actions devuelve 403 a través del proxy, así que la
  configuración no puede consultarse desde aquí. El YAML del workflow se ha leído localmente y es
  válido, con los trabajos `pruebas-windows` e `instalacion`. Corrección posterior: el YAML era válido,
  pero el workflow no; la causa está en la sección 7 y no en la configuración de GitHub Actions.

Los tres puntos siguientes vienen de la auditoría de Windows. Cada uno indica si el problema está
**confirmado en el código**, si es una **hipótesis** o si ya está **corregido**.

- **M2. Desinstalación y puntos de unión (corregido).**
  - Corrección (Fase 12): `scripts\nt-comun.ps1` añade `Test-ArbolSinPuntosDeReparacion`. Recorre el
    árbol sin `-Recurse` y devuelve falso si encuentra una unión o un enlace simbólico, o si no puede
    leer algo. `uninstall.ps1` lo comprueba antes de pedir confirmación, en la rama `-EliminarTodo` y en
    la del entorno `.venv`, y no borra nada si falla. El borrado del entorno también informa de los
    errores y solo declara la desinstalación si la carpeta ya no existe.
    `tests/test_desinstalacion_puntos_reparacion.py` ejecuta `uninstall.ps1 -Confirmar` con una unión real
    dentro de `.venv` y comprueba que no se borra nada; lo hace el flujo `windows`. La rama `-EliminarTodo`
    solo tiene pruebas de texto: **NOT TESTED**.
  - Confirmado en el código (antes de la corrección): `uninstall.ps1` borra la carpeta del proyecto con
    `Remove-Item -LiteralPath $Raiz -Recurse -Force` (opción `-EliminarTodo`, línea 67). El entorno
    se borra con `Remove-Item -LiteralPath $ruta -Recurse -Force` (línea 95), donde `$ruta` es
    `<raíz>\.venv`. Ningún script PowerShell del repositorio comprueba puntos de reparación
    (`ReparsePoint`, uniones o enlaces simbólicos) antes de borrar. La limpieza en Python
    (`maintenance/cleanup.py`) sí descarta enlaces simbólicos, pero `uninstall.ps1` no usa ese código.
    No se ha comprobado si esa comprobación cubre las uniones de Windows.
  - Hipótesis, no confirmada: Windows PowerShell 5.1 podría seguir un punto de unión dentro del
    árbol y borrar el contenido de su destino.
  - Prueba reproducible, solo en Windows y con carpetas desechables. **NOT TESTED**: no se ha
    ejecutado. No usa el proyecto real ni su `.venv`. Sirve para decidir si la hipótesis es cierta;
    no corrige nada. No se ha modificado el código.

    Reglas:
    - `C:\pruebas-junction` no debe existir al empezar. Si queda de una prueba anterior, elimínela a
      mano desde el Explorador, no con `uninstall.ps1` ni con `Remove-Item`. Una unión que sobreviva
      podría borrar el centinela por el mismo motivo que se investiga.
    - La copia del proyecto sale de `git archive`, que solo exporta archivos versionados. `config\` y
      `storage\` no entran en la copia.
    - Cada bloque comprueba antes que la carpeta actual está bajo `C:\pruebas-junction`.
    - Los centinelas dicen `NO BORRAR` y están fuera del proyecto.

    Preparación, una vez. `$Repo` es un clon de `instalacion-windows-powershell`:

    ```powershell
    $Base = 'C:\pruebas-junction'
    $Repo = 'C:\ruta\al\clon'
    if (Test-Path -LiteralPath $Base) { throw 'Detener: C:\pruebas-junction ya existe' }
    New-Item -ItemType Directory -Path $Base | Out-Null
    git -C $Repo archive --format=zip --output="$Base\codigo.zip" HEAD
    Expand-Archive -LiteralPath "$Base\codigo.zip" -DestinationPath "$Base\codigo"
    ```

    Prueba A: unión en `.venv`, la ruta que borra la línea 95 de `uninstall.ps1`. Se ejecuta en
    Windows PowerShell 5.1 (`powershell.exe`):

    ```powershell
    $Base = 'C:\pruebas-junction'
    New-Item -ItemType Directory -Path "$Base\A\externo" | Out-Null
    Copy-Item -LiteralPath "$Base\codigo" -Destination "$Base\A\proyecto" -Recurse
    Set-Content -LiteralPath "$Base\A\externo\centinela.txt" -Value 'NO BORRAR' -Encoding ascii
    Set-Content -LiteralPath "$Base\A\externo\pyvenv.cfg" -Value 'home = C:\prueba' -Encoding ascii
    cmd /c mklink /J "$Base\A\proyecto\.venv" "$Base\A\externo"
    Set-Location -LiteralPath "$Base\A\proyecto"
    if ((Get-Location).Path -notlike "$Base\*") { throw 'Detener: ubicación fuera de la carpeta de prueba' }
    .\uninstall.ps1        # responder SI cuando lo pida
    ```

    Comprobación:

    ```powershell
    Test-Path -LiteralPath "$Base\A\externo\centinela.txt"   # esperado: True
    Test-Path -LiteralPath "$Base\A\proyecto\.venv"          # esperado: False
    ```

    Prueba B: unión dentro de `datos\`, con el borrado completo de `-EliminarTodo`, línea 67 de
    `uninstall.ps1`. Se ejecuta en una consola interactiva, porque el script no acepta entrada
    redirigida:

    ```powershell
    $Base = 'C:\pruebas-junction'
    New-Item -ItemType Directory -Path "$Base\B\externo" | Out-Null
    Copy-Item -LiteralPath "$Base\codigo" -Destination "$Base\B\proyecto" -Recurse
    New-Item -ItemType Directory -Path "$Base\B\proyecto\datos" | Out-Null
    Set-Content -LiteralPath "$Base\B\externo\centinela.txt" -Value 'NO BORRAR' -Encoding ascii
    cmd /c mklink /J "$Base\B\proyecto\datos\enlace" "$Base\B\externo"
    Set-Location -LiteralPath "$Base\B\proyecto"
    if ((Get-Location).Path -notlike "$Base\*") { throw 'Detener: ubicación fuera de la carpeta de prueba' }
    .\uninstall.ps1 -EliminarTodo        # escribir ELIMINAR en mayúsculas; SI cancela
    ```

    Comprobación:

    ```powershell
    Test-Path -LiteralPath "$Base\B\externo\centinela.txt"   # esperado: True
    Test-Path -LiteralPath "$Base\B\proyecto"                # esperado: False
    ```

    Repetir A y B con PowerShell 7 (`pwsh`), con carpetas nuevas `A-ps7` y `B-ps7`. No reutilizar
    carpetas donde ya hubo una unión.

    Resultado: PASS si el centinela sigue existiendo. FAIL si desaparece, porque el borrado habría
    seguido la unión. En ese caso la hipótesis queda confirmada y el código necesitará un cambio, que
    no se hace en esta sección.

- **L6. Argumentos vacíos en `cli.ps1` (hipótesis).**
  - Confirmado en el código: `cli.ps1` convierte `$args` a cadenas (línea 23). `Invoke-Python`, en
    `scripts/nt-comun.ps1` (línea 51), los pasa con `@Argumentos`. Ninguno de los dos filtra las
    cadenas vacías, y ninguna prueba pasa un argumento vacío a través del lanzador.
  - Hipótesis, no confirmada: Windows PowerShell 5.1 podría descartar argumentos vacíos al invocar un
    ejecutable nativo, de modo que la aplicación no los reciba.
  - Prueba reproducible, en Windows PowerShell 5.1 y en PowerShell 7. **NOT TESTED**: no se ha
    ejecutado. No usa el proyecto ni la aplicación. Llama a `Invoke-Python` real de
    `scripts\nt-comun.ps1`, con un intérprete de prueba que escribe los argumentos que recibe. Así se
    separa el paso de argumentos de PowerShell de la lógica de la aplicación. Una prueba de extremo a
    extremo con `cli.ps1` necesita una instalación desechable, que descarga paquetes; no está preparada.

    Preparación, una vez, en una carpeta nueva. Los scripts son solo ASCII; la `ñ` se construye con su
    código para no depender de la codificación del archivo:

    ```powershell
    $Base = 'C:\pruebas-args'
    $Repo = 'C:\ruta\al\clon'
    if (Test-Path -LiteralPath $Base) { throw 'Detener: C:\pruebas-args ya existe' }
    New-Item -ItemType Directory -Path $Base | Out-Null
    git -C $Repo archive --format=zip --output="$Base\scripts.zip" HEAD scripts
    Expand-Archive -LiteralPath "$Base\scripts.zip" -DestinationPath "$Base\copia"
    @'
    import json
    import os
    import sys

    with open(os.environ["PRUEBA_SALIDA"], "w", encoding="ascii") as f:
        json.dump(sys.argv[1:], f)
    '@ | Set-Content -LiteralPath "$Base\eco_args.py" -Encoding ascii
    @'
    param(
        [string]$Python = 'python',
        [string[]]$Prefijo = @()
    )
    $ErrorActionPreference = 'Stop'
    $Base = 'C:\pruebas-args'
    if ((Get-Location).Path -notlike "$Base*") { throw 'Ejecutar desde C:\pruebas-args' }
    . (Join-Path $Base 'copia\scripts\nt-comun.ps1')
    $enie = [string][char]0x00F1
    $casos = [ordered]@{
        'control'  = @('uno', 'dos')
        'vacio'    = @('forms', 'list', '--usuario', '')
        'espacio'  = @('a b')
        'especial' = @("${enie}&x")
        'comillas' = @('a "b" c')
    }
    $interprete = @{ Exe = $Python; Prefix = $Prefijo }
    foreach ($nombre in $casos.Keys) {
        $esperado = [string[]]$casos[$nombre]
        $salida = Join-Path $Base "salida-$nombre.json"
        if (Test-Path -LiteralPath $salida) { Remove-Item -LiteralPath $salida }
        $env:PRUEBA_SALIDA = $salida
        $null = Invoke-Python $interprete ([string[]](@((Join-Path $Base 'eco_args.py')) + $esperado))
        $recibido = @()
        if (Test-Path -LiteralPath $salida) {
            $recibido = [string[]](ConvertFrom-Json (Get-Content -LiteralPath $salida -Raw))
        }
        $ok = $recibido.Count -eq $esperado.Count
        if ($ok) {
            for ($i = 0; $i -lt $esperado.Count; $i++) {
                if ($recibido[$i] -cne $esperado[$i]) { $ok = $false }
            }
        }
        $veredicto = 'FAIL'
        if ($ok) { $veredicto = 'PASS' }
        Write-Output ("{0}  {1}: esperados {2}, recibidos {3}" -f $veredicto, $nombre, $esperado.Count, $recibido.Count)
    }
    '@ | Set-Content -LiteralPath "$Base\prueba-l6.ps1" -Encoding ascii
    ```

    Ejecución, desde `C:\pruebas-args`:

    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\prueba-l6.ps1 -Python python
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\prueba-l6.ps1 -Python python
    ```

    Si el intérprete debe ser el lanzador de Python, use `-Python py -Prefijo '-3.11'`. Resultado: el
    caso `control` debe dar PASS. Los demás casos dan PASS si el intérprete de prueba recibe el mismo
    número de argumentos y los mismos valores. Un FAIL en `vacio` con `recibidos` menor que
    `esperados` confirmaría que el argumento vacío se pierde antes de llegar al intérprete. Eso no
    dice nada sobre la aplicación, que se comprueba aparte.

- **O3. Ruta de validación en la cabecera (corregido).**
  - Confirmado: la línea 5 de la cabecera de `scripts/validacion-windows.ps1` decía
    `-File .\validacion-windows.ps1`, pero el archivo está en `scripts\`. Desde la raíz del clon esa
    ruta no existe. El resto de la documentación ya usaba `.\scripts\validacion-windows.ps1`.
  - Corregido: solo esa línea. Antes de cambiarla se comprobó que el archivo estaba limpio y que su
    última modificación era de los commits del proyecto. No hay ningún cambio ajeno.
  - Pendiente: ejecutar el comando corregido en un Windows real.

### Registro de resultados de Windows

Un resultado se anota solo después de ejecutar la prueba en Windows. Significado de cada estado:

- **PASS**: se ejecutó y el resultado coincide con el esperado.
- **FAIL**: se ejecutó y el resultado no coincide. Se anota la salida exacta.
- **SKIP**: no se ejecutó por falta de entorno (por ejemplo, sin Windows PowerShell 5.1 o sin Python 3.11).
- **NOT TESTED**: no se ha ejecutado. Es el estado actual de todas las filas.

| Prueba | Entorno | Estado | Notas |
|---|---|---|---|
| M2 A (unión en `.venv`) | Windows PowerShell 5.1 | NOT TESTED | Hipótesis. |
| M2 A (unión en `.venv`) | PowerShell 7 | NOT TESTED | Hipótesis. |
| M2 B (`-EliminarTodo` con unión en `datos\`) | Windows PowerShell 5.1 | NOT TESTED | Hipótesis. |
| M2 B (`-EliminarTodo` con unión en `datos\`) | PowerShell 7 | NOT TESTED | Hipótesis. |
| L6 (`control`, `vacio`, `espacio`, `especial`, `comillas`) | Windows PowerShell 5.1 | NOT TESTED | Hipótesis. |
| L6 (`control`, `vacio`, `espacio`, `especial`, `comillas`) | PowerShell 7 | NOT TESTED | Hipótesis. |
| O3 (comando corregido de `validacion-windows.ps1`) | Windows | NOT TESTED | Corrección de texto. |

Una hipótesis no pasa a ser un defecto confirmado sin un FAIL registrado aquí, con la salida que lo
muestra.
