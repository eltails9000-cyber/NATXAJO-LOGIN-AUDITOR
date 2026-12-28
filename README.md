# NATXAJO-LOGIN-AUDITOR
Professional Windows authentication security auditing tool built with Python and PowerShell. Includes login form analysis, controlled authentication testing, password policy evaluation, rate-limit auditing and security reports.

> **NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE · STATUS: NOT PRODUCTION READY**
>
> This is a pre-release version intended for testing and evaluation. It is not recommended for production environments.
>
> Versión `0.2.0-pre.1` (`0.2.0rc1` en PEP 440). Novedades, pendientes y limitaciones: sección «Versión 0.2.0-pre.1» de este documento, `CHANGELOG.md` y `docs/RELEASE_0.2.0_PRE.md`.

> La descripción anterior es el alcance objetivo del proyecto. Hoy están implementados el núcleo, la configuración, las versiones, los módulos, la verificación de plugins, el control de acceso, un motor de auditoría que evalúa configuraciones declaradas sin conexión, los informes, el mantenimiento básico y un motor de pruebas HTTP y de formularios que solo opera contra objetivos registrados (etapa 5). Las pruebas HTTP incluyen cabeceras, TLS, cookies y tiempos (ver `docs/IMPLEMENTATION_STATUS.md`).

Solo debe usarse sobre sistemas propios o con autorización verificable por escrito. No incluye fuerza bruta, credential stuffing, adivinación de contraseñas, evasión de controles ni recolección de credenciales reales. Ver `docs/seguridad.md`.

## Versión 0.2.0-pre.1

**NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE.** Pre-release para pruebas y evaluación, no estable. No la
use en entornos de producción.

**Novedades frente a 0.1.0** (todo lo listado está en el código; el detalle por etapa está en `CHANGELOG.md`):

- Bus de eventos con outbox transaccional más robusto ante la contención de SQLite, con alertas en el
  diagnóstico `eventos` (esta pre-release).
- Identidad de pre-release visible en CLI, terminal y GUI (esta pre-release).
- Script de validación para Windows, `scripts/validacion-windows.ps1` (esta pre-release; no ejecutado en Windows).
- Multiempresa con `company_id` fijado por el servidor, instalador del primer administrador con código de un
  solo uso, RBAC con sesiones, permisos temporales y guardián de operaciones críticas.
- Motor de auditoría sin conexión (17 reglas y perfiles `completo` y `critico`), informes JSON, CSV, HTML y TXT
  con verificación, y mantenimiento con diagnóstico y limpieza de temporales.
- Plugins firmados, con cuarentena, actualización y reversión. Los plugins no ejecutan código.
- Motor de pruebas HTTP y de formularios contra objetivos registrados, con cuentas sintéticas, y la interfaz
  gráfica local en `127.0.0.1`.
- Instalación nativa para Windows (`install.ps1`, `start.ps1`, `cli.ps1`, `diagnostico.ps1`, `uninstall.ps1`).

**Funcionalidades pendientes** (no implementadas en esta pre-release, con sus motivos en
`docs/IMPLEMENTATION_STATUS.md`): motor de automatización, centro de analítica, perfiles de auditoría
personalizados, centro de actualizaciones, gestión empresarial avanzada, ecosistema de plugins con catálogo
remoto y ejecución aislada, seguridad avanzada (TOTP, cifrado, auditoría encadenada) e informes profesionales
(PDF, plantillas). Además: instalación y habilitación de plugins desde la terminal, restauración de copias
desde la terminal, y la validación en Windows.

**Limitaciones conocidas:**

- Windows no está verificado. El script de validación no se ha ejecutado en Windows, y la CI `windows.yml`
  no ha producido un resultado válido.
- Python 3.14 no se ha probado.
- PowerShell 5.1 y PowerShell 7 no se han ejecutado.
- Las afirmaciones de las etapas anteriores no se han vuelto a auditar línea a línea en esta preparación.

**Compatibilidad comprobada** (Linux, en el entorno de desarrollo): Python 3.13 y 3.11. Detalle, comandos y
resultados en `docs/RELEASE_0.2.0_PRE.md`.

## Requisitos

- Python 3.11 o posterior. Probado con 3.11 y 3.13 en Linux; 3.14 no probado.
- Windows 10 u 11 para el lanzador `launcher.ps1`. El resto funciona en cualquier sistema con Python 3.11+.

## Ejecución

Desde la carpeta del proyecto:

```bash
python main.py            # menú interactivo
python main.py --gui      # interfaz gráfica en el navegador (solo 127.0.0.1)
python main.py --version  # muestra la versión y sale
```

La interfaz gráfica usa el navegador del equipo y se detiene con Ctrl+C en la consola. Su
funcionamiento y sus límites están en `docs/INTERFAZ_GRAFICA.md`.

En Windows también puede usarse `.\launcher.ps1`, que busca un Python 3.11 o posterior. Con la
política de ejecución por defecto de Windows, el script no se ejecuta; use:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\launcher.ps1
```

El lanzador no se ha ejecutado todavía en Windows: su texto tiene pruebas estáticas, pero la
ejecución real requiere un equipo Windows. El procedimiento de prueba está en
`docs/PRUEBAS_WINDOWS.md`.

Los datos de ejecución (`config/`, `storage/`) se crean en la carpeta del proyecto la primera vez y no se versionan.

La primera vez que se abre la terminal, con la base vacía, se muestra un código de instalación de un solo uso y se crea la cuenta de administrador de la plataforma. Después, cada uso requiere iniciar sesión.

## Motor de pruebas HTTP y formularios (etapa 5)

Solo opera contra objetivos registrados con confirmación, y las pruebas exigen cuentas sintéticas
configuradas (ver `docs/PRUEBAS_HTTP.md`):

```bash
python main.py targets add http://127.0.0.1:8080 --usuario admin --confirmar
python main.py forms list --usuario admin
python main.py test suites run login-validation --usuario admin --confirmar
python main.py requests inspect --usuario admin
```

En Windows, `natxajo.cmd` y `.\natxajo.ps1` aceptan los mismos argumentos. Todavía no se han ejecutado
en Windows. La CI de GitHub (`.github/workflows/windows.yml`) las ejecuta en `windows-latest`
con PowerShell 5.1, PowerShell 7 y CMD; su resultado todavía no se ha comprobado.

## Pruebas

```bash
python -m pip install -c requirements-dev.lock -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
python -m mypy
```

Versiones probadas, rangos y limitaciones del bloqueo: `docs/DEPENDENCIAS.md`.

## Documentación

- `docs/diagnostico-inicial.md`: estado del repositorio al reconstruirlo y decisiones de estructura.
- `docs/arquitectura.md`: capas, ciclo de vida, decisiones (D1 a D12) y ubicación de los datos.
- `docs/MIGRACION_ETAPA_2.md`: plan y resultados de la migración a multiempresa, instalador y bus de eventos.
- `docs/seguridad.md`: límites de uso, controles implementados y lo que no está implementado.
- `docs/RECUPERACION_CONTRASENA.md`: recuperar una cuenta con un código autorizado por un administrador, garantías y límites.
- `docs/CLAVE_RECUPERACION.md`: respaldo y recuperación cuando hay un único administrador.
- `docs/DEPENDENCIAS.md`: rangos de desarrollo, bloqueo, versiones probadas y lo no verificado.
- `docs/IMPLEMENTATION_STATUS.md`: estado verificado de cada fase.
- `docs/AUDITORIA_MOTOR.md`: motor de auditoría, esquema del documento, reglas y perfiles.
- `docs/INFORMES.md`: formatos de informe, exportación, verificación y eventos.
- `docs/MANTENIMIENTO.md`: diagnóstico, limpieza de temporales y recuperación ante errores.
- `docs/MATRIZ_ETAPA_4.md`: funcionalidades, archivos y pruebas de la etapa 4.
- `docs/PLUGINS_CICLO.md`: cuarentena, actualización y reversión de plugins, permisos, reglas y límites.
- `docs/PRUEBAS_HTTP.md`: motor de pruebas HTTP y formularios (etapa 5): configuración, comandos, resultados y límites.
- `docs/CLAUDE_ARCHITECTURE_AUDIT.md`: auditoría de arquitectura y plan de corrección por etapas.
- `CHANGELOG.md`: historial de cambios.

## Estado

Implementado: núcleo con ciclo de vida, configuración validada con historial y copias restaurables con autorización, base SQLite con migraciones, auditoría, manifiestos de versión con carga manual, cambio y reversión, módulos declarativos con dependencias habilitables, plugins firmados (editores, catálogo local, revisión, habilitación con dependencias, cuarentena, actualización y reversión), cuentas con roles y sesiones, permisos temporales, guardián de operaciones críticas y terminal interactiva.

Multiempresa: las cuentas pertenecen a una empresa y el ámbito se comprueba en el guardián; faltan aplicaciones y entornos. Instalador con código de un solo uso y bus de eventos con auditoría.

Etapa 4: motor de auditoría sin conexión (17 reglas, perfiles y evaluaciones inmutables), informes JSON, CSV, HTML y TXT con verificación, diagnóstico y limpieza de temporales, y terminal con las opciones 20 a 33 (evaluaciones, informes, mantenimiento, reglas y, para plugins, estado, cuarentena, actualización y reversión).

Etapa 5: motor de pruebas HTTP y formularios contra objetivos registrados, con cuentas sintéticas
tomadas del entorno, resultados PASS, FAIL, BLOCKED, ERROR y SKIPPED, y la CLI `natxajo` (grupos
`forms`, `auth`, `security`, `requests`, `reports`, `test`, `targets` y `accounts`). La etapa 5.1 añade
las cabeceras, TLS, tiempos y la recuperación de ejecuciones interrumpidas, además del submenú de la terminal
y la página de la GUI, autoridades propias para TLS, política de destinos con excepciones autorizadas, el editor de formularios y el PATH del usuario en el instalador de Windows (sin validar en Windows).

Instalación en Windows (PowerShell 5.1 o 7, sin entorno de desarrollo): ver `docs/INSTALACION_WINDOWS.md`.
En resumen, desde la carpeta del proyecto: `.\install.ps1`, después `.\start.ps1` para la interfaz gráfica,
`.\cli.ps1 --help` para la línea de comandos y `.\diagnostico.ps1` para comprobar la instalación. La
verificación en Windows está en preparación: ver `docs/PRUEBAS_WINDOWS.md`, sección 11.

Petición HTTP interactiva (etapa 5.3): desde la página «Pruebas HTTP» de la GUI, con confirmación manual antes del POST y sin valores en la auditoría. Ver `docs/PRUEBAS_HTTP.md`.

Pendiente: ejecución de módulos y plugins, instalación y habilitación de plugins desde la terminal, gestión de permisos desde la terminal, restauración de copias desde la terminal, automatización, validación en Windows de las pruebas HTTP (PowerShell 5.1, PowerShell 7, CMD, Windows Terminal y la terminal de
VS Code), las excepciones de destino en la terminal y la GUI, e interfaz de escritorio. No se declaran como disponibles hasta que tengan pruebas.
