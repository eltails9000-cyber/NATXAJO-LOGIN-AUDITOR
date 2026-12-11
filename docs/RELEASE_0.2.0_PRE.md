# NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE

**STATUS: NOT PRODUCTION READY**

> This is a pre-release version intended for testing and evaluation. It is not recommended for production environments.

Versión: `0.2.0-pre.1` (PEP 440 en `pyproject.toml`: `0.2.0rc1`). Rama: `instalacion-windows-powershell`.
Estado de la publicación: **commit local, no publicado.** No hay release de GitHub, no hay etiqueta remota
y la rama no se ha fusionado con `main`.

## Objetivo

Preparar la versión 0.2.0-pre.1 como pre-release de evaluación. Tres propósitos: identificarla de forma
visible como pre-release no apta para producción; consolidar el endurecimiento del bus de eventos frente a
la contención de SQLite; y dejar documentado lo que hay, lo que está probado y lo que no lo está.

## Resumen

- Identidad de pre-release visible en la CLI (`--version`, `--help`), en la terminal (estado), en la GUI
  (página de acceso y cabecera) y en la documentación.
- Diagnóstico `eventos` con alertas de eventos fallidos y de errores persistentes de almacenamiento.
- Script de validación para Windows, `scripts/validacion-windows.ps1`. No se ha ejecutado en Windows.
- `.gitignore` excluye sus resultados y sus entornos locales.
- Incorporado el commit remoto `3aa823f` del propietario, que corrige la detección de Python del script.
- Ninguna de las áreas A a H del plan de la versión 0.2.0 está implementada. Quedan declaradas como
  pendientes, con sus motivos.
- Sin migraciones nuevas, sin dependencias nuevas y sin cambios destructivos en la base de datos.
- Windows no está verificado. Python 3.14 no se ha probado.

## Novedades

### Añadidas en esta preparación

- Identidad de pre-release: `__version__ = "0.2.0-pre.1"`, `PRE_RELEASE`, las cadenas
  `IDENTIFICACION_PRERELEASE` y `ESTADO_PRERELEASE`, y la advertencia en `ADVERTENCIA_PRERELEASE`.
- Línea de compatibilidad del núcleo separada de la versión del producto: `KERNEL_VERSION = "0.1.0"`.
- Diagnóstico `eventos` con aviso por eventos fallidos y por errores persistentes, e indicación de la
  antigüedad del pendiente más antiguo.
- `scripts/validacion-windows.ps1`: ejecuta la suite, Ruff, Mypy, los lanzadores (CMD, Windows PowerShell 5.1,
  PowerShell 7 si existe) y la sintaxis de los JavaScript. Escribe en `resultados-validacion/`.
- `tests/test_identidad_prerelease.py`: pruebas de identidad, de la API de sesión, del estado de la terminal
  y de la coherencia de los documentos obligatorios.
- Corrección del bus de `AuditLog`: el bus compartido de la plataforma es obligatorio y debe tener
  `AuditConsumer`. Un bus privado marcaba eventos como entregados sin escribirlos. Cambio de API en
  «Compatibilidad».

### Heredadas de la rama (ya en el código; ver `CHANGELOG.md`, «Historial detallado por etapa»)

- Bus de eventos con outbox transaccional: aplazamiento ante bloqueos transitorios, errores persistentes
  anotados, reanudación al arrancar y verificación de consumidores. Commits `5e6aab7`, `cb1365d`, `ad72dd4`.
- Multiempresa con `company_id` fijado por el servidor, instalador del primer administrador con código de un
  solo uso, RBAC con sesiones y guardián de operaciones críticas (etapa 2 y fase 7).
- Motor de auditoría sin conexión, informes JSON, CSV, HTML y TXT con verificación, y mantenimiento (etapa 4).
- Plugins firmados con cuarentena, actualización y reversión, sin ejecución de código (fase 6).
- Motor de pruebas HTTP y de formularios contra objetivos registrados, con cabeceras, TLS, tiempos, editor
  de formularios y petición interactiva (etapas 5, 5.1, 5.2 y 5.3).
- Interfaz gráfica local en `127.0.0.1` (sin CDN ni dependencias).
- Instalación nativa para Windows: `install.ps1`, `start.ps1`, `cli.ps1`, `diagnostico.ps1`,
  `uninstall.ps1`, `launcher.ps1`, `natxajo.cmd` y `natxajo.ps1`. Sin ejecutar en Windows.

## Cambios internos

- `src/natxajo_auditor/__init__.py`: identidad de la versión y línea de núcleo separadas (decisión D13 en
  `docs/arquitectura.md`). Motivo: `kernel_matches` exige SEMVER sin sufijo, así que `0.2.0-pre.1` como versión
  del núcleo habría invalidado el manifiesto `versions/0.1.0` (compatible con `0.1.x`).
- `kernel/kernel.py`: el valor por defecto de `kernel_version` es `KERNEL_VERSION`. Las comprobaciones de
  compatibilidad de manifiestos y plugins no cambian.
- `main.py`, `interfaces/terminal/app.py`, `interfaces/gui/app.py` y `readmodels.py`: muestran `__version__` y
  la identidad de pre-release. La GUI recibe `pre_release` en `/api/sesion`.
- `interfaces/gui/static/app.js`: muestra el aviso y la etiqueta «PRE-RELEASE» solo cuando el servidor las
  declara activas.
- `pyproject.toml`: `version = "0.2.0rc1"`. No se añaden dependencias.
- `.gitignore`: `/resultados-validacion/` y `/.venv*/`.
- `storage/audit.py`: `AuditLog(database, outbox)` exige el bus compartido y verifica que tenga `AuditConsumer`.
  `AuditLog(database)` sin bus deja de existir. La composición de producción ya pasaba el bus.
- Documentación: `README.md`, `CHANGELOG.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/arquitectura.md`,
  `docs/INSTALACION_WINDOWS.md`, `docs/INTERFAZ_GRAFICA.md`, `docs/PRUEBAS_WINDOWS.md` y este documento.
- `docs/PRUEBAS_WINDOWS.md`: corregidos el nombre de la rama de clonado, la cifra de pruebas de una rama
  anterior y la afirmación de que la CI no existía.
- Pruebas: `tests/test_entry_point.py` espera la versión nueva (antes `0.1.0`); el cambio no reduce ninguna
  comprobación. `tests/test_identidad_prerelease.py` es nuevo.
- Pruebas del bus de `AuditLog`: `tests/test_auditlog_bus_compartido.py` (nuevo) y el helper
  `tests/apoyo_auditoria.py` (nuevo, `registro_de_auditoria`). Se migran las 17 construcciones de `AuditLog`
  sin bus. Dos tests de `test_auditoria_postimplementacion.py` dependían del bus privado y se reescriben con un
  único bus. En `test_outbox_fase_b.py`, dos tests registran ahora `AuditConsumer` en su bus.
- Sin migraciones. La clave `outbox_consumidores` de `platform_metadata` se crea en el primer arranque, como
  en la rama; esta preparación no cambia su formato.

## Compatibilidad

| Componente | Estado | Evidencia |
|---|---|---|
| Python 3.13 (Linux) | PASS | Suite completa y calidad, ver «Resultados» |
| Python 3.11 (Linux) | PASS con omisiones del entorno | Suite completa; las pruebas de navegador de la GUI se omiten (ver «Limitaciones») |
| Python 3.14 | BLOCKED | No hay intérprete 3.14 en el entorno de desarrollo y la red del entorno está desactivada. No se ha instalado nada |
| Windows 10 / 11 | NOT TESTED | No hay equipo Windows disponible |
| Windows PowerShell 5.1 | NOT TESTED | Análisis de scripts en Linux (estático). PowerShell no está disponible en el entorno |
| PowerShell 7 | NOT TESTED | Igual que PowerShell 5.1 |
| CMD (`natxajo.cmd`) | NOT TESTED | Igual que PowerShell 5.1 |
| Manifiesto de versión `versions/0.1.0` | PASS | `tests/test_identidad_prerelease.py` comprueba `compatible_kernel` frente a `KERNEL_VERSION` |
| Base de datos existente | Sin cambios | Sin migraciones nuevas. SHA-256 de `storage/natxajo.db` antes y después: `dcc87c19504bd0676e7f6bb75598844e301e5c9d1f8e645e5e91529bf32fe6da` |
| API de `AuditLog` | CAMBIO INCOMPATIBLE | `AuditLog(database)` sin bus lanza `TypeError`. Un bus sin `AuditConsumer` lanza `ConfigurationError`. Migración: pasar el bus compartido. En `src` solo construye `AuditLog` `kernel/composition.py`, que ya lo hace |

## Pruebas realizadas

Entorno: Linux, Python 3.13.18 (`python3`) y Python 3.11 (`/usr/bin/python3.11`). Herramientas fijadas en
`requirements-dev.lock`: pytest 9.1.1, ruff 0.16.9, mypy 2.3.1.

- `python3 -m pytest -q -p no:cacheprovider -rs` (Python 3.13).
- `PYTHONPATH=src:.:/usr/local/lib/python3.13/site-packages /usr/bin/python3.11 -B -m pytest -q -p no:cacheprovider -rs`
  (Python 3.11). Este entorno de 3.11 no tiene pytest propio; el `PYTHONPATH` usa el de 3.13. Por eso las
  pruebas de navegador de la GUI (`greenlet` compilado para 3.13) se omiten en 3.11.
- `/root/.local/bin/ruff check .` y `/root/.local/bin/ruff format --check .` (ruff 0.16.9).
- `python3 -m mypy --strict src` (mypy 2.3.1; configuración del proyecto `strict = true`).
- `node --check` sobre `core.js`, `components.js`, `pages.js`, `formularios.js` y `app.js`.
- Pruebas de forma de los scripts de Windows: `tests/test_instalacion_windows.py`, `tests/test_lanzador.py`,
  `tests/test_instalador_path.py` (las comprobaciones con PowerShell se omiten: no hay PowerShell).

## Resultados

Clasificación: PASS, FAIL, SKIPPED, BLOCKED o NOT TESTED.

| Comprobación | Entorno | Resultado | Detalle |
|---|---|---|---|
| Suite completa | Python 3.13.18, Linux | PASS | 1691 recogidas: 1685 aprobadas, 6 omitidas, 0 fallidas. Omitidas: `msvcrt` (solo Windows), PowerShell y `pwsh` no disponibles (2), lanzador sin PowerShell (1), integración de Windows sin PowerShell (2) |
| Suite completa | Python 3.11.18, Linux | PASS con omisiones del entorno | 1681 recogidas: 1675 aprobadas, 6 omitidas, 0 fallidas. Además, 10 pruebas de la GUI que dependen de `tests/test_gui_navegador.py` no se recogen: `greenlet` del entorno está compilado para 3.13. Las omisiones de Windows son las mismas que en 3.13 |
| Identidad y coherencia documental | Python 3.13.18 | PASS | `tests/test_identidad_prerelease.py`: 11 pruebas |
| Regresión del bus compartido de `AuditLog` | Python 3.13.18 y 3.11.18 | PASS | `tests/test_auditlog_bus_compartido.py`: 3 pruebas. Antes de la corrección, 2 de ellas fallaban: el defecto quedó reproducido |
| `--version` de la CLI | Python 3.13.18 | PASS | `tests/test_entry_point.py`: versión, PRE-RELEASE, STATUS y advertencia |
| Revisión de seguridad por lectura | No ejecutada | SIN HALLAZGOS CONFIRMADOS | Revisión de solo lectura de las rutas de escritura, sesiones, SQL, rutas de archivo, informes, GUI, firmas y motor HTTP. Tres puntos abiertos se comprobaron a mano. No hubo nada que reproducir. No cubre `security/grants.py`, `core/limites.py`, `pruebas/interactivo.py` ni `storage/restauracion.py` |
| Diagnóstico de eventos (coherencia GUI/terminal) | Python 3.13.18 | PASS por lectura | GUI y terminal usan el mismo `maintenance.diagnose`. Los errores de base de datos se etiquetan como persistentes y los del proceso como «en este proceso» |
| Ruff check | ruff 0.16.9 | PASS | «All checks passed!» |
| Ruff format --check | ruff 0.16.9 | PASS | 263 archivos formateados |
| Mypy estricto | mypy 2.3.1, `--strict src` | PASS | 119 archivos, sin errores |
| Sintaxis JavaScript | `node --check` | PASS | `core.js`, `components.js`, `pages.js`, `formularios.js`, `app.js` |
| Forma de los scripts de Windows | pytest | PASS con omisiones | `test_instalacion_windows.py`, `test_lanzador.py`, `test_instalador_path.py`; el análisis con PowerShell se omite |
| Análisis con PowerShell (`ParseFile`) de los scripts | — | SKIPPED | Sin PowerShell en el entorno |
| `scripts/validacion-windows.ps1` | Windows | NOT TESTED | Sin equipo Windows |
| Python 3.14 | — | BLOCKED | Sin intérprete; no se ha instalado nada (red desactivada) |
| Windows PowerShell 5.1, PowerShell 7, CMD | Windows | NOT TESTED | Sin equipo Windows |
| CI `windows.yml` | GitHub Actions | FAIL (sin jobs) | Las ejecuciones registradas terminan en `failure` en 0 s y sin jobs; no hay resultado que evaluar |
| Huella SHA-256 de `storage/natxajo.db` | Linux | PASS | Sin cambios: `dcc87c19504bd0676e7f6bb75598844e301e5c9d1f8e645e5e91529bf32fe6da` antes y después |

Nota sobre las cifras: la tabla es la ejecución final de esta preparación, después de corregir el bus de
`AuditLog`. La ejecución anterior, con las mismas pruebas salvo las 3 de regresión, dio 1682 aprobadas en 3.13 y
1672 en 3.11. La diferencia entre 3.13 y 3.11 son 10 pruebas de la GUI que no se recogen en 3.11: 5 de
`tests/test_gui_navegador.py` y 5 de los módulos que importan de él (`test_gui_campos_personalizados.py`,
`test_gui_extremo_a_extremo.py`, `test_gui_navegador_formularios.py` y `test_gui_peticion_interactiva.py`). Es la
misma causa: `greenlet`. La comparación de identificadores se hizo con `--co` en ambos intérpretes.

## Limitaciones

- **Windows no está verificado.** Ninguna prueba de esta pre-release se ha ejecutado en Windows. El script
  `scripts/validacion-windows.ps1` existe, pero no se ha ejecutado.
- **CI sin resultado válido.** `.github/workflows/windows.yml` está en el repositorio. Las ejecuciones
  registradas en GitHub el 9 de diciembre de 2026 (commits `472fc32`, `3aa823f` y el de la fusión en `main`)
  terminan en `failure` en 0 segundos y sin jobs. La causa no está determinada.
- **Python 3.14 no probado.**
- **PowerShell 5.1 y 7 no probados.** La versión remota de `scripts/validacion-windows.ps1` (`3aa823f`) no se
  ha ejecutado. Se revisó sin PowerShell: no contiene construcciones exclusivas de PowerShell 7 y el BOM
  UTF-8 está presente.
- **Alertas de SQLite en memoria.** Las alertas de errores persistentes no sobreviven al reinicio del
  proceso. Cuando el propio almacenamiento no puede escribir, no quedan en la base.
- **Pruebas de navegador de la GUI omitidas en 3.11** por el entorno descrito arriba.
- **Afirmaciones históricas sin revisar.** Las afirmaciones de las etapas 2 a 5.3 del `CHANGELOG.md` se
  tomaron de los registros de cada etapa. No se han vuelto a auditar línea a línea en esta preparación.

## Riesgos conocidos

1. **Consumidores registrados después del arranque.** La verificación de consumidores se hace al arrancar,
   antes del primer despacho. Un consumidor registrado después no entra en esa verificación. En `src` no
   hay registros posteriores al arranque; solo los hacen las pruebas.
2. **Códigos de error SQLite en Windows.** En Linux con Python 3.11 y 3.13 se han medido tres códigos:
   `database is locked` (5), base de solo lectura (8) y no se puede abrir (14). Los demás códigos que
   clasifica el outbox (6, 10, 11, 13) son las constantes de la documentación de SQLite y no se han
   medido. En Windows no se ha comprobado ninguno. El script de validación imprime los códigos
   con un sondeo, pero no los compara con valores esperados.
3. **Ejecución de la CI.** Sin una ejecución válida de `windows.yml`, no hay verificación automática en
   Windows.
4. **Historial de etapas.** Las afirmaciones históricas no se han vuelto a comprobar (ver «Limitaciones»).
5. **Revisión de seguridad por lectura.** No hay hallazgos confirmados, pero no es una auditoría externa. Quedan
   sin revisar en detalle `security/grants.py`, `core/limites.py`, `pruebas/interactivo.py` y
   `storage/restauracion.py`.
6. **Actualización de plugins desde una carpeta del servidor.** `POST /api/acciones/plugins/actualizar` acepta
   una carpeta del servidor. Exige permiso de versión, confirmación, reautenticación y verificación de firma y de
   clave del editor antes de instalar (`plugins/manager.py`). Es una capacidad administrativa, no un recorrido de
   rutas; quien tenga ese permiso puede instalar cualquier paquete que pase esas comprobaciones.

## Advertencia de no producción

**NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE**

**STATUS: NOT PRODUCTION READY**

This is a pre-release version intended for testing and evaluation. It is not recommended for production
environments.

No presente `0.2.0-pre.1` como versión estable `0.2.0`. No usarla para decisiones de seguridad sobre sistemas
reales.

## Funcionalidades pendientes

Las áreas del plan de la versión 0.2.0 no se han implementado. Estado y motivos en
`docs/IMPLEMENTATION_STATUS.md`, sección «Pre-release 0.2.0-pre.1».

- **A. Motor de automatización.** Requiere decidir cómo se ejecutan tareas sin autorización humana, con RBAC,
  evitando duplicados y con trazabilidad. Sin esas decisiones no se implementa.
- **B. Centro de analítica.** Requiere una consulta multiempresa de estadísticas sobre datos reales, con
  aislamiento verificado.
- **C. Perfiles de auditoría personalizados.** Requiere migración y validación de reglas. Sin reglas
  arbitrarias ni código ejecutable.
- **D. Centro de actualizaciones.** Requiere verificación de firmas y recuperación. Sin descargas ni
  instalaciones automáticas.
- **E. Gestión empresarial avanzada.** Requiere configuración, cuotas y espacios por empresa, todo bajo el
  `company_id` del servidor.
- **F. Ecosistema de plugins.** Catálogo remoto y ejecución aislada. Los plugins no ejecutan código, y
  habilitar terceros requiere un aislamiento real que no existe.
- **G. Seguridad avanzada.** TOTP, cifrado de la base, auditoría encadenada y alertas. Sin criptografía propia
  (ver `docs/DISENO_MFA.md`).
- **H. Informes profesionales.** PDF, plantillas, portadas y firma externa. Los formatos actuales son JSON, CSV,
  HTML y TXT.

Pendientes que ya existían: instalación y habilitación de plugins desde la terminal, restauración de copias
desde la terminal, y validación en Windows.

## Criterios pendientes para una futura versión estable

1. Validación en Windows con resultados registrados: Windows PowerShell 5.1, PowerShell 7 y CMD, con Python
   3.11 y 3.13.
2. Una ejecución válida de `windows.yml` en GitHub Actions.
3. Python 3.14 probado con la suite completa.
4. Auditoría línea a línea de las afirmaciones de las etapas 2 a 5.3.
5. Decisión explícita sobre las áreas A a H: implementarlas con pruebas o excluirlas de la línea estable.
6. Revisión independiente de los controles de autenticación y de la auditoría.
7. Autorización explícita para publicar la release y la etiqueta.

## Publicación

- Commit local con los cambios de esta preparación, sobre la rama `instalacion-windows-powershell`.
- No se ha publicado release, no se ha creado ni subido ninguna etiqueta, no se ha fusionado con `main` y
  no se ha hecho ningún `push --force`.
