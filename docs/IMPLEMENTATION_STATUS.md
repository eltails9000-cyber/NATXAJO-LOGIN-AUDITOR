# Estado de implementación

Este documento sustituye a `docs/roadmap.md`. Describe lo que existe en el código, no lo que
aparece en el documento maestro.

## Etapa de especificación y fase del repositorio

- **Etapa de especificación:** 3 (kernel: composición sin acoplamiento), en la rama
  `etapa-3-kernel-composicion`, con los ocho criterios de aceptación cumplidos (ver la sección de
  la etapa 3). No fusionada en `main`. La etapa 2 aplicó las tres decisiones aprobadas: modelo
  multiempresa con `company_id` fijado por el servidor, instalador del primer administrador con
  código de un solo uso, y bus de eventos integrado con la auditoría. La etapa 1 (auditoría) está
  en `docs/CLAUDE_ARCHITECTURE_AUDIT.md`. La etapa 4 (auditoría, informes y mantenimiento) está en la rama `etapa-4-auditoria-informes-mantenimiento`, con su matriz en `docs/MATRIZ_ETAPA_4.md`. La etapa 5 (motor de pruebas HTTP y formularios) está en la rama `etapa-5-motor-http`, sin fusionar, con su guía en `docs/PRUEBAS_HTTP.md`. La otra especificación titulada etapa 5 (`771fc6bf`) no se ha aplicado. Las etapas 6 a 16 no se han iniciado en esta rama.
- **Fase del repositorio:** 7 (seguridad y RBAC), en estado parcial. La etapa 2 se integra en esta
  fase. Las fases 3 a 6 no cambian de estado en esta etapa.

## Estados

- **VERIFICADO**: implementado y cubierto por pruebas automatizadas que pasan.
- **IMPLEMENTADO**: el código existe, pero no todas sus partes tienen pruebas o no se ha probado en
  el entorno objetivo (por ejemplo, Windows).
- **PARCIAL**: una parte está implementada y verificada; el resto de la fase figura en
  "pendiente".
- **PENDIENTE**: no existe en el código. No se declara como disponible.

## Pre-release 0.2.0-pre.1: estado de las funcionalidades

**NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE · STATUS: NOT PRODUCTION READY.** Esta tabla recoge lo
que cambia en la pre-release. Las fases de más abajo describen el código en general. Un estado
VERIFICADO significa pruebas automatizadas que pasan en Linux con Python 3.13 y 3.11. Nada de la
tabla está verificado en Windows: eso se indica en cada fila donde corresponde.

| Elemento | Estado | Evidencia | Notas |
|---|---|---|---|
| Identidad de pre-release: versión, CLI, terminal, GUI y documentos | VERIFICADO | `tests/test_identidad_prerelease.py`, `tests/test_entry_point.py` | Línea de núcleo `0.1.0` separada de la versión del producto (D13). |
| Bus de eventos: aplazamiento ante bloqueo transitorio, errores persistentes, reanudación y verificación de consumidores | VERIFICADO | `tests/test_outbox_contencion.py`, `tests/test_outbox_fase_b.py`, `tests/test_outbox_concurrencia.py` | Concurrencia repetida 30 veces en la fase de endurecimiento (Linux). Códigos de error SQLite de Windows: no comprobados. |
| Diagnóstico `eventos` con alertas | VERIFICADO | pruebas de diagnóstico en `tests/test_outbox_fase_b.py` | Las alertas de errores persistentes viven solo en memoria del proceso. |
| Script de validación `scripts/validacion-windows.ps1` | IMPLEMENTADO | `tests/test_instalacion_windows.py` (forma y codificación del script) | No se ha ejecutado en Windows. El análisis con PowerShell no está disponible aquí. |
| Instalación nativa de Windows y lanzadores | IMPLEMENTADO | `tests/test_instalacion_windows.py`, `tests/test_lanzador.py` (estáticas) | Sin ejecutar en Windows. Ver `docs/PRUEBAS_WINDOWS.md`, sección 11. |
| CI `.github/workflows/windows.yml` | IMPLEMENTADO | El archivo existe y es YAML válido | Sin resultado válido: las ejecuciones registradas terminan en `failure` en 0 s y sin jobs. Causa corregida: expresión no admitida en `shell` de los pasos. Pendiente de una ejecución válida. |
| A. Motor de automatización | PENDIENTE | Ninguna | Requiere decisiones de ejecución sin autorización, RBAC y trazabilidad aún no diseñados. Fase 8 de este documento. |
| B. Centro de analítica | PENDIENTE | Ninguna | Requiere una consulta multiempresa de estadísticas sobre evaluaciones existentes. Fase 11. |
| C. Perfiles de auditoría personalizados | PENDIENTE | Ninguna | Hoy solo existen los perfiles fijos `completo` y `critico`. Requiere migración y validación de reglas. |
| D. Centro de actualizaciones | PENDIENTE | Ninguna | Hoy solo hay carga manual de versiones (fase 4, parcial). Descargas e instalaciones automáticas no se implementarán sin verificación de firmas y recuperación. |
| E. Gestión empresarial avanzada | PENDIENTE | Ninguna | Hoy hay `company_id` y ámbito por cuenta. Faltan configuración, cuotas y espacios de trabajo por empresa. |
| F. Ecosistema de plugins: catálogo remoto, ejecución aislada | PENDIENTE | Ninguna | Los plugins no ejecutan código. Ejecutar terceros exige un aislamiento real, que no existe. |
| G. Seguridad avanzada: TOTP, cifrado, auditoría encadenada | PENDIENTE | Ninguna | Fase 7 indica cifrado de la base e integridad de la auditoría como pendientes. El diseño de MFA está en `docs/DISENO_MFA.md`. |
| H. Informes profesionales: PDF, plantillas, firma externa | PENDIENTE | Ninguna | Los formatos actuales son JSON, CSV, HTML y TXT. |

## Resumen por fase

| Fase | Contenido | Estado |
|---|---|---|
| 1 | Inspección, diagnóstico, arquitectura y documentación | VERIFICADO (documentación en `docs/`) |
| 2 | Núcleo, ciclo de vida, contenedor de servicios, bus de eventos. Composición y accesos tipados en la etapa 3 | VERIFICADO |
| 3 | Configuración, almacenamiento, migraciones, copias | PARCIAL |
| 4 | Gestor de versiones y cargador manual | PARCIAL |
| 5 | Sistema de módulos y dependencias | VERIFICADO (los módulos no ejecutan código) |
| 6 | Plugins: firma, integridad, editores, catálogo, revisión y ciclo de vida | PARCIAL |
| 7 | Seguridad, RBAC, sesiones, guardián, multiempresa, instalador y bus de eventos (etapa 2) | PARCIAL |
| 8 | Motor de automatización | PENDIENTE |
| 9 | Motor de auditoría defensiva: evaluación sin conexión (etapa 4). Pruebas HTTP, de formularios, de cabeceras, TLS (con autoridad propia opcional), de tiempos y editor de formularios contra objetivos registrados (etapas 5 y 5.1). Política de destinos con excepciones autorizadas. Validación en Windows pendiente | PARCIAL |
| 10 | Aplicación de escritorio y terminal avanzada | PENDIENTE |
| 11 | Diagnósticos, informes y analítica: informes JSON, CSV, HTML y TXT con verificación (etapa 4). Analítica pendiente | PARCIAL |
| 12 | Mantenimiento, actualizaciones y recuperación: diagnóstico, limpieza de temporales y comprobación de migraciones (etapa 4). Restauración desde la terminal (opción 35) implementada; actualizaciones pendientes | PARCIAL |
| 13 | Pruebas integrales y distribución | PENDIENTE |

Pruebas automatizadas de la etapa 3: 325 casos. Rama de la etapa 4: 498 recogidas, 497 aprobadas, 0 fallidas y 1 omitida (lanzador sin PowerShell), de ellas 173 nuevas (`docs/MATRIZ_ETAPA_4.md`). Desglose de la etapa 3: 279 de las etapas 1 y 2 y de la auditoría posterior
(214 de la etapa 1, de las que 4 cambiaron de procedimiento o de expectativa; 48 de la etapa 2;
17 de la auditoría posterior, en `tests/test_auditoria_postimplementacion.py`); 18 de editores de
confianza (P-05); 5 de dependencias (P-17); 7 de caracterización del kernel; 16 de arquitectura.
Ruff y mypy en modo estricto sin errores. Verificadas en Linux con Python 3.13.18 y 3.11.18.
Windows no está verificado (ver `docs/PRUEBAS_WINDOWS.md`).

## Fase 3: configuración y almacenamiento (PARCIAL)

- **Verificado:** configuración con esquema estricto, historial y restauración solo con
  autorización; base SQLite con migraciones transaccionales; auditoría; copias con SHA-256.
- **Pendiente:** perfiles predefinidos y personalizados, herencia y overrides, importación y
  exportación, comparación, copias incrementales, cifrado y control de acceso sobre la base de
  datos.
- **Diagnóstico:** el servicio de configuración no está conectado a la terminal, y varias claves del
  esquema (`logging.*`, `auditing.enabled`, `general.theme`, `general.locale`, `general.level`) no
  las usa ningún componente.

## Fase 4: versiones (PARCIAL)

- **Verificado:** canales, manifiestos validados, registro desde `versions/`, compatibilidad con el
  núcleo, carga manual, cambio, reversión e historial.
- **Pendiente:** ramas, etiquetas, snapshots, canales personalizados, comparación detallada,
  clonación, exportación, archivado, editor avanzado y asistente de creación.

## Fase 5: módulos (VERIFICADO)

- **Verificado:** manifiestos `modules/<id>/module.json` con permisos de catálogo, descubrimiento
  que aísla los módulos rotos, dependencias con detección de ausencias y ciclos, habilitación que
  activa antes las dependencias, deshabilitación protegida, estado persistente auditado y
  diagnóstico.
- **Pendiente:** ejecución de módulos (sin fase asignada), aplicación de los permisos declarados a
  la ejecución de módulos (depende de que exista ejecución), actualización y desinstalación.

## Fase 6: plugins (PARCIAL)

### Verificado

- **Criptografía:** Ed25519 en Python puro (`core/ed25519.py`), sin dependencias externas. Se
  comprueba con el vector de prueba 1 del RFC 8032, con firmas idénticas a las de la biblioteca
  `cryptography` en 40 casos, y con una firma generada por OpenSSL. Limitación documentada: no es
  de tiempo constante. Sirve para verificar datos públicos, no para firmar secretos.
- **Paquete:** carpeta con `plugin.json`, `integrity.json` (SHA-256 de cada archivo) y
  `signature.json` (firma Ed25519 de `integrity.json`). Como `integrity.json` incluye el hash de
  `plugin.json`, la firma protege también el manifiesto. Se rechazan enlaces simbólicos, archivos
  no declarados, archivos ausentes y archivos alterados.
- **Verificación antes de aceptar:** firma, editor registrado y no revocado, integridad,
  manifiesto, versión de API soportada y compatibilidad con el núcleo.
- **Editores de confianza:** clave pública Ed25519, nivel de confianza (`official`, `verified`,
  `third_party`, `revoked`).
- **Catálogo local:** `index.json` con el hash de cada paquete. Se comprueba que el índice
  coincide con el paquete y que la entrada corresponde a la versión pedida.
- **Revisión:** inventario de archivos (los ejecutables se señalan) y registro de decisiones con
  historial. Un plugin de editor `third_party` solo se habilita con una revisión aprobada.
- **Ciclo de vida:** instalar (deshabilitado), habilitar (habilita antes sus dependencias y
  vuelve a verificar la copia almacenada), deshabilitar (bloqueado si otro habilitado lo
  requiere), desinstalar (bloqueado si está habilitado o si otro instalado lo requiere).
- **Revocación:** revocar un editor deshabilita sus plugins y los que dependen de ellos,
  transitivamente. Un editor revocado no vuelve a estar activo, ni siquiera con SQL (migración 9).
- **Confianza protegida (P-05):** alta, revocación y revisión solo con la cuenta de la plataforma,
  con permiso crítico, confirmación y reautenticación. Pruebas en
  `tests/test_editores_confianza.py`.
- **Auditoría:** instalaciones, rechazos, habilitaciones, deshabilitaciones, desinstalaciones,
  revisiones y revocaciones quedan en `audit_events`.
- **Persistencia:** el estado sobrevive a un reinicio del núcleo.

### Pendiente

- **Ejecución de plugins.** No se ejecutan. Habilitar solo registra el estado. Hace falta un
  mecanismo de procesos aislados que aún no existe.
- **Repositorios remotos.** Solo hay catálogo local. No se implementa HTTPS.
- **Actualización de versiones.** Un plugin tiene una única versión instalada. Para cambiarla hay
  que desinstalarla primero.
- **Terminal.** No hay opciones de menú para plugins. Se gestionan desde la API del núcleo
  (`kernel.plugins`). El control de acceso de la fase 7 ya existe, así que las opciones pueden
  añadirse protegidas por permiso.
- **Revisión automática.** El inventario clasifica por extensión. No detecta código malicioso ni
  sustituye la revisión humana.

## Fase 7: seguridad y RBAC (PARCIAL)

### Verificado

- **Cuentas y contraseñas:** PBKDF2-HMAC-SHA256 con sal de 16 bytes, política de contraseñas,
  bloqueo tras 5 fallos durante 15 minutos. El mensaje de error es idéntico para usuario inexistente,
  contraseña incorrecta y cuenta bloqueada (corregido en la etapa 1).
- **Sesiones:** ficha de 256 bits guardada como hash, caducidad por inactividad (15 minutos) y
  absoluta (8 horas), límite de 3 sesiones por cuenta, cierre y reautenticación.
- **Roles:** builtin `administrador`, `operador` y `auditor`; separación de funciones entre
  `operador` y `auditor`; herencia de hasta 5 niveles; un rol nuevo no puede conceder más de lo que
  posee quien lo crea.
- **Último administrador:** no puede deshabilitarse ni perder el rol de administrador.
- **Permisos temporales:** solicitud de 1 a 240 minutos, aprobación por otra cuenta que posea el
  permiso concedido, sin autoaprobación, rechazo, revocación y caducidad.
- **Guardián de operaciones:** comprueba sesión, permiso, confirmación y reautenticación reciente
  para las operaciones críticas; registra denegaciones y ejecuciones en la auditoría.
- **Terminal:** instalación del primer administrador con código, inicio de sesión con tres intentos,
  caducidad que vuelve a la pantalla de inicio, menú filtrado por permisos y por empresa,
  confirmación y reautenticación para las opciones críticas. Opciones 14 a 19: crear cuenta,
  solicitar permiso temporal, aprobar o rechazar permiso temporal, reautenticar, crear empresa y
  listar empresas.
- **Migración 5:** tablas `accounts`, `roles`, `role_grants`, `role_parents`, `account_roles`,
  `permission_grants` y `sessions`. Migraciones 6 a 8: empresas, instalación y bus de eventos (ver
  la etapa 2 más abajo).
- **Pruebas:** 39 casos en `tests/test_security.py`, más las pruebas de terminal.

### Etapa 2 de la especificación (VERIFICADO)

- **Multiempresa.** Tabla `companies` con la empresa reservada `plataforma`. Cada cuenta tiene
  `company_id`, fijado al crearla. Un disparador impide cambiarlo y no permite borrar empresas con
  cuentas ni la plataforma. El actor de cada operación sale de la cuenta en la base de datos, nunca
  de la entrada del usuario. Una cuenta de empresa solo actúa sobre su empresa; la plataforma actúa
  sobre todas.
- **Ámbito en el guardián y en el almacén.** `OperationGuard` comprueba el ámbito antes de pedir
  confirmación. Las solicitudes de permisos temporales, sus aprobaciones, rechazos y revocaciones
  comprueban el ámbito de la cuenta afectada. En la terminal, una cuenta inexistente y una ajena dan
  el mismo mensaje fuera de la plataforma. La API sigue distinguiendo los dos casos.
- **Permisos administrativos.** Crear empresas exige `seguridad:nucleo:empresa:administrar`, es
  crítico y solo lo ejecuta la plataforma. Una cuenta de empresa crea cuentas solo en su empresa.
- **Instalador.** Código de 128 bits, guardado solo como hash PBKDF2, válido 30 minutos y con cinco
  intentos fallidos como máximo. Un solo uso. Al completarse, la instalación queda cerrada por un
  disparador. Mientras no se completa, no se pueden crear cuentas.
- **Bus de eventos.** Catálogo cerrado de 43 tipos (35 en la etapa 3 y ocho nuevos en la etapa 4), cada uno con sus claves obligatorias y
  opcionales. Outbox transaccional: el evento se guarda en la misma transacción que el cambio y se
  entrega tras confirmarla. Consumidores idempotentes con registro de entregas, reintentos, cola de
  fallidos y reenvío al arrancar. La auditoría es un consumidor más.
- **Categorías.** `operativo` (cambios de la plataforma) y `seguridad` (cuentas, sesiones, permisos,
  operaciones e instalación). La auditoría se puede filtrar por categoría y por empresa.
- **Migraciones 6 a 8.** Reversibles. Copia previa de la base antes de migrar una base existente.
  Plan y resultados en `docs/MIGRACION_ETAPA_2.md`.
- **Verificación.** Pruebas de aislamiento, instalación, permisos administrativos, bus de eventos y
  migraciones (48 casos). Además, seis fallos introducidos a propósito en una copia de trabajo; cinco
  los detectaron las pruebas de inmediato y el sexto, la falta de registro de entregas, llevó a
  añadir una prueba que ahora lo detecta.

### Pendiente

- **Gestión desde la terminal.** Revocar permisos, deshabilitar cuentas, cambiar roles y cambiar
  contraseñas solo están en la API (`kernel.security`).
- **Recuperación de acceso.** La recuperación de contraseñas necesita otro administrador
  (`docs/RECUPERACION_CONTRASENA.md`) o una clave de recuperación generada antes (`docs/CLAVE_RECUPERACION.md`). No hay borrado de cuentas ni desbloqueo manual.
- **Integridad de la auditoría.** Los eventos no están encadenados ni firmados.
- **Cifrado.** La base de datos y las copias están en texto plano; solo las contraseñas van como
  hash.
- **Aplicación de permisos a módulos y plugins.** Los permisos que declaran se validan en el formato
  `subsistema:modulo:recurso:accion`, pero no se aplican porque no existe ejecución de módulos ni
  plugins.
- **Multiempresa (parcial).** Las empresas existen, pero no hay aplicaciones ni entornos. Las
  operaciones de instalación (versiones, módulos, plugins, copias) son de la plataforma. Quedan
  pendientes la desactivación de empresas y los roles propios de cada empresa.
- **Terminal de eventos fallidos.** La cola de eventos fallidos se consulta por API, pero la terminal
  no la muestra ni la reencola.

Detalle de límites y de qué protege cada control: `docs/seguridad.md`.

## Etapa 3: kernel, composición sin acoplamiento (CRITERIOS CUMPLIDOS EN LA RAMA)

Rama `etapa-3-kernel-composicion`, desde la etapa 2. Orden del trabajo: P-05, después P-17 y
después el desacoplamiento del kernel, en commits separados.

| Fase | Commits | Contenido |
|---|---|---|
| A (P-05) | `ed7e41c`, `00da963` | Editores de confianza protegidos en el servicio y en la base |
| B (auditoría) | `00da963` | `AUDITORIA_ETAPA_2.md`, `seguridad.md` e `IMPLEMENTATION_STATUS.md` |
| C (P-17) | `bb1d97f` | Rangos probados, bloqueo reproducible y documentación de versiones |
| D (kernel) | `8e3154c`, `c71940e`, `da82f4b` | Caracterización, factoría y retirada del bus del kernel |
| E (reglas) | `3f42ff2`, `257ab62`, `50e7b69` | Dependencias corregidas, pruebas AST y documentación |

Criterios de aceptación (sección 13 de `docs/CLAUDE_ARCHITECTURE_AUDIT.md`):

| Criterio | Evidencia | Estado |
|---|---|---|
| `kernel.start` no importa subsistemas concretos | `kernel.py` no los importa en tiempo de ejecución. `compose` está en `kernel/composition.py`. Prueba `test_only_the_composition_module_imports_subsystems_at_runtime` | CUMPLIDO |
| Orden de arranque y cierre protegido por pruebas | `tests/test_kernel_characterization.py`, 7 casos. Mutaciones: copia siempre (2 fallos), parada sin registro (1), despacho tardío (1) y despacho eliminado en la composición (1) | CUMPLIDO |
| Accesores tipados sin `cast` | `ServiceKey[T]` con `put` y `fetch`, que comprueban la clase. Prueba `test_the_kernel_does_not_use_cast` | CUMPLIDO |
| Sin bus de eventos redundante en el kernel | `kernel/event_bus.py` eliminado. Prueba `test_the_kernel_has_no_second_event_bus`. `core/events.py` y el outbox se conservan | CUMPLIDO |
| Reglas de dependencia documentadas y verificadas | Tabla en `docs/arquitectura.md`, comparada con las reglas por una prueba. 16 pruebas AST. Mutaciones detectadas | CUMPLIDO. Alcance: importaciones, ciclos, ejecución dinámica y hashlib |
| `ServiceContainer` conserva compatibilidad | `register`, `get`, `has`, `names` y `clear` por nombre sin cambios. Los `SERVICE_*` siguen importables desde `kernel.kernel` | CUMPLIDO |
| No se rompe el aislamiento multiempresa | Las pruebas de empresas, de editores de confianza y de auditoría posterior pasan sin cambios de aserción | CUMPLIDO (suite existente) |
| P-01 documentado y plugins externos bloqueados | P-01 sigue abierto en `docs/AUDITORIA_ETAPA_2.md` (sección 5) y en `docs/seguridad.md`. No hay ejecución de plugins | CUMPLIDO. Riesgo abierto |

Riesgos abiertos:

- P-01: la API interna del núcleo no pide token. `TrustStore._insert`, `TrustStore._revoke` y
  `ReviewLog.record` siguen accesibles dentro del proceso.
- Windows no está verificado (`docs/PRUEBAS_WINDOWS.md`).
- El bloqueo `requirements-dev.lock` no tiene hashes. Su instalación desde el índice no se ha
  verificado, porque el entorno no tiene red.
- `Database.snapshot` no genera manifiesto de copia (previsto en la etapa 9).
- La auditoría no tiene integridad criptográfica.
- `operation.executed` se registra fuera de la transacción de la operación (limitación previa).
- `kernel.py` nombra subsistemas en anotaciones de tipo, bajo `TYPE_CHECKING`. No los importa en
  tiempo de ejecución.
- Las pruebas AST no cubren la forma de los datos que pasan entre paquetes ni la duplicación de
  lógica (grafos, permisos).

Verificación final: 325 pruebas en Python 3.13.18 y 3.11.18 (Linux), ruff check, ruff format
--check y mypy estricto (61 archivos). Instalación no editable del paquete en 3.11, sin
dependencias.

## Etapa 4: auditoría, informes y mantenimiento (CRITERIOS CUMPLIDOS EN LINUX; WINDOWS NO VERIFICADO)

Rama `etapa-4-auditoria-informes-mantenimiento`, desde `etapa-3-kernel-composicion` (`6e3c26d`). No
fusionada en `main`. Funcionalidades, archivos y pruebas: `docs/MATRIZ_ETAPA_4.md`.

| Fase | Commit | Contenido |
|---|---|---|
| 1 | `12a084a` | Migración 10, eventos, permisos y tablas protegidas |
| 2 | `13a22b1` | Motor de auditoría, informes y mantenimiento, con cableado en el núcleo |
| 3 | `469b4a0` | Pruebas de motor, servicio, informes, mantenimiento, migraciones y aislamiento |
| 4 | `e8a47a4` | Terminal: opciones 20 a 28 |
| 5 | `cd546a3` | Lanzador de Windows |
| 6 | último commit de la rama | Documentación y matriz |
| 7 | último commit de la rama | Plugins: cuarentena, actualización y reversión (migración 11); terminal 29 a 33; `docs/PLUGINS_CICLO.md` |

Verificado en Linux:

- **Motor de auditoría.** 17 reglas configurables dentro de límites fijos, perfiles `completo` y
  `critico`, evaluación sin conexión de una configuración declarada, huella canónica, validación de
  resultados y evaluaciones inmutables. Detalle en `docs/AUDITORIA_MOTOR.md`.
- **Informes.** JSON, CSV, HTML y TXT. Exportación atómica registrada en la misma transacción,
  verificación de cinco estados y evento de fallo con motivo recortado. Detalle en `docs/INFORMES.md`.
- **Mantenimiento.** Diagnóstico de ocho comprobaciones y limpieza de temporales crítica, con plan
  previo, confirmación y reautenticación. Detalle en `docs/MANTENIMIENTO.md`.
- **Migración 10.** Desde base nueva, desde la versión 9 con datos, reversión sin perder datos
  anteriores, interrupción sin tablas parciales y comprobación de la versión de SQLite antes de
  revertir migraciones que usan `DROP COLUMN`.
- **Terminal.** Opciones 20 a 33. Las operaciones con guardián no se envuelven dos veces.
- **Plugins (fase 6).** Cuarentena por versión que bloquea la habilitación, actualización a una versión
  nueva del mismo editor con una versión anterior conservada, y reversión que intercambia ambas
  versiones. Migración 11, reversible. Pruebas en `tests/test_plugins_ciclo.py`,
  `tests/test_terminal_plugins.py` y `tests/test_migracion_11.py`. Detalle en `docs/PLUGINS_CICLO.md`.
  No se ejecuta ningún plugin.
- **Lanzador.** Revisado y reescrito. Solo hay pruebas estáticas: no se ha ejecutado en Windows.

Cambios deliberados en pruebas existentes: `tests/test_storage.py`, `tests/test_migrations_stage2.py`
y `tests/test_kernel_characterization.py` esperan ahora la migración 10 y los tres servicios nuevos.
Son cambios de expectativa, no ocultaciones.

Corrección de documentación: esta sección decía 34 eventos. El catálogo de la etapa 3 tenía 35 tipos,
y la etapa 4 añade ocho (cuatro de auditoría, informes y mantenimiento, y cuatro de plugins): 43 en total.

Pendiente:

- Pruebas de TLS y de cabeceras HTTP: implementadas en la etapa 5.1 (ver su sección), sin validar en Windows.
- Plugins: instalación y habilitación desde la terminal no existen. No hay ejecución de plugins.
- Restauración de copias desde la terminal: implementada (opción 35) y probada en Linux. Pendiente
  de comprobar en Windows (`docs/PRUEBAS_WINDOWS.md`, 5.6 y 5.7).
- Verificación criptográfica de la autorización escrita y firma de informes. No hay PDF.
- Interfaz de escritorio (fase 10).
- Windows: el lanzador no se ha ejecutado y la terminal no se ha probado en Windows.

Riesgos abiertos:

- La migración 10 se ha probado con bases construidas con las migraciones, no con una instalación real
  de producción.
- La huella de la configuración demuestra que el contenido no cambió; no demuestra quién lo escribió.
- P-01 sigue abierto: la API interna del núcleo no pide token.

Verificación final de la rama: 498 pruebas recogidas; 497 aprobadas, 0 fallidas y 1 omitida
(`tests/test_lanzador.py`, análisis sintáctico con PowerShell, no disponible). `ruff check .` sin
errores; `ruff format --check .` sin cambios pendientes (131 archivos); `mypy --strict src` sin errores
(79 archivos).

## Etapa 5 y 5.1: motor de pruebas HTTP, formularios y cierre (CÓDIGO EN LINUX; WINDOWS NO VERIFICADO)

Rama `etapa-5-1-cierre`, desde `main` (`86a4252`, que incluye la PR #9). Uso, configuración y límites: `docs/PRUEBAS_HTTP.md`.
Controles de seguridad: `docs/seguridad.md`, sección de la etapa 5.

Verificado en Linux:

- **Motor.** Suites de formulario, credenciales, cuentas sintéticas, MFA, cookies, límite de frecuencia, CSRF,
  consistencia de respuestas, cabeceras de seguridad, TLS y tiempos. Resultados PASS, FAIL, BLOCKED, ERROR y SKIPPED.
- **TLS con autoridad propia.** `config/pruebas/autoridades.json` asocia un origen `https` con un PEM. Sin el archivo,
  el almacén del sistema. Configuración inválida: la ejecución no empieza.
- **Política de destinos.** Solo bucle local y privadas sin excepción. Las públicas requieren excepción con motivo,
  registrada una vez (migración 17, inmutable). La política se aplica al registrar, antes de cada ejecución y en cada petición.
- **Fiabilidad.** Cada resultado se guarda al producirse. Recuperación de ejecuciones interrumpidas con confirmación
  y arrendamiento de 10 min. DNS fijado al inicio y comprobado antes de cada petición. Exportación atómica con SHA-256.
- **Interfaces.** CLI `natxajo` (26 comandos y las excepciones de destino), submenú de pruebas HTTP en la terminal y página
  «Pruebas HTTP» en la GUI, con trabajos en segundo plano y editor de formularios. Pruebas de equivalencia de CLI, terminal y GUI.
- **Editor de formularios (GUI).** Crear y editar, validar con el parser del motor, vista previa sin envío, guardado con
  copia previa, escritura atómica y comprobación de cambios concurrentes. Acción crítica. Verificado también en Chromium.
- **Windows (preparado, no ejecutado).** `natxajo.cmd` y `natxajo.ps1` delegan en `launcher.ps1`. El instalador gestiona el PATH
  del usuario sin duplicados y conserva los datos. CI en `.github/workflows/windows.yml` con `windows-latest` y
  PowerShell 5.1, PowerShell 7 y CMD.

Pendiente (detalle en `docs/PRUEBAS_HTTP.md`): validación en Windows (CI y PATH), Windows Terminal y la terminal de VS Code,
excepciones en la terminal y la GUI, progreso por sondeo en la GUI, MFA de prueba sin TOTP, ámbito por empresa, y la
especificación `771fc6bf` no aplicada.

## Auditoría posterior a la etapa 2

`docs/AUDITORIA_ETAPA_2.md` revisa el commit `9a371c7`. Corregidos siete defectos con pruebas de
regresión: el guardián sin empresa (A-01), el contador de fallos y el bloqueo bajo concurrencia
(A-02, A-03), la doble resolución de permisos temporales (A-04), el límite de sesiones (A-05), la
doble entrega del bus (A-06) y los permisos de los consumidores (A-07). Abierto: P-01, la API
interna del núcleo sin token. Riesgo aceptado hasta la etapa 8, y condición para ejecutar módulos o
plugins. Windows no está verificado.

Etapa 3, fase A: P-05 (editores de confianza sin control) estaba fuera de la auditoría anterior. Se
corrige con la puerta de operaciones, transacciones, auditoría y la migración 9. Ver
`docs/AUDITORIA_ETAPA_2.md`, sección 3.1.

## Auditoría de arquitectura (etapa 1)

`docs/CLAUDE_ARCHITECTURE_AUDIT.md` evalúa el commit `16cbcf9` y propone el plan por etapas.
Hallazgos prioritarios:

- **P0:** la autorización solo se aplica en la terminal. Los servicios (`kernel.security`,
  `kernel.plugins`, `kernel.modules`, `kernel.versions`) no comprueban permisos.
- **P0:** el registro de editores de confianza no exige permiso ni queda en la auditoría.
- **P1:** los cambios de estado de cuentas y sesiones no van en la misma transacción que su
  auditoría.
- **P1:** la base de datos no tiene copia de seguridad desde la aplicación.
- **Corregido:** durante un bloqueo, la respuesta revelaba que la cuenta existía.
- **Corregido en la etapa 2:** P-04, el primer administrador se creaba sin código; ahora lo crea el
  instalador. Los cambios de estado, contraseña y roles de cuentas, y las reautenticaciones y
  caducidades de sesión, se escriben y auditan en una transacción.
- **Abierto:** P-01, la API del kernel sin token sigue siendo de confianza. Previsto para la etapa 8.

## Otros pendientes

- Carpetas `powershell/` y `scripts/`: no se crean vacías. Se añadirán con su contenido.
- `launcher.ps1` no se ha probado en Windows. No hay PowerShell en el entorno de desarrollo.
- Instalación con el bloqueo (`requirements-dev.lock`) desde el índice: no verificada, porque el
  entorno no tiene red. La instalación del proyecto sin dependencias sí está verificada en Python
  3.11. Ver `docs/DEPENDENCIAS.md`.

## Cómo añadir una fase

1. Escribir las pruebas primero, en `tests/`.
2. Implementar solo lo necesario para que pasen.
3. Actualizar esta tabla, `CHANGELOG.md` y la documentación afectada.
4. No marcar nada como VERIFICADO si sus pruebas no pasan.
