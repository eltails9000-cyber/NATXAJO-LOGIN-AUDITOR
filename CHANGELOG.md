# CHANGELOG

## [Sin publicar]

### Added

- Clave de recuperación para el administrador único: se genera con la sesión abierta, se guarda fuera de la base y
  sirve una vez, desde la terminal (opción 38) o la CLI (`recuperacion clave`). Añade la migración 22. Ver
  `docs/CLAVE_RECUPERACION.md`.
- Recuperación de contraseña con un código de un solo uso que autoriza un administrador, en la GUI, la terminal
  y la CLI (`recuperacion`). Añade la migración 21. Ver `docs/RECUPERACION_CONTRASENA.md`.
- Pruebas HTTP: descubrimiento de formularios desde una URL de un objetivo registrado (`forms discover`
  en la CLI y panel en la GUI). Una única petición GET; describe método, destino, campos, cabeceras,
  cookies y desafíos. No muestra ni guarda valores de campos ni de cookies.
- Pruebas HTTP: detección de desafíos humanos (reCAPTCHA, hCaptcha, Turnstile y campos captcha). La prueba
  queda `BLOCKED`, la ejecución deja de enviar y no se intenta resolver el desafío. Un script de reCAPTCHA
  v3 o un enlace a la política de un proveedor no cuentan como desafío.
- Pruebas HTTP: el registro de un objetivo exige la autorización de su propietario (`--autorizacion` en la
  CLI, campo en la GUI y pregunta en la terminal). Queda en el evento `pruebas.objetivo_registrado`.

### Changed

- Pruebas HTTP: el rechazo de un objetivo sin registrar dice qué origen falta, con su puerto, y dónde se registra.
- GUI: contraste suficiente del texto secundario en los dos temas, y de los botones del menú lateral y de las acciones
  de riesgo en el tema claro.
- GUI: «Pruebas HTTP» tiene icono en el menú y los iconos de las tarjetas ya no tapan su título.
- GUI: sin formularios guardados, «Validar» y «Abrir editor» quedan desactivados; una dirección vacía se avisa sin
  pedir confirmación.
- Reversión de migraciones: se niega si borraría empresas, la cola de eventos o la trazabilidad de auditoría,
  salvo con `discard_data=True`.
- GUI: cada ruta declara los campos que admite y rechaza con 422 cualquier otro.
- `uninstall.ps1` no borra nada si encuentra uniones o enlaces simbólicos.
- Pruebas HTTP: en Windows, el plazo total también corta a tiempo un handshake TLS sin respuesta, y el informe TLS
  lo describe siempre como tiempo máximo agotado.
- Base de datos ocupada: si otra escritura la retiene demasiado, la operación termina con un mensaje claro en lugar
  de un error interno de SQLite. No se cambia nada y puede repetirse.
- CLI de pruebas HTTP: una ejecución detenida por verificación humana sale con código `4` (antes `0`), y
  `requests inspect` hace lo mismo con esa ejecución guardada. Los casos no evaluados no cuentan como éxito.

- Pruebas HTTP: la auditoría del descubrimiento y de la petición interactiva ya no registra la ruta, que puede
  llevar un token. Un valor de texto con forma de secreto (`token=…`, `?clave=…`, `Bearer …`) se rechaza al
  auditar, sin repetirlo en el mensaje de error.

- Registro de consumidores del outbox sellado. `EventOutbox` se sella al verificar el arranque y en el
  primer despacho. Un consumidor registrado después lanza `ConfigurationError`; antes se registraba en
  silencio y no recibía los eventos ya entregados. Corresponde al riesgo 1 de la pre-release 0.2.0-pre.1.
- `Kernel` y `compose` aceptan `consumidores`, que se registran antes de verificar el arranque. El
  arranque normal no pasa ninguno.
- Permisos temporales vencidos. Un permiso activo cuyo plazo ha pasado se muestra como `expired` en
  `get` y `list_grants`. `estado_almacenado` conserva lo que hay en la base. Leer no escribe: no hay
  migraciones ni cambios silenciosos de registros. Revocar un permiso vencido se rechaza.

- Extra opcional `pruebas-gui` en `pyproject.toml`, con Playwright 1.63.0 fijado en
  `requirements-dev.lock`, junto con `greenlet` y `pyee`. No es una dependencia de ejecución ni forma
  parte de `dev`. Sin Playwright, las pruebas del navegador se omiten durante la recogida. Ver
  `docs/DEPENDENCIAS.md`.

### Security

- Aprobar y revocar permisos temporales mediante `SecurityService.approve_grant` y `revoke_grant` exigen
  confirmación y reautenticación reciente, con la comprobación de ámbito por empresa. Revocar no tenía
  ninguna vía protegida. La terminal ya exigía reautenticación para aprobar, por el despachador de
  opciones críticas; ese camino no cambia.
- La revocación vuelve a comprobar el plazo dentro de la escritura: una lectura anterior al
  vencimiento no basta.
- Rechazar solicitudes de permisos temporales mediante `SecurityService.reject_grant` pasa por el
  guardián. Rechazar la solicitud de otra cuenta exige el permiso de aprobación, confirmación,
  reautenticación reciente y ámbito de empresa, igual que aprobar. Retirar la propia solicitud exige
  sesión y ámbito, pero no permiso de aprobación ni reautenticación, porque no concede nada.
- Aprobar, rechazar y revocar permisos temporales responden igual ante una solicitud inexistente y
  ante una solicitud de otra empresa: `GRANT_NOT_AVAILABLE`. Antes el mensaje distinguía ambos casos
  (`solicitud de permiso no existe` frente a `SCOPE_DENIED`), y una sesión válida podía comprobar qué
  números de solicitud existían en otras empresas. Sin autoridad (permiso, confirmación o
  reautenticación), la respuesta tampoco depende de la existencia. La auditoría conserva el motivo
  real. La terminal muestra el mensaje genérico en esos casos. Crear solicitudes (`request`) sigue
  distinguiendo una cuenta inexistente de una ajena: queda fuera de este cambio.
- La terminal resuelve las solicitudes (opción 16) solo a través del servicio: comprueba el guardián
  antes de listar y después llama a `approve_grant` o `reject_grant`. Ninguna otra ruta llama al
  almacén de permisos. Una prueba escanea `src/natxajo_auditor` para comprobarlo.
- Pruebas HTTP: la auditoría, la autorización del objetivo, el motivo de una excepción y las rutas de
  formularios rechazan secretos sin etiqueta: cadenas alfanuméricas largas y de alta entropía, y segmentos de
  ruta con esa forma (`/token-…`). Se aplica a campos de texto libre; no a hashes ni identificadores
  (`core/secretos.py`). El error no repite el valor.
- Pruebas HTTP: `config/pruebas/formularios.json` no admite un segmento con forma de secreto en `ruta`,
  `ruta_login`, `pagina` ni `mfa.ruta`. Un archivo existente con una ruta así no carga y debe corregirse a mano.
  Las copias `.bak` no se borran automáticamente.

### Fixed

- CI `windows.yml`: GitHub rechazaba el workflow sin crear jobs, porque `shell: ${{ matrix.shell }}` no se admite
  en los pasos. La consola de la matriz se define ahora en `defaults.run.shell` de cada job.

- Las decisiones sobre permisos temporales (solicitar, aprobar, rechazar y revocar) guardaban la
  cuenta solo en el JSON de la auditoría. La columna `actor` quedaba vacía. Ahora se registra en
  ambas.
- `scripts/validacion-windows.ps1`: la cabecera indicaba `-File .\validacion-windows.ps1`, pero el
  archivo está en `scripts\`. La ruta correcta es `.\scripts\validacion-windows.ps1`. Solo cambia esa
  línea de comentario.
- Windows (instalador legado `scripts\instalar-natxajo.ps1`): el PATH del usuario se lee y se escribe como
  valor crudo, sin expandir `%VAR%` ni cambiar `REG_EXPAND_SZ` a `REG_SZ`. La escritura se verifica y, si falla,
  se restaura el valor anterior. Pendiente de ejecutar en Windows.
- Windows: `NATXAJO_HOME` solo se retira al desinstalar si lo creó el instalador (marca
  `NATXAJO_HOME_INSTALADOR`). Una variable preexistente con otro valor no se cambia.
- Windows: un único criterio para elegir Python (64 bits, 3.11 o posterior) en `scripts\nt-comun.ps1`, que usan
  el lanzador, el instalador, `install.ps1` y `diagnostico.ps1`. Antes cada script tenía su propia lista.

## [0.2.0-pre.1] - 2026-12-09 · PRE-RELEASE · NOT PRODUCTION READY

**NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE** · **STATUS: NOT PRODUCTION READY**

This is a pre-release version intended for testing and evaluation. It is not recommended for production environments.

Pre-release de evaluación sobre la línea 0.1.x. Lo que sigue lista lo que hay en el código. Las
etapas 2 a 5.3 están implementadas y probadas en Linux, pero su validación en Windows no se ha
ejecutado. El detalle de cada etapa está más abajo, en «Historial detallado por etapa». Resumen
y criterios en `docs/RELEASE_0.2.0_PRE.md`.

### Added

- Identidad de pre-release: `__version__` es `0.2.0-pre.1`. `pyproject.toml` la declara como `0.2.0rc1`
  (forma PEP 440 de la misma versión). La identificación y la advertencia aparecen en `--version`,
  en `--help`, en el estado de la terminal, en la página de acceso y en la cabecera de la GUI.
- Script `scripts/validacion-windows.ps1`: ejecuta en un clon del repositorio la suite, Ruff, Mypy y los
  lanzadores de Windows, y escribe los resultados en `resultados-validacion/`. No se ha ejecutado en
  Windows en esta pre-release.
- Diagnóstico `eventos`: avisa de eventos fallidos y de errores persistentes de almacenamiento, e indica
  la antigüedad del pendiente más antiguo.
- Pruebas de identidad y coherencia documental: `tests/test_identidad_prerelease.py`.
- `.gitignore` excluye `resultados-validacion/` y los entornos `.venv*/` que crea el script.

### Changed

- **Cambio de API:** `AuditLog` exige el bus compartido de la plataforma: `AuditLog(database, outbox)`.
  `AuditLog(database)` sin bus deja de existir (`TypeError`). Un bus sin el consumidor `auditoria`
  (`AuditConsumer`) se rechaza con `ConfigurationError`. La composición de producción ya pasaba el bus
  compartido; quien construya `AuditLog` fuera de ella debe hacer lo mismo.
- La versión del núcleo que usan los manifiestos y los plugins es `KERNEL_VERSION = "0.1.0"`, no la
  versión del paquete. Sin este cambio, `0.2.0-pre.1` no pasaría la validación SEMVER y el manifiesto
  `versions/0.1.0` dejaría de ser compatible. Decisión D13 en `docs/arquitectura.md`.
- Entrega del bus de eventos: un bloqueo transitorio de SQLite (`SQLITE_BUSY`, `SQLITE_LOCKED`) ya no
  consume intentos y el evento queda pendiente. Los errores persistentes de almacenamiento tampoco
  consumen intentos. El arranque se detiene si el conjunto de consumidores no coincide con el guardado.
- La entrega se reanuda al arrancar, después de cada emisión y en las lecturas de auditoría, con un
  máximo de cinco lotes de 200 eventos por llamada.
- `scripts/validacion-windows.ps1`: la detección de Python usa el lanzador `py` para 3.11, 3.13 y 3.14, y
  cada entorno se crea y se comprueba antes de ejecutar nada en él. Cambio del commit remoto `3aa823f`,
  no ejecutado en Windows.

### Fixed

- `AuditLog` sin bus compartido creaba un bus privado: un evento quedaba marcado como entregado en la
  tabla común sin que el consumidor compartido lo recibiera. El bus es ahora obligatorio y debe tener
  `AuditConsumer`. Regresión: `tests/test_auditlog_bus_compartido.py`.
- Un evento `dead` no vuelve a `delivered` por una entrega local; reencolarlo sigue siendo la única vía.
- El informe de despacho cuenta solo las transiciones hechas por la llamada. No cuenta los eventos que
  entregó otra instancia ni los fallos tardíos.
- `scripts/validacion-windows.ps1`: el error de análisis de PowerShell («referencia de variable no válida»)
  por `$version:` dentro de una cadena ya no aparece en la versión remota de `3aa823f`.

### Security

- Un consumidor del bus no puede escribir tablas de la plataforma ni modificar la auditoría: se ejecuta
  bajo un autorizador de SQLite, comprobado por pruebas (`denegacion_del_autorizador`).
- Revisión de seguridad por lectura de código: autorización en el servidor, separación entre empresas,
  sesiones y CSRF, SQL parametrizado, rutas de archivo, informes, firmas y motor HTTP. No hay hallazgos
  confirmados, así que esta pre-release no corrige ninguna vulnerabilidad. No se revisaron en detalle
  `security/grants.py`, `core/limites.py`, `pruebas/interactivo.py` ni `storage/restauracion.py`.
- Los errores persistentes de almacenamiento no se descartan en silencio: quedan anotados en el evento y
  en el diagnóstico. Los que no son de almacenamiento consumen intentos y, tras cinco, el evento pasa a
  cola de fallidos.
- Sin migraciones nuevas ni cambios de esquema en esta pre-release. La clave `outbox_consumidores` se
  guarda en `platform_metadata` y se crea en el primer arranque.

### Known limitations

- Windows no está verificado. El script de validación no se ha ejecutado en Windows. La CI
  `windows.yml` no ha producido un resultado válido: las ejecuciones registradas terminan en `failure`
  en 0 segundos y sin jobs.
- Python 3.14 no se ha probado: el entorno de desarrollo no tiene intérprete 3.14.
- PowerShell 5.1 y PowerShell 7 no se han ejecutado: el análisis de los scripts con PowerShell no está
  disponible en el entorno de desarrollo (quedan como omitidos en las pruebas).
- Las alertas de errores persistentes de SQLite se guardan solo en memoria del proceso.
- Los consumidores se registran antes de arrancar. En `src` no hay registro posterior al arranque.
- Las pruebas de la GUI con navegador no se ejecutan con Python 3.11 en el entorno de desarrollo.
- Las afirmaciones de las etapas anteriores no se han vuelto a auditar línea a línea en esta preparación.

### Not implemented

- Ninguna de las áreas A a H del plan de la versión 0.2.0 está implementada: motor de automatización,
  centro de analítica, perfiles personalizados, centro de actualizaciones, gestión empresarial avanzada,
  ecosistema de plugins con catálogo remoto y ejecución aislada, seguridad avanzada (TOTP, cifrado,
  auditoría encadenada) e informes profesionales (PDF, plantillas). Motivos y estado en
  `docs/IMPLEMENTATION_STATUS.md`.
- Validación en Windows de la pre-release (PowerShell 5.1, PowerShell 7, CMD, Python en Windows).
- Publicación de la release en GitHub y etiquetas remotas: no se han creado.

### Historial detallado por etapa

- Bus de eventos (outbox) más robusto ante la contención de SQLite:
  - Un bloqueo transitorio (`database is locked`, `SQLITE_BUSY`) ya no consume intentos: la entrega se
    aplaza y el evento queda pendiente.
  - Los errores persistentes de almacenamiento (E/S, base de solo lectura, disco lleno, corrupción) se
    anotan en el evento y en el diagnóstico, y tampoco consumen intentos.
  - Un evento `dead` no vuelve a `delivered` por una entrega local. Reencolarlo sigue siendo la única forma
    de reintentarlo.
  - El informe de despacho cuenta solo las transiciones hechas por la llamada; no cuenta los eventos que
    entregó otra instancia ni los fallos tardíos.
  - La entrega se reanuda al arrancar, después de cada emisión y en las lecturas de auditoría. Cada llamada
    hace como mucho cinco lotes de 200 eventos.
  - El arranque se detiene con un error claro si el conjunto de consumidores no coincide con el guardado en
    la base. La clave `outbox_consumidores` de `platform_metadata` se crea en el primer arranque; no hay
    migración ni cambio de esquema.
  - El diagnóstico (`eventos`) avisa de eventos fallidos y de errores persistentes, e indica la antigüedad
    del pendiente más antiguo.
- Desinstalación en Windows: `uninstall.ps1 -EliminarTodo` borra la carpeta completa del proyecto, con sus
  datos, solo después de escribir `ELIMINAR`. Sin esa opción, el comportamiento no cambia: solo se borra
  `.venv`.
- Correcciones de seguridad y de entrada del primer administrador:
  - Autenticación solo con nombres ASCII: una variante Unicode (por ejemplo con el signo Kelvin, o un
    espacio Unicode al principio) ya no entra en una cuenta ASCII distinta.
  - Los mensajes de cuenta o de nombre no válido muestran solo ASCII imprimible, sin caracteres de control
    y acotado.
  - El contador de intentos del código de instalación se conserva mientras el código siga vigente: reiniciar
    la aplicación ya no lo reinicia. Al caducar el código, el contador vuelve a cero.
  - `scripts/diagnostico_entrada.py` cuenta todos los caracteres de control del texto, sin mostrarlos.
  - Copias de bases SQLite con la API de copia de SQLite y comprobación de integridad. Una copia fallida no
    deja archivos.
  - `scripts/instalar-natxajo.ps1` cambia `NATXAJO_HOME` y el PATH del usuario solo con `-ModificarEntorno`
    o confirmación explícita.
- Instalación nativa en Windows (PowerShell 5.1 y 7), sin entorno de desarrollo:
  - `install.ps1`: comprueba Windows, 64 bits y Python 3.11 o posterior de 64 bits (sin alias de la Microsoft
    Store), crea `.venv`, instala el paquete en modo editable, crea las carpetas de datos que faltan y verifica
    la aplicación. Es idempotente. Un entorno que no funciona se renombra; nunca se borra.
  - `start.ps1` (GUI, `-SinNavegador`), `cli.ps1` (línea de comandos; sin argumentos muestra la ayuda),
    `diagnostico.ps1` (estado, y arranque real de la GUI que se detiene después) y `uninstall.ps1`
    (borra solo `.venv`, pide `SI` o `-Confirmar`, nunca toca los datos).
  - `launcher.ps1` usa `.venv` si existe y restaura la carpeta de la sesión. `natxajo.cmd` y `natxajo.ps1`
    siguen delegando en él.
  - `--help` de la aplicación lista los grupos de la línea de comandos.
  - Sin cambios en el PATH ni en las variables de usuario. `scripts\instalar-natxajo.ps1` sigue siendo el
    instalador anterior: cambia el PATH y `NATXAJO_HOME` solo con autorización. No se usa para la instalación nueva.
  - Verificación: estática y de Python en Linux. El job `instalacion` de la CI ejecuta el flujo completo en
    Windows PowerShell 5.1 y PowerShell 7; todavía no se ha visto su resultado. Ver `docs/PRUEBAS_WINDOWS.md`.
- Etapa 5.3: petición HTTP interactiva y protección de datos sensibles.
  - Petición HTTP interactiva en la GUI, en «Pruebas HTTP»: comprobación del servidor con reintentos, confirmación
    manual con método y endpoint, un único POST tras confirmar, respuesta mostrada como texto y auditoría sin valores.
    Usa el mismo cliente HTTP del motor. Ver `docs/PRUEBAS_HTTP.md`.
  - Cambio de comportamiento: un formulario con credenciales no admite `GET`. Se rechaza al cargar, al guardar y antes
    de ejecutar. Incompatible con formularios de la 5.2 con `GET` y credenciales: el archivo deja de cargar hasta cambiar
    el método a `POST`.
  - Corrección: los valores se descartan al cancelar, al no estar disponible el servidor y tras el envío, también si
    falla. La ubicación y las cabeceras mostradas se redactan igual que el cuerpo.
  - Auditoría: `pruebas.interactiva_enviada` declara método, confirmación y código; `pruebas.interactiva_disponibilidad`,
    el último código.
  - Pruebas: tiempo máximo real contra un servidor que no responde, respuesta HTML mostrada como texto, apertura del
    navegador predeterminado, redacción de ubicación y cabeceras, marcador ausente en los registros, y en el navegador
    la confirmación con endpoint, la respuesta HTML y los siete casos del formulario verificados uno a uno con su
    reautenticación.
  - Pendiente: campos personalizados sensibles; validación en Windows del modo interactivo.
- Etapa 5.2: editor avanzado de formularios con campos personalizados.
  - Campos con identificador estable, nombre, etiqueta, tipo, obligatoriedad, activación, orden, predeterminado y
    restricciones por tipo: texto, correo, número, selección, fecha y booleano.
  - Formato: `"version": 2` admite `campos_personalizados` y `metodo` (`POST` o `GET`). Un archivo sin estas funciones
    sigue en versión 1 y no cambia. La versión nunca baja al guardar. Un archivo de versión 1 que las use se rechaza.
  - Semántica: ausente, vacío y valor distintos. Un opcional omitido se espera aceptado. Un campo desactivado no se
    envía ni se valida frente a valores.
  - Generador de matrices: suite `custom-fields`, un fallo por caso sobre una línea base válida, sin combinaciones;
    las expectativas salen de la declaración del campo.
  - El motor envía los campos en la solicitud. En `GET` los envía en la cadena de consulta: antes se descartaban.
  - GUI: administrador de campos dentro del editor (crear, editar, duplicar, reordenar, activar, eliminar con
    confirmación) con validación previa y motivos concretos.
  - CLI: `forms inspect` muestra los campos en una tabla; `forms test --suite custom-fields` ejecuta la suite.
  - Corregido en el núcleo de la GUI: un diálogo nuevo borraba al anterior. Ahora el anterior se suspende y vuelve al
    cerrarse el nuevo, así una confirmación no pierde los cambios del editor.
  - Cambio de expectativa en pruebas existentes: la versión 2 de formularios pasa de inválida a válida. El caso que la
    rechazaba usa ahora la versión 3.

  - Corrección: los números y las fechas solo admiten dígitos ASCII. `\d` aceptaba dígitos de otros alfabetos,
    que `Decimal` convertía en silencio. Pruebas de regresión con mutación comprobada.
  - Caso global `formulario-valido` en la suite `custom-fields`, con la línea base completa.
  - Pruebas de edición: eliminar, reordenar, duplicar, desactivar, identificadores estables, reautenticación,
    confirmación, auditoría sin valores de campos y la contraseña de un formulario GET fuera de resultados e informes.
- Etapa 5.1, cierre: autoridades propias para TLS, política de destinos, editor de formularios y PATH de usuario en Windows.
  - TLS: `config/pruebas/autoridades.json` asocia un origen `https` con un PEM. Solo se usa para ese origen. Sin el
    archivo, el almacén del sistema. Una configuración inválida impide la ejecución. Causas de error TLS en castellano y
    `security tls` indica el almacén usado.
  - Política de destinos: bucle local y privadas sin excepción; públicas y espacio compartido requieren excepción; multicast,
    reservadas, enlace local y no especificadas nunca. Se evalúa al registrar, antes de cada ejecución y en cada petición.
  - Excepciones: `targets add --excepcion-publica MOTIVO` y `targets allow-public ORIGEN --motivo MOTIVO`, con confirmación.
    Migración 17 (`http_public_exceptions`, inmutable). Evento `pruebas.excepcion_publica_autorizada`.
  - Editor de formularios (GUI): crear y editar con validación del parser del motor, vista previa sin envío, copia previa
    `formularios.json.<fecha>.bak`, escritura atómica y comprobación de cambios concurrentes. Acción crítica con permiso
    `pruebas:nucleo:formulario:administrar`. Evento `pruebas.formulario_guardado`. Solo en la GUI.
  - El detalle de un formulario incluye el marcador del segundo factor.
  - Instalador de Windows: el PATH se modifica solo en el ámbito de usuario, sin duplicados, y la desinstalación quita solo
    la entrada que añadió el propio script. Sin validar en Windows.
  - Cambio de texto: el error de un bloque `mfa` en un formulario de otro tipo indica lo que está mal.
  - Pendiente: validación en Windows, excepciones en la terminal y la GUI, MFA de prueba sin TOTP, ámbito por empresa.
- Etapa 5.1: integración completa y preparación para Windows (sin validar en Windows).
  - Controles HTTP: `security headers` (CSP, nosniff, encuadre, Referrer-Policy y HSTS solo con HTTPS),
    `security tls` (certificado con el almacén del sistema, protocolo y días hasta la caducidad) y
    `security timing` (medianas de cinco muestras). Son críticas y exigen `--confirmar`.
  - Fiabilidad: cada resultado se guarda al producirse. `requests recover` cierra las ejecuciones con
    arrendamiento caducado como `cancelada` (motivo `interrumpida_recuperada`, evento
    `pruebas.ejecucion_recuperada`) sin borrar datos. El DNS se fija al inicio y la ejecución se detiene si
    el nombre deja de apuntar a esas direcciones (`CambioDnsError`).
  - Terminal: submenú de pruebas HTTP con confirmación, reautenticación, historial y recuperación.
  - GUI: página «Pruebas HTTP» con trabajos en segundo plano, cada uno con su propio núcleo. La página
    consulta el estado y permite cancelar.
  - CLI: el comando usa `NATXAJO_HOME`. Si no está definida, solo acepta el directorio actual cuando es la
    raíz del proyecto; en otro caso falla con un mensaje. Los planes se validan antes de abrir un trabajo.
  - Windows: `natxajo.cmd` y `natxajo.ps1` delegan en `launcher.ps1`. `scripts/instalar-natxajo.ps1`
    (instalar, actualizar, desinstalar, estado) conserva los datos. CI `windows.yml` con PowerShell 5.1,
    PowerShell 7 y CMD. Nada de esto se ha ejecutado en Windows.
  - Pruebas de equivalencia: CLI, terminal y GUI con el mismo plan y el mismo laboratorio.
- Etapa 5: motor de pruebas HTTP y formularios (rama `etapa-5-motor-http`).
  - CLI `natxajo` (y `python main.py <grupo>`): `forms`, `auth`, `security`, `requests`, `reports`,
    `test`, `targets` y `accounts`. Lanzadores `natxajo.cmd` y `natxajo.ps1`, sin ejecutar en Windows.
  - Objetivos registrados con confirmación y orígenes validados. Las peticiones no siguen
    redirecciones.
  - Resultados PASS, FAIL, BLOCKED, ERROR y SKIPPED. Códigos de salida 0 a 4.
  - Cuentas sintéticas con contraseña en variables de entorno (`NATXAJO_PRUEBA_…`); el error nombra la
    variable, nunca su valor.
  - Migración 14: `http_targets`, `http_runs`, `http_results` y `http_exports`, añadir-solo.
  - Permisos `pruebas:nucleo:*`. Registrar objetivos y ejecutar pruebas son operaciones críticas.
  - Eventos `pruebas.objetivo_registrado`, `pruebas.ejecucion_iniciada`, `pruebas.ejecucion_terminada`
    y `pruebas.informe_exportado`.
  - Informes JSON, CSV, HTML y TXT en `reports/pruebas/`, verificables por SHA-256.
  - Servidor de laboratorio en `tests/laboratorio_http.py`.
  - Cambios de expectativa, no ocultaciones: la migración esperada pasa de 13 a 14 en
    `tests/test_storage.py`, `tests/test_migrations_stage2.py`, `tests/test_migraciones_etapa4.py` y
    `tests/test_migracion_11.py`; la arquitectura admite el paquete `pruebas`.
  - Pendiente: validación en Windows (la CI está configurada y no se ha ejecutado aquí) y CA propia
    para TLS. Detalle en `docs/PRUEBAS_HTTP.md`.
- Etapa 4.1: endurecimiento posterior a la fusión de la etapa 4 (rama
  `etapa-4-1-endurecimiento`).
  - Sesiones: visitantes anónimos (256) y sesiones autenticadas (64) tienen límites separados. Con
    el grupo lleno se rechaza la entrada (503) en lugar de expulsar a otra sesión. Un límite por
    cuenta se audita como `session.limit_reached`.
  - Entrada: las credenciales incorrectas y el límite por cuenta dan la misma respuesta (401
    `credenciales`). La instalación pendiente sigue en 409.
  - Guardián: `operation.denied`, `operation.executed` y `operation.failed`, sin contraseñas ni
    valores; solo el tipo de error. Un fallo al auditar no oculta el resultado de la operación.
  - Limpieza: un archivo que no se puede borrar no detiene la limpieza ni cuenta como eliminado.
    Evento `maintenance.cleanup_applied` con `removed` y `failed`.
  - Diagnóstico y copias: cada comprobación se aísla y su fallo aparece como error. Una copia que
    falla al crearse no deja archivos a medias; un manifiesto o una copia ilegibles son un problema
    devuelto, no una excepción.
  - Plugins: una revisión solo vale para el SHA-256, el editor y la versión revisados (migración
    12). Las aprobaciones anteriores no autorizan nada: hay que volver a revisar los plugins de
    terceros. Evento `plugin.reviewed`.
  - Auditoría inmutable: los eventos y las revisiones no se modifican ni se borran (disparadores,
    migración 12).
  - Informes firmados con Ed25519 (`firma_informes.clave`, archivo `.firma.json`). Los informes
    anteriores quedan sin firma y se verifican solo por huella.
  - Validación de identificadores con `fullmatch`: un salto de línea final ya no pasa.
  - Panel del sistema: solo la plataforma ve el detalle técnico; las empresas ven la versión.
  - Eventos fallidos: reencolado controlado (`requeue_event`, `requeue_dead`), solo por la API de
    la plataforma, con confirmación y reautenticación. Evento `event.requeued`. Migración 13
    (contadores de reencolado). Solo API: la terminal y la interfaz no lo ofrecen.
  - Restauración de configuración con guardián: `kernel.configuration_service.restore`. Permiso
    crítico `configuracion:nucleo:restauracion:ejecutar` y evento `configuration.restored`.
  - Cambio de roles con guardián: `kernel.security.change_roles`, solo para la plataforma, con
    confirmación y reautenticación. `set_roles` acepta `actor` para la auditoría.
  - Terminal: un inicio rechazado muestra siempre `credenciales no válidas`, incluido el límite de
    sesiones y la cuenta bloqueada. Antes el límite tenía su propio texto y permitía comprobar
    contraseñas contra una cuenta llena. El motivo queda en la auditoría.
  - Pruebas de concurrencia: varios hilos con su propia conexión comprueban que el límite de
    sesiones por cuenta no se supera al iniciar sesión a la vez.
  - Cambios incompatibles:
    - La terminal muestra el mismo texto para las tres causas de rechazo (ver arriba).
    - `PluginManager.record_review` exige `reviewed_sha256` y acepta `confirmed`.
    - `MaintenanceService.apply_cleanup` devuelve `planeados`, `eliminados`, `fallidos` y
      `detalle_fallidos`.
    - `EventOutbox.requeue_dead` exige `audit` y `actor`.
    - `rollback_migrations` exige `discard_data=True` para revertir una migración con filas
      protegidas (migraciones 10, 11 y 12).
    - La base de datos llega a la versión 13.
    - `ReadModels.system_info` exige el token de la sesión.
    - `ReportService` recibe un firmante.

- Interfaz gráfica local (`python main.py --gui`): panel, auditoría, usuarios, sesiones,
  plugins, módulos, reportes, eventos, seguridad, mantenimiento y configuración. Servidor en
  127.0.0.1 con biblioteca estándar, sin CDN ni dependencias nuevas. Operaciones existentes
  con su guardián, confirmación y reautenticación. Preferencias en `config/interfaz.json`.
  Detalle en `docs/INTERFAZ_GRAFICA.md`.
  - Sesiones: listado de solo lectura sin fichas ni huellas (`SessionStore.list_live`).
  - Límite de sesiones simultáneas: error propio (`SessionLimitError`), distinguible de las
    credenciales incorrectas.
  - Empaquetado: `static/*` incluido en el paquete.
- Etapa 4: motor de auditoría sin conexión, informes, mantenimiento y terminal (rama
  `etapa-4-auditoria-informes-mantenimiento`).
  - Motor (`auditing/`): 17 reglas de autenticación configurables dentro de límites fijos, perfiles
    `completo` y `critico`, huella canónica de la configuración, validación de resultados y
    evaluaciones inmutables. Migración 10, reversible.
  - Informes (`reporting/`): JSON, CSV, HTML y TXT. Exportación atómica registrada en la misma
    transacción, verificación de cinco estados y evento de fallo con motivo recortado.
  - Mantenimiento (`maintenance/`): diagnóstico de ocho comprobaciones y limpieza de temporales
    `*.tmp` con plan previo, confirmación y reautenticación. Nunca sigue enlaces.
  - Plugins (fase 6): cuarentena por versión, actualización a una versión nueva del mismo editor y
    reversión a la versión anterior. Sin ejecución de plugins. Migración 11, reversible, con
    `plugin_quarantine` y `plugin_history`. Detalle en `docs/PLUGINS_CICLO.md`.
    - Cuarentena: bloquea la habilitación, deshabilita los dependientes habilitados y se libera con
      confirmación y reautenticación.
    - Actualización: exige plugin deshabilitado, versión estrictamente mayor, mismo editor y copia
      verificada. Conserva una versión anterior; la siguiente actualización retira la anterior.
    - Reversión: intercambia la versión activa con la anterior. Verifica la copia antes de cambiar.
    - Permisos nuevos: `plugins:nucleo:estado:leer`, `plugins:nucleo:cuarentena:escribir`,
      `plugins:nucleo:cuarentena:administrar` (crítico) y `plugins:nucleo:version:administrar`
      (crítico).
    - Pruebas: 32 en `test_plugins_ciclo.py`, 8 en `test_terminal_plugins.py` y 1 en
      `test_migracion_11.py`.
  - Terminal: opciones 20 a 33. Tipos compartidos en `console.py` y acciones por áreas en
    `operaciones.py` y `operaciones_plugins.py`. Las operaciones con guardián no se registran dos
    veces.
  - Eventos: `audit.run_recorded`, `report.exported`, `report.failed`, `maintenance.cleanup_applied`,
    `plugin.quarantined`, `plugin.quarantine_released`, `plugin.updated` y `plugin.rolled_back`. El
    catálogo pasa de 35 a 43 tipos.
  - Permisos nuevos: auditoría (evaluar y leer), informes (exportar y leer), diagnóstico y limpieza
    (solo plataforma; la limpieza es crítica).
  - Lanzador: detecta Python 3.11 real, ignora los alias de la Microsoft Store, comprueba `main.py`
    y da errores claros. Escrito con BOM UTF-8. No se ha ejecutado en Windows.
  - Cambios de expectativa en pruebas existentes: la migración 10 y los tres servicios nuevos en
    `test_storage.py`, `test_migrations_stage2.py` y `test_kernel_characterization.py`.
  - Pendiente: pruebas activas de auditoría, instalación y habilitación de plugins desde la terminal,
    restauración desde la terminal, ejecución de plugins e interfaz de escritorio.
  - Pruebas: 498 recogidas, 497 aprobadas, 0 fallidas y 1 omitida (lanzador sin PowerShell).

- Etapa 3, fase A (P-05): editores de confianza protegidos en el servicio y en la base.
  - Dar de alta (`register_publisher`), revocar (`revoke_publisher`) y revisar un plugin de
    terceros (`record_review`) exigen sesión, un permiso crítico, ámbito de plataforma,
    confirmación y reautenticación. El revisor y quien revoca son la cuenta de la sesión.
  - Auditoría: `plugin.publisher_registered` (nuevo), `plugin.publisher_revoked` (con el usuario) y
    `plugin.reviewed`, en la misma transacción que el cambio.
  - Migración 9, reversible: la clave de un editor no cambia, un editor revocado no vuelve a estar
    activo y los editores no se borran.
  - Cambio incompatible: `revoke_publisher` y `record_review` reciben el token de sesión. Las altas
    ya no existen como método de `TrustStore`.
  - Pruebas: 18 nuevas en `tests/test_editores_confianza.py`.

- Etapa 3, fase C (P-17): dependencias de desarrollo con rangos probados y bloqueo reproducible.
  - Rangos: pytest `>=9.1,<10`, ruff `>=0.16,<0.17`, mypy `>=2.3,<3`. Python 3.11 mínimo.
  - `requirements-dev.lock` fija las versiones y sus dependencias. Sin hashes: pendiente de
    generar con acceso al índice.
  - Pruebas: 5 nuevas en `tests/test_dependencias.py`. Procedimiento en `docs/DEPENDENCIAS.md`.

- Etapa 3, fase D (kernel): composición sin acoplamiento. Sin cambio de comportamiento.
  - Pruebas de caracterización del orden de arranque y de parada (`tests/test_kernel_characterization.py`).
  - `kernel/composition.py` construye los servicios. `Kernel.start` ya no importa subsistemas.
  - `ServiceKey[T]`: registro y consulta tipados, con comprobación de clase. Los accesores del
    kernel no usan `cast`. `register` y `get` por nombre se conservan.
  - Retirado `kernel.events` (`kernel/event_bus.py`). El registro de arranque y de parada sigue en
    la auditoría, a través del outbox.

- Etapa 3, fase E (arquitectura): dependencias indebidas corregidas.
  - `security/permissions.py` pasa a `core/permissions.py`. `SessionError` pasa a
    `core/exceptions.py`. `PLATFORM_COMPANY`, `SCOPE_DENIED` y `APPROVE_PERMISSION` pasan a
    `core/contracts.py`. `kernel_matches` pasa a `core/validation.py`.
  - La terminal ya no importa `security`. `Installer` expone `code_ttl` y `max_code_attempts`.
  - Cambio de rutas de importación: quien importe estos símbolos desde su módulo anterior debe
    cambiar la importación.
  - `tests/test_arquitectura.py`: 16 pruebas AST sobre capas, subsistemas en la composición,
    ciclos, `cast`, ejecución dinámica en `modules/` y `plugins/`, hashlib y la tabla de
    `docs/arquitectura.md`.

- Auditoría posterior a la etapa 2 (`docs/AUDITORIA_ETAPA_2.md`):
  - Corregido: el guardián no comprobaba el ámbito de empresa cuando una operación no indicaba
    empresa. Ahora una operación sin empresa es de plataforma.
  - Corregido: el contador de fallos y el bloqueo se deciden dentro de la transacción de escritura.
    Un acierto ya no salta un bloqueo fijado durante la verificación.
  - Corregido: aprobar, rechazar y revocar un permiso temporal es una transición condicionada. Una
    solicitud no puede resolverse dos veces.
  - Corregido: el límite de sesiones simultáneas se comprueba dentro de la transacción de escritura.
  - Corregido: la comprobación de entrega del bus se hace dentro de la transacción del consumidor.
  - Nuevo: un consumidor se ejecuta bajo un autorizador de SQLite. No puede escribir en tablas de la
    plataforma, ni editar o borrar la auditoría, ni cambiar el esquema.
  - Pruebas: 279 casos (262 existentes sin cambios y 17 nuevas).
  - Pendiente: la API interna del núcleo sin token (P-01), la espera entre reintentos del bus y la
    comprobación de la versión de SQLite antes de revertir migraciones.

- Etapa 2 de la especificación, dentro de la fase 7:
  - Multiempresa: tabla `companies` con la empresa `plataforma`. Cada cuenta tiene `company_id`,
    fijado al crearla y protegido por disparadores. El ámbito se comprueba en el guardián, en los
    permisos temporales, en la auditoría y en la terminal.
  - Terminal: opciones 18 (crear empresa) y 19 (listar empresas), solo para la plataforma. La
    auditoría y las solicitudes de permisos se filtran por empresa.
  - Instalador del primer administrador con código de un solo uso: hash PBKDF2, caducidad de 30
    minutos, cinco intentos y cierre permanente por disparador.
  - Bus de eventos: catálogo tipado de 34 eventos, outbox transaccional, consumidores idempotentes,
    reintentos, cola de fallidos y reenvío al arrancar. La auditoría es un consumidor. Las categorías
    `operativo` y `seguridad` se guardan por separado.
  - Migraciones 6 a 8, reversibles. Antes de migrar una base existente se guarda una copia en
    `storage/migraciones/`. Plan y resultados en `docs/MIGRACION_ETAPA_2.md`.
  - Corrección de la etapa 2: los cambios de estado, contraseña y roles de cuentas, y las
    reautenticaciones y caducidades de sesión, se escriben y auditan en una transacción.
  - 262 casos de prueba automatizados (214 existentes y 48 nuevas), con ruff y mypy en modo estricto
    sin errores.
- Cambio incompatible: `SecurityService.bootstrap_administrator` se elimina. El primer administrador
  se crea con el instalador. `AuditLog.record` solo acepta eventos del catálogo y sus claves
  declaradas; un nombre desconocido se rechaza.
- Corrección de seguridad: durante un bloqueo de cuenta, la respuesta ya no revela que la cuenta
  existe. Los intentos bloqueados quedan en la auditoría como `account.login_blocked`.
- Auditoría de arquitectura en `docs/CLAUDE_ARCHITECTURE_AUDIT.md`, con plan de corrección por etapas.
- Fase 7 (parcial): seguridad y control de acceso. Cuentas con contraseñas PBKDF2-HMAC-SHA256 y
  bloqueo tras cinco fallos; roles integrados con separación de funciones entre `operador` y
  `auditor`, herencia de hasta 5 niveles y anti-escalada; sesiones con caducidad por inactividad (15
  minutos) y absoluta (8 horas), límite de 3 sesiones por cuenta y reautenticación; permisos
  temporales aprobados por otra cuenta; guardián de operaciones críticas que registra denegaciones y
  ejecuciones; protección del último administrador. Terminal: creación del primer administrador,
  inicio de sesión, menú filtrado por permisos y opciones 14 a 17.
- Fase 7, pendiente: revocar permisos, deshabilitar cuentas y cambiar roles o contraseñas solo desde
  la API; recuperación de acceso; cifrado de la base de datos; integridad de la auditoría.
- Migración 5: tablas `accounts`, `roles`, `role_grants`, `role_parents`, `account_roles`,
  `permission_grants` y `sessions`.
- Fase 6 (parcial): plugins como paquetes firmados. Firma Ed25519 en Python puro, sin
  dependencias, comprobada con el RFC 8032, `cryptography` y OpenSSL. Integridad por SHA-256 de
  cada archivo, editores de confianza con revocación, catálogo local con índice verificado,
  revisión registrada para editores de terceros, habilitación con dependencias, revocación en
  cascada y auditoría. Los plugins aún no se ejecutan ni se gestionan desde la terminal.
- Cambio incompatible: los permisos de los manifiestos usan el formato
  `subsistema:modulo:recurso:accion` (antes `auditoria.leer`). Los módulos que usaban el formato
  anterior deben actualizarse.
- Migración 4: tablas `plugin_publishers`, `plugin_installs` y `plugin_reviews`.
- Validadores compartidos (`core/validation.py`) y grafo de dependencias genérico
  (`core/graph.py`). `modules/permissions.py` se sustituye por `security/permissions.py`.
- `docs/roadmap.md` se sustituye por `docs/IMPLEMENTATION_STATUS.md`, con estados definidos.
- Fase 5: sistema de módulos declarativos (`modules/<id>/module.json`) con permisos de catálogo
  cerrado, descubrimiento tolerante a fallos, grafo de dependencias con detección de ciclos,
  habilitación y deshabilitación protegidas, estado persistente auditado y diagnóstico.
- Las versiones pueden requerir módulos habilitados. Antes, cualquier dependencia bloqueaba la
  carga sin posibilidad de resolverla.
- Terminal: opciones 10 a 13 para módulos.
- Migración 3: tabla `module_states`.
- 213 casos de prueba automatizados, con ruff y mypy en modo estricto sin errores.

## [0.1.0] - 2026-11-19

Reconstrucción del proyecto desde su commit inicial. El código anterior se eliminó y sigue
disponible en el historial de git (commit `3868286`).

- Fase 1: diagnóstico, arquitectura y documentación en `docs/`.
- Fase 2: núcleo con ciclo de vida validado, contenedor de servicios y bus de eventos.
- Fase 3 (parcial): configuración con esquema estricto, historial y copias restaurables solo
  con autorización; base SQLite con migraciones transaccionales; auditoría; copias verificadas
  por SHA-256.
- Fase 4 (parcial): manifiestos de versión, canal de distribución, carga manual, cambio,
  reversión e historial.
- Terminal interactiva.
- Punto de entrada `main.py` y lanzador `launcher.ps1` (este último sin probar en Windows).
- Pruebas automatizadas: 55, con ruff y mypy en modo estricto.
