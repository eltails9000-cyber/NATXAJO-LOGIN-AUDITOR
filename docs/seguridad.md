# Seguridad y límites

## Uso previsto

La plataforma es una herramienta de auditoría defensiva. Solo debe usarse sobre sistemas propios
o con autorización verificable por escrito.

## Qué NO hace y no hará

Estos límites vienen del documento maestro y no se relajan:

- No implementa fuerza bruta, credential stuffing ni adivinación de contraseñas.
- No intenta acceder a cuentas de terceros.
- No evade controles de autenticación.
- No recolecta credenciales reales.
- No ejecuta pruebas contra objetivos sin autorización.

## Qué está implementado hoy

- **Restauraciones protegidas.** La configuración solo se restaura a través del guardián
  (`kernel.configuration_service`). La base de datos solo se restaura con `kernel.restauracion`
  (opción 35 de la terminal): permiso crítico de plataforma, palabra de confirmación `RESTAURAR`,
  reautenticación reciente y copia verificada (carpeta de copias, SHA-256 contra su manifiesto,
  `quick_check` y tablas mínimas). Antes de sustituir la base se guarda y verifica una copia previa.
  Si falla un paso, la base queda como estaba o se recupera desde esa copia previa. Cada etapa queda
  en `backup.restore_started`, `backup.restore_completed` o `backup.restore_failed`, y en el diario
  `restauraciones.jsonl`, sin contraseñas ni contenido. Una copia alterada no se restaura. La versión
  de migración de la copia se comprueba antes de escribir nada: una de versión posterior, con nombres
  distintos o con huecos se rechaza. Una anterior se admite y se migra en el siguiente arranque.
  Los motivos de fallo se sanean antes de persistirse: sin rutas locales ni nombre de la cuenta del
  sistema (`<ruta>`, `<usuario>`). Se conservan el tipo de error, su mensaje y la fase.
- **Bloqueo de instancia.** Solo una instancia tiene abierta la base. El núcleo toma
  `storage/natxajo.lock` antes de abrirla y lo libera al parar. Una segunda instancia se rechaza sin
  tocar la base. Los trabajos de la interfaz usan un núcleo compartido (`bloqueo_compartido=True`) que
  no toma ni libera el bloqueo y solo arranca dentro del proceso que ya lo tiene. Dentro del proceso,
  la protección es un registro de los bloqueos tomados, no una barrera. Si un trabajo sigue vivo tras
  los 30 s de cierre de la interfaz, el bloqueo se libera antes de que ese trabajo cierre su conexión
  (ver `docs/MANTENIMIENTO.md`, «Límites de este bloqueo»). En Windows el bloqueo usa
  `msvcrt.locking`, que solo se comprueba en Windows.
- **Límites de frecuencia (AUT-016 y AUT-017).** Cuatro ámbitos independientes, cada uno con su
  propio total por minuto:
  - Inicio de sesión: 10 intentos por nombre y 60 en total (aprobado).
  - Peticiones autenticadas de la interfaz: 60 por usuario y 600 en total (aprobado).
  - Peticiones anónimas, sin sesión válida: 30 en total (aprobado tras medir: una carga de la
    pantalla de acceso hace una petición).
  - Sondeos de progreso: 480 por usuario y 1200 en total (aprobado tras medir en Chromium: una vista
    de ejecución hace unas 118 peticiones/min y una interactiva unas 84/min). Capacidad real: 480
    cubre cuatro vistas de ejecución de una cuenta; 1200 cubre unas diez vistas de ejecución a la vez
    en el proceso. Con cinco vistas de ejecución en una cuenta, la quinta recibe 429 y el cliente
    espera `Retry-After`: el progreso se retrasa, no se pierde.
    No consumen las cuotas de peticiones autenticadas ni anónimas, ni al revés. Los sondeos no
    renuevan la sesión, y tampoco lo hacen las operaciones de un trabajo: usan su propia credencial
    (ver «Trabajos en curso»).
  Ante un 429 el cliente espera `Retry-After` (entre 1 y 60 s) y reintenta como máximo cinco veces
  seguidas; después se detiene y ofrece reanudar a mano. Ante un 401 el sondeo se detiene sin
  reintentar. AUT-017 toma su umbral de `LIMITE_INICIO_TOTAL`, la constante del código; no hay una
  segunda configuración. Los rechazos quedan en `security.rate_limited`, con el ámbito en `scope`:
  por usuario, solo para cuentas existentes, y los globales con usuario nulo. Cada ventana registra
  como mucho un rechazo por usuario o ámbito, así que la auditoría no crece con cada intento. El
  estado vive en memoria del proceso.
- **Trabajos en curso.** Cada trabajo pertenece a la cuenta que lo inició. `GET
  /api/pruebas/trabajos/activos` lista solo los de la cuenta que consulta, y la vista de pruebas
  retoma el más reciente al cargarse. La sesión de quien lo inicia autoriza el trabajo una sola vez,
  al iniciarse, con confirmación y reautenticación reciente. Esa autorización es una credencial
  propia (`core/credenciales.py`): vive solo en memoria, no tiene forma serializable y no sale del
  proceso. Ninguna respuesta ni registro contiene su contenido.
  - Cada petición del trabajo revalida la credencial sin usar ni renovar la sesión. Comprueba que
    la credencial no está revocada ni vencida, que la cuenta sigue habilitada en plataforma y que
    el permiso sigue concedido. Un trabajo sigue tras cerrar sesión o tras un periodo de
    inactividad. Se detiene si se revoca la credencial, si se deshabilita la cuenta, si se le quita
    el permiso o si pasan 120 minutos desde su emisión. La revocación se aplica en la siguiente
    petición; una petición HTTP en curso termina antes de detener el trabajo.
  - Un envío interactivo revalida antes de salir hacia el servidor, así que una revocación entre la
    comprobación y el envío evita el POST y descarta los valores de los campos.
  - Al terminar, el trabajo revoca su credencial. La emisión queda en `trabajo.credencial_emitida`
    y cada denegación de una credencial en `operation.denied`.
  - Límite de esta versión: la credencial no sobrevive a un reinicio del proceso. Los trabajos en
    curso se pierden con él, y sus ejecuciones quedan en la base y `recuperar` las cierra. Hacerla
    persistente exige una migración de base de datos y una decisión de seguridad aparte.
  - **Concurrencia de los trabajos con credencial.** Un trabajo con credencial usa la concurrencia configurada
    (hasta 4). Cada hilo del grupo tiene su propia conexión SQLite: la abre al usarla y la cierra al terminar
    cada caso (`storage/database.py`). Ninguna conexión se comparte entre hilos, y no se desactiva la
    comprobación de hilo de sqlite3. La vigencia de la credencial se comprueba en memoria. La cuenta y sus
    permisos se leen en una transacción de solo lectura que termina antes de enviar la petición. Una denegación
    se audita después de esa lectura. Si la auditoría falla, la excepción de autorización no cambia: el fallo
    queda en el log a nivel ERROR y anotado en la excepción, y la denegación no se da por registrada. Corrige la
    regresión del hallazgo 1 de `docs/MEDICION_DURACION_TRABAJOS.md`, que la mitigación temporal de concurrencia
    1 contenía desde `cc00e03`.
- **Lista de contraseñas comunes.** Se rechazan las entradas de una lista local
  (`security/contrasenas_comunes.py`) tras `strip().lower()`. Es provisional y cubre patrones
  genéricos. No sustituye a una comprobación contra listas filtradas, no detecta variantes que no
  estén en ella, y no se actualiza sola.
- **Auditoría.** Las activaciones de versión quedan registradas en `audit_events`, dentro de la
  misma transacción que el cambio.
- **Escritura atómica.** Los archivos de configuración y las copias se escriben en un temporal
  y luego se sustituyen. Un fallo a mitad de escritura no deja el archivo a medias.
- **Autorización de auditorías obligatoria.** El esquema de configuración no permite desactivarla.
- **Plugins firmados.** Un paquete se acepta solo si su firma Ed25519 corresponde a un editor
  registrado y no revocado, si cada archivo coincide con su hash y si su versión de API y de
  núcleo son compatibles. Un paquete alterado se rechaza, y la copia almacenada se vuelve a
  verificar antes de habilitarla. Un editor revocado deshabilita sus plugins y los que dependen de
  ellos. Los rechazos quedan en la auditoría. Límites: la verificación no es de tiempo constante,
  aceptable para datos públicos pero no para firmar secretos; la revisión del inventario de
  archivos es heurística y no sustituye la revisión humana.
- **Confianza protegida (P-05).** Dar de alta o revocar un editor de confianza, y registrar una
  revisión de terceros, exigen sesión válida, un permiso crítico del sistema
  (`plugins:nucleo:editor:administrar` o `plugins:nucleo:revision:administrar`), ámbito de
  plataforma, confirmación explícita y reautenticación reciente. Una cuenta de empresa no actúa
  sobre la confianza global, aunque tenga el rol de administrador. La escritura y su auditoría van
  en una transacción. La base impide cambiar la clave de un editor, reactivar un editor revocado y
  borrar editores (migración 9). Un paquete no puede declarar su propio nivel de confianza.
- **Cuentas y contraseñas.** Las contraseñas se guardan como PBKDF2-HMAC-SHA256 con sal aleatoria
  de 16 bytes y 600 000 iteraciones por defecto. Nunca se guardan en texto plano ni aparecen en la
  auditoría. La política exige entre 12 y 256 caracteres, al menos 4 caracteres distintos, y
  prohíbe usar el nombre de usuario como contraseña. Las comparaciones usan `hmac.compare_digest`.
- **Bloqueo por fallos.** Cinco fallos seguidos bloquean la cuenta durante 15 minutos. Mientras
  dura, cualquier intento, también con la contraseña correcta, recibe el mismo mensaje que una
  contraseña incorrecta y queda en la auditoría como `account.login_blocked`. Un usuario inexistente
  recibe ese mismo mensaje y realiza el mismo cálculo, así que la respuesta no revela qué cuentas
  existen. El contador y el bloqueo se leen y se escriben en una misma transacción: dos intentos
  simultáneos cuentan los dos, y un acierto no salta un bloqueo fijado durante su verificación.
- **Roles y separación de funciones.** Roles integrados `administrador`, `operador` y `auditor`.
  Ninguna cuenta puede tener a la vez `operador` y `auditor`. Un rol nuevo solo puede conceder
  permisos que posea quien lo crea, y la herencia admite como máximo 5 niveles.
- **Protección del último administrador.** No se puede deshabilitar ni quitar el rol de
  administrador al último administrador activo de la plataforma.
- **Sesiones.** La ficha de sesión tiene 256 bits aleatorios y la base de datos guarda solo su hash
  SHA-256. La ficha existe en memoria durante la sesión de terminal. Una sesión caduca tras 15
  minutos de inactividad o 8 horas desde su inicio. Cada cuenta puede tener hasta 3 sesiones
  activas; un inicio adicional se rechaza. Cerrar sesión, salir de la terminal o deshabilitar la
  cuenta invalida la sesión.
- **Reautenticación.** Las operaciones críticas exigen volver a escribir la contraseña en los 5
  minutos anteriores a la operación.
- **Permisos temporales.** Una cuenta solicita un permiso para 1 a 240 minutos. Lo aprueba otra
  cuenta que tenga `seguridad:nucleo:permiso:aprobar` y que también posea el permiso concedido.
  Nadie aprueba su propia solicitud. Aprobar, rechazar y revocar pasan todos por el guardián, a
  través de `SecurityService.approve_grant`, `reject_grant` y `revoke_grant`. La terminal no llama
  al almacén de permisos directamente, y una prueba lo comprueba escaneando el código.
  - Aprobar y rechazar la solicitud de otra cuenta exigen `seguridad:nucleo:permiso:aprobar`,
    confirmación y reautenticación reciente, con el ámbito de la empresa de la cuenta afectada.
    Revocar exige `seguridad:nucleo:permiso:revocar`, con las mismas condiciones.
  - Retirar la propia solicitud no concede nada, así que no exige permiso de aprobación ni
    reautenticación. Sí exige sesión válida y ámbito. Un aprobador que retira su propia solicitud
    tampoco se aprueba a sí mismo: solo la retira.
  - Al caducar, el permiso deja de aplicarse. Las consultas lo muestran como `expired` sin escribir
    en la base. Un permiso caducado no puede revocarse. La caducidad se vuelve a comprobar dentro de
    la escritura, para que una lectura antigua no revoque un permiso ya vencido.
  - Aprobar, rechazar o revocar es una transición condicionada: una solicitud no se resuelve dos
    veces, ni una rechazada pasa a activa. Cada decisión queda en la auditoría con la cuenta que la
    tomó en el campo `actor`.
  - Una solicitud inexistente y una solicitud de otra empresa responden igual a quien decide:
    `GRANT_NOT_AVAILABLE` («la solicitud no existe o no está disponible para esta cuenta»). Así una
    sesión válida no puede saber si un número de solicitud existe en otra empresa. El orden es:
    sesión, permiso, confirmación y reautenticación, sin ámbito; después se busca la solicitud y se
    comprueba su empresa. Una cuenta sin autoridad recibe el error de autoridad, exista o no la
    solicitud. La auditoría conserva el motivo real (`solicitud de permiso no existe: N`, o
    `SCOPE_DENIED` con `empresa_destino`) para quien revise el registro. Crear una solicitud
    (`request`) no entra en esta respuesta: sigue distinguiendo una cuenta inexistente de una ajena.
- **Guardián de operaciones.** Toda acción de la plataforma pasa por el guardián: sesión válida,
  permiso requerido y, en las operaciones críticas (`CRITICAL_PERMISSIONS` en
  `security/guard.py`), confirmación explícita y reautenticación reciente. Las denegaciones y las
  ejecuciones quedan en la auditoría como `operation.denied` y `operation.executed`. Una operación
  sin empresa indicada es de plataforma: una cuenta de empresa no la ejecuta aunque tenga el permiso.
- **Menú filtrado.** La terminal solo muestra las opciones que la cuenta puede usar. Una opción
  no permitida se rechaza igualmente si se introduce a mano.
- **Empresas.** Cada cuenta pertenece a una empresa, fijada al crearla y protegida por disparadores.
  El guardián comprueba el ámbito antes de pedir confirmación: una cuenta de empresa no actúa sobre
  otra empresa, aunque tenga el permiso. Las solicitudes de permisos temporales se comprueban igual.
  La terminal filtra la auditoría y las solicitudes por empresa.
- **Instalador.** El primer administrador se crea con un código de 128 bits, que se muestra una vez,
  se guarda como hash PBKDF2, caduca a los 30 minutos y admite cinco intentos como máximo. Completada
  la instalación, un disparador impide reabrirla.
- **Bus de eventos y auditoría.** Solo se registran eventos del catálogo cerrado, con su categoría
  (`operativo` o `seguridad`) y sin claves con apariencia de secreto. Un evento se guarda en la misma
  transacción que el cambio y se entrega después. Los fallos se reintentan y no se pierden. Cada
  consumidor se ejecuta bajo un autorizador de SQLite: puede leer y escribir en tablas que no son de
  la plataforma; no puede tocar cuentas, sesiones, permisos, instalación ni el propio bus; la
  auditoría admite solo inserciones, y solo del consumidor de auditoría. Un consumidor que intente
  otra cosa falla y se reintenta hasta la cola de fallidos. Un evento fallido solo vuelve a la cola
  por la API de la plataforma, con confirmación y reautenticación, sin borrarse y con su constancia
  en la auditoría. Quien ya lo recibió no lo recibe otra vez. Límite: la lista de tablas protegidas
  es manual; cada base de datos debe tener un único bus por proceso; y el autorizador se ha
  comprobado en Linux, no en Windows.

## Controles de la etapa 4

- **Auditoría sin conexión.** El motor no envía solicitudes al sistema evaluado. Lee un documento
  declarado y, en la terminal, un archivo local. Registrar una evaluación exige una referencia de
  autorización escrita, pero la plataforma no la verifica.
- **Permisos nuevos.** `auditoria:nucleo:evaluacion:ejecutar` y `:leer`,
  `informes:nucleo:exportacion:escribir` y `:leer`, y `mantenimiento:nucleo:diagnostico:leer`. La
  limpieza, `mantenimiento:nucleo:limpieza:ejecutar`, es crítica. El diagnóstico y la limpieza son
  solo de plataforma: una cuenta de empresa, aunque sea administradora, no las ejecuta.
- **Aislamiento entre empresas.** Evaluaciones, informes y sus historiales son de una empresa. Una
  evaluación ajena responde igual que una inexistente.
- **Inmutabilidad.** Evaluaciones, hallazgos y exportaciones no se modifican ni se borran, por
  disparadores. Si alguien los quita y altera un hallazgo, la carga lo detecta.
- **Entrada.** Documentos con JSON estricto, límite de 256 KiB y claves desconocidas rechazadas sin
  repetirlas. Los archivos deben ser regulares: los enlaces simbólicos se rechazan.
- **Informes.** Las celdas CSV que podrían ejecutarse como fórmula se neutralizan. El HTML escapa
  todos los valores y no carga recursos externos. La empresa se valida antes de tocar el disco.
- **Limpieza.** Solo borra `*.tmp` regulares dentro de `config/`, `storage/` y `reports/`. Nunca sigue
  enlaces ni toca archivos fuera de esas carpetas. Exige confirmación y reautenticación reciente.
- **Reversión de migraciones.** Se comprueba la versión de SQLite antes de cambiar nada cuando la
  reversión necesita `DROP COLUMN`.
- **Plugins.** Cuarentena, actualización y reversión pasan por la puerta de operaciones: sesión,
  permiso, ámbito de plataforma y, en las acciones críticas, confirmación y reautenticación. La
  reversión y la actualización verifican la copia del almacén (firma, integridad y versión) antes de
  cambiar nada. Un editor revocado no puede actualizar ni revertir. Detalle en
  `docs/PLUGINS_CICLO.md`.
- **Límites.** No hay verificación criptográfica de la autorización ni firma de
  informes.

## Controles de la etapa 5

- **Objetivos autorizados.** Solo se prueban orígenes `http://` o `https://` que un administrador ha
  registrado con confirmación. Un origen con credenciales, ruta, consulta, fragmento, esquema
  distinto o puerto inválido se rechaza. Las peticiones no siguen redirecciones.
- **Plan antes de enviar.** Objetivo, formulario, cuentas, variables de entorno y límites se validan
  antes de abrir la ejecución. Un plan no válido no envía nada ni deja registro.
- **Credenciales fuera de los archivos.** Las contraseñas de las cuentas sintéticas se leen del
  entorno en cada ejecución (`NATXAJO_PRUEBA_…`). Nunca se escriben en configuración, base de datos,
  registros ni informes, y el error nombra la variable, nunca su valor. La contraseña de la
  plataforma se pide sin eco o desde la entrada estándar; no se acepta como argumento.
- **Cuentas sintéticas.** El usuario debe empezar por `prueba-` o `sintetica-`, el correo debe ser de
  un dominio de prueba, y ninguna cuenta puede coincidir con una cuenta de la plataforma.
- **Matrices acotadas.** Valores fijos de prueba y longitudes límite. No se generan contraseñas
  candidatas ni variantes, y no hay fuerza bruta ni credential stuffing. El límite de frecuencia hace
  como mucho diez intentos incorrectos y se detiene en el primer bloqueo.
- **Límites de ejecución.** Presupuesto de peticiones (500 como máximo), concurrencia (4, también en los
  trabajos con credencial), pausa (5 s),
  tiempo máximo por petición (30 s) y cancelación cooperativa con Ctrl+C.
- **Respuestas acotadas.** El cuerpo de respuesta se limita a 256 KiB. Los motivos son textos fijos o
  códigos HTTP, nunca fragmentos del cuerpo. Las cookies se analizan por atributos, sin guardar sus
  valores.
- **Permisos.** Registrar objetivos y ejecutar pruebas son operaciones críticas: exigen confirmación y
  reautenticación reciente. Exportar informes requiere `pruebas:nucleo:informe:escribir`, y las
  lecturas, `pruebas:nucleo:resultado:leer`.
- **Persistencia añadir-solo.** Objetivos, ejecuciones, resultados y exportaciones no se modifican ni
  se borran (disparadores de la migración 14).
- **Informes verificables.** Cada exportación registra su SHA-256 y su tamaño. El CSV neutraliza las
  fórmulas y el HTML escapa todo el contenido.
- **Auditoría.** Eventos `pruebas.objetivo_registrado`, `pruebas.ejecucion_iniciada`,
  `pruebas.ejecucion_terminada` y `pruebas.informe_exportado`, sin secretos.

- **Resolución DNS fijada.** Las conexiones van siempre a una dirección fijada al inicio de la ejecución.
  Antes de cada petición se vuelve a resolver el nombre; si ninguna dirección coincide con las fijadas, la
  ejecución se detiene (`CambioDnsError`). Un fallo transitorio de resolución solo afecta a esa petición.
- **Arrendamiento y recuperación.** Cada ejecución renueva su arrendamiento cada 30 s. `requests recover`
  solo cierra las ejecuciones cuyo arrendamiento lleva más de 10 min sin renovarse, con confirmación y
  reautenticación. Las cierra como `cancelada` con motivo `interrumpida_recuperada` y deja un evento; no
  borra resultados.
- **Cabeceras, TLS y tiempos.** Solo leen respuestas del objetivo registrado. `security timing` compara
  medianas de cinco muestras por caso.

- **Política de destinos.** Solo se prueban direcciones de bucle local y privadas. Las públicas y de espacio compartido requieren una excepción autorizada con motivo, registrada en una tabla inmutable. Las multicast, reservadas, de enlace local y no especificadas nunca se admiten. La política se evalúa al registrar, antes de cada ejecución y en cada petición, así que un cambio de DNS no la salta.
- **Autoridades propias.** Una autoridad solo se usa para su origen. Una configuración inválida impide la ejecución; nunca se degrada a una verificación más débil.
- **Editor de formularios.** Lo que se guarda se valida con el parser del motor. Antes de reemplazar el archivo se guarda una copia, la escritura es atómica y se comprueba que el archivo no cambió justo antes. Guardar es una acción crítica. La vista previa no envía nada.
- **PATH de usuario en Windows.** El instalador solo modifica el PATH del usuario, nunca el del sistema, y solo quita la entrada que él mismo añadió. Sin validar en Windows.

## Controles de la etapa 5.2 (campos personalizados)

- **Etiquetas, nombres y opciones son datos.** Se validan en longitud y en caracteres de control, se guardan
  como texto y la interfaz los escribe solo como texto (`textContent`). Una etiqueta con HTML no se ejecuta.
  Una prueba automática comprueba que los scripts del editor no usan `innerHTML`, `insertAdjacentHTML`,
  `document.write` ni `eval`.
- **Opciones manipuladas.** Un valor enviado solo es válido si es exactamente una de las opciones del campo. Las
  opciones con caracteres de control, repetidas por valor o por etiqueta, o con un predeterminado que no es una
  de ellas, se rechazan al cargar el archivo.
- **Nombres reservados.** Un campo no puede usar el nombre de identidad, contraseña, un campo adicional, el token
  CSRF o el código MFA. Tampoco puede repetir otro campo.
- **Límites de tamaño.** Como máximo 20 campos y 50 opciones por campo. Etiquetas de hasta 80 caracteres, textos
  de hasta 1000. Un número por encima de 15 dígitos enteros o 6 decimales se rechaza. Los números y las fechas
  solo admiten dígitos ASCII: `\d` aceptaba otros alfabetos y se corrigió en esta etapa.
- **Contraseña en formularios GET.** Bloqueada por defecto. Un formulario con credenciales (contraseña o código MFA)
  no admite `GET`: se rechaza al cargar, al guardar y antes de ejecutar, sin excepción administrativa. Los campos
  personalizados sensibles aún no están marcados como tales.
- **Petición HTTP interactiva.** Los valores se descartan al cancelar, al no estar disponible el servidor y tras el
  envío, también si el envío falla. La redacción cubre el cuerpo, la ubicación y las cabeceras mostradas. Las cookies y
  la cabecera `Authorization` no se muestran. La auditoría declara método, confirmación y código, sin valores.
- **Campos desactivados.** Nunca se envían, aunque figuren en el mapa de valores de una solicitud. Una solicitud
  con un identificador que el formulario no declara se rechaza antes de enviar nada.
- **Sin inventar valores reales.** Los valores de prueba son fijos y sintéticos. El servidor de laboratorio solo
  valida reglas propias de prueba.
- **Migración sin pérdida.** Un archivo de versión 1 se lee sin cambios. Un archivo que no usa funciones de la
  versión 2 se escribe en versión 1. La versión nunca baja al guardar.

## Controles de la etapa 7

- **Cambio de contraseña propia.** Disponible en la CLI (`natxajo accounts password change --confirmar`),
  en la terminal (opción 36, «Cambiar mi contraseña») y en la GUI (botón «Cambiar mi contraseña»). Exige
  sesión válida, la contraseña actual, la nueva y su repetición, y confirmación. Solo cambia la cuenta de
  la sesión: no admite cuenta destino y no concede ningún permiso. Una contraseña actual incorrecta cuenta
  como intento fallido del bloqueo y da el mismo mensaje genérico que el acceso. Al cambiar, se cierran
  todas las sesiones de esa cuenta y ninguna otra. El cambio, el cierre de sesiones y el evento
  `account.password_changed` van en una sola transacción: si una parte falla, no cambia nada.
  **Reautenticación:** la contraseña actual es la reautenticación de esta operación. Se verifica en el
  mismo instante del cambio, con el contador de intentos del inicio de sesión. No se exige una reautenticación
  reciente previa (`reauth_at`), porque repetiría esa comprobación. Una sesión caducada por inactividad, caducada
  en absoluto o revocada no cambia la contraseña (`tests/test_reautenticacion_cambio_propio.py`).
- **Auditoría sin operaciones exitosas huérfanas.** Si no se puede registrar el fallo de una restauración,
  de una exportación de informe o de un rechazo de plugin, el error original llega al llamador y la anotación
  fallida queda en el log del proceso. Si no se puede registrar una restauración de configuración, la
  configuración vuelve a la versión anterior. La limpieza de temporales registra su inicio antes de borrar:
  si ese registro falla, no se borra nada. Si el resultado no se puede registrar después de borrar, se informa
  como error, nunca como éxito, y un temporal borrado no se recupera (ver `docs/MANTENIMIENTO.md`).
- **Copias de formularios.** Cada copia se vuelve a leer y debe coincidir con el archivo anterior. Un
  guardado que no llega a cambiar el archivo borra su copia. El resultado indica cuántas copias hay y avisa
  a partir de 50. No se borra ninguna copia automáticamente.
- **Pruebas que dependen de la plataforma.** Las de enlaces simbólicos se omiten solo si este usuario no
  puede crearlos. Las de permisos POSIX (0600 y 0700) se omiten fuera de POSIX. Ninguna se omite por el
  nombre del sistema sin esa comprobación.

## Qué NO está implementado

- **Autenticación de dos factores (MFA).** No implementada. El diseño preliminar, con las decisiones
  D1–D12, está en `docs/DISENO_MFA.md`. Esa aprobación no autoriza todavía su implementación.
- **HTTPS.** La interfaz HTTP solo escucha en loopback. HTTPS para despliegues en red está planificado
  en `docs/PLANIFICACION_HTTPS.md`, sin implementar.
- **TLS.** `security tls` verifica contra el almacén de confianza del sistema, o contra la autoridad propia configurada para un origen concreto (`autoridades.json`). Nunca se desactiva la verificación. Las cabeceras, el TLS y los tiempos solo se comprueban en objetivos registrados.
- **Instalación y habilitación de plugins desde la terminal.** No existen: solo se hacen por la API.
  La cuarentena, la actualización y la reversión sí se pueden hacer desde la terminal (opciones 29 a
  33).
- **Aislamiento de módulos.** No hay procesos separados, límites de recursos ni sandbox. Ningún
  módulo se ejecuta todavía, así que los permisos que un módulo declara no se aplican a ningún
  código. Los permisos de las operaciones de la plataforma sí se aplican. Cuando exista ejecución
  de módulos o plugins, la separación en carpetas o módulos no bastará: se documentará qué
  aislamiento real del sistema operativo se aplica.
- **Ejecución de plugins.** Habilitar un plugin solo registra su estado. No hay procesos separados
  ni límites de recursos. Cuando exista ejecución, se documentará el aislamiento real del sistema
  operativo que se aplica.
- **Multiempresa (parcial).** Las empresas no tienen aplicaciones ni entornos propios: comparten la
  base de datos, el almacenamiento y el conjunto de versiones de la plataforma. La API interna del
  kernel, sin token, no comprueba el ámbito; esa comprobación llega con la etapa 8. Los detalles
  están en `docs/AUDITORIA_ETAPA_2.md`, sección 5 (P-01): una API sin token puede crear
  administradores, cambiar contraseñas sin la anterior y activar versiones. La terminal no la usa sin
  el guardián. Dentro de un mismo proceso, ninguna API interna es una frontera de seguridad: la
  frontera real llegará con la ejecución de módulos o plugins en un proceso separado (etapa 8).
- **Confianza dentro del proceso (P-01).** Las escrituras internas de editores y de revisiones
  (`TrustStore._insert`, `TrustStore._revoke`, `ReviewLog.record`) no exigen token. Código que
  comparta el proceso y tenga una conexión puede usarlas. Las vías protegidas son
  `register_publisher`, `revoke_publisher` y `record_review`. Ver `docs/AUDITORIA_ETAPA_2.md`,
  sección 5.
- **Cifrado de datos sensibles.** La base de datos y las copias están en texto plano. Solo las
  contraseñas se guardan como hash; cuentas, roles, sesiones y auditoría no están cifrados.
- **Integridad de la auditoría.** Los eventos y las revisiones de plugins son inmutables por
  disparadores SQL (migración 12). No están encadenados ni firmados: quien pueda escribir en la base
  de datos puede eliminar los disparadores y alterar los eventos sin que quede rastro.
- **Primer administrador.** El código de instalación se muestra en la misma terminal. Quien pueda
  ver esa terminal durante la instalación puede completarla. No hay un canal externo para entregar el
  código. El límite de cinco intentos es por código: cada ejecución emite uno nuevo. La protección
  contra la adivinación es la entropía del código (128 bits).
- **Gestión de cuentas desde la terminal.** La terminal permite crear cuentas en la empresa de la
  sesión, crear y listar empresas (solo la plataforma), y solicitar, aprobar o rechazar permisos
  temporales dentro del ámbito de la empresa. Revocar permisos, deshabilitar cuentas, cambiar roles
  y cambiar contraseñas solo están en la API (`kernel.security`).
- **Recuperación de acceso.** Un administrador puede autorizar la recuperación de otra cuenta con un código
  de un solo uso (`docs/RECUPERACION_CONTRASENA.md`). Nadie autoriza la suya. Un administrador
  único puede recuperarse solo con la clave que haya generado antes (`docs/CLAVE_RECUPERACION.md`); sin ella no hay
  forma de recuperar la cuenta desde la plataforma. No hay borrado de cuentas; solo se deshabilitan.
- **Desbloqueo.** No hay desbloqueo manual. Una cuenta bloqueada vuelve a estar disponible cuando
  caduca el bloqueo. El bloqueo es por cuenta: cualquiera con acceso a la terminal puede bloquear
  una cuenta conocida provocando cinco fallos.
- **Configuración: restauración.** Solo se restaura con `kernel.configuration_service.restore`, que
  pasa por el guardián: permiso crítico de plataforma, confirmación, reautenticación y registro
  `configuration.restored`. `ConfigurationManager.restore` es la vía interna que usa ese servicio.
  No hay reversión desde el historial: sus archivos no tienen manifiesto, así que no superan la
  verificación de copias.
- **Cambio de roles.** `kernel.security.change_roles` pasa por el guardián: solo la plataforma, con
  confirmación y reautenticación. Una empresa no concede roles, ni siquiera dentro de su empresa.
  `set_roles` es la vía interna: registra el actor que se le indique, pero no comprueba quién la
  pide.
- **Alta de cuentas.** La terminal crea cuentas a través del guardián (permiso, ámbito,
  confirmación y reautenticación). `create_account` es la vía interna del instalador y de las
  pruebas, y no comprueba quién la pide.
- **Copias de la base de datos.** `BackupManager.restore` sigue sin llamadores. La base solo se
  restaura por `kernel.restauracion`. Los nombres de las copias llevan el instante con microsegundos.
  Si el nombre ya existe, la copia nueva toma el siguiente número (`-2`, `-3`…) con creación
  exclusiva: nunca sobrescribe una copia ni su manifiesto, y un fallo al crear solo borra lo que
  esa llamada reservó. Un manifiesto que nombra otra copia no supera la verificación (ver
  `docs/MANTENIMIENTO.md`).
- **Trazabilidad del actor.** Los cambios de estado y de contraseña de la API interna no registran
  quién los hizo.
- **Huella de evaluaciones.** La evaluación guarda la huella del documento, no el documento. La
  huella no se recalcula al cargarla; la integridad descansa en la inmutabilidad de `audit_runs`
  (disparadores).
- **Coste de inicio.** Cada comprobación de contraseña tarda unos 0,1 s con los parámetros por
  defecto en el entorno de desarrollo. Las pruebas usan 1 000 iteraciones; ese valor no debe usarse
  en producción.

## Permisos de archivos

Los datos de ejecución (`config/`, `storage/`) se crean con los permisos por defecto del sistema
operativo. En Windows conviene restringir el acceso a la carpeta del proyecto a la cuenta que
ejecuta la plataforma.
