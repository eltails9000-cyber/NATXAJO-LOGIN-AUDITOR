# Motor de pruebas HTTP y formularios (etapa 5)

Este documento describe lo que el motor hace hoy, cómo configurarlo y qué queda fuera. Es un
instrumento de **auditoría defensiva**: comprueba cómo responde un servidor de prueba autorizado
ante formularios de autenticación con cuentas sintéticas. No sirve para atacar sistemas ni para
probar contraseñas reales.

## Alcance

El motor solo opera contra **objetivos registrados** (orígenes `http://` o `https://` que un
administrador ha dado de alta con confirmación). Cualquier otro origen se rechaza antes de abrir
una conexión.

Lo que hace:

- Envía peticiones POST de formularios (y GET de la página para leer un token CSRF) a un objetivo
  registrado, con las cuentas sintéticas configuradas.
- Clasifica cada respuesta (aceptada, rechazada, bloqueada, error o inconsistente) y la compara con
  lo esperado.
- Mide el tiempo de cada petición y registra el código HTTP.
- Guarda cada ejecución y sus resultados en la base de datos, y exporta informes verificables.

Lo que **no** hace (ver la última sección): no sigue redirecciones, no desactiva la verificación TLS, no
genera contraseñas candidatas, no hace fuerza bruta ni credential stuffing, y no lee contraseñas
desde ficheros de configuración.

## Arranque

Desde la carpeta del proyecto, con Python 3.11 o superior:

```text
python main.py forms list --usuario admin
natxajo.cmd forms list --usuario admin         (CMD, en la carpeta del proyecto)
.\natxajo.ps1 forms list --usuario admin       (PowerShell 5.1 o 7)
```

`natxajo` también está registrado como comando si el paquete se instala (`pip install .`). La
contraseña se pide sin eco. Para automatizar, `--contrasena-desde-entrada` la lee de la entrada
estándar (una línea). No se acepta la contraseña como argumento ni como variable de entorno, para que
no quede en el historial de la consola.

## Configuración

Los archivos viven en `config/pruebas/` (carpeta ignorada por git). Todos son JSON con
`"version": 1`. Ningún archivo es obligatorio: sin ellos no hay formularios ni cuentas, y los
límites toman sus valores por defecto.

### Formularios (`formularios.json`)

```json
{
  "version": 1,
  "formularios": [
    {
      "id": "login",
      "tipo": "usuario_contrasena",
      "ruta": "/login",
      "campos": {"identidad": "usuario", "contrasena": "clave"},
      "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
      "extra": {},
      "csrf": {"campo": "csrf_token", "pagina": "/login"},
      "respuesta": {
        "exito": ["Bienvenido"],
        "fallo": ["Credenciales incorrectas", "es obligatorio", "no es válido"],
        "bloqueo": ["Demasiados intentos"],
        "ruta_login": "/login"
      }
    }
  ]
}
```

- `tipo`: `usuario_contrasena`, `correo_contrasena`, `nombre_usuario_contrasena`,
  `identificador_contrasena` o `usuario_contrasena_mfa`. El tipo `usuario_contrasena_mfa` exige el
  bloque `mfa`.
- `campos`: nombre real de los campos de identidad y contraseña en la aplicación. Son configurables
  para adaptarse a cada aplicación de prueba.
- `longitudes`: mínimo y máximo de cada campo. Las matrices de longitud usan estos valores.
- `extra`: campos fijos que se envían en cada petición (texto corto).
- `csrf`: nombre del campo oculto y página donde aparece el token. El motor lo lee antes de cada
  envío.
- `mfa`: campo del código, ruta del segundo factor y marcador de la página de desafío.
- `respuesta`: marcadores de texto. `exito` y `fallo` se buscan en el cuerpo; `bloqueo` indica un
  control del servidor; `ruta_login` es la ruta del formulario (una redirección a ella es un rechazo).

### Campos personalizados y método de envío (versión 2)

Un formulario puede declarar campos adicionales, cada uno con su tipo, su obligatoriedad y sus restricciones,
y el método de envío: `POST` (por defecto) o `GET`. Estas funciones
requieren `"version": 2`. Un archivo que no las usa sigue siendo de versión 1 y no cambia de forma; un archivo de
versión 1 que las contenga se rechaza con un mensaje que lo indica.

```json
{
  "id": "registro",
  "metodo": "POST",
  "campos_personalizados": [
    {"id": "edad", "nombre": "edad", "etiqueta": "Edad", "tipo": "numero",
     "obligatorio": true, "activo": true, "orden": 0, "minimo": "18", "maximo": "99"},
    {"id": "ciudad", "nombre": "ciudad", "etiqueta": "Ciudad", "tipo": "seleccion",
     "obligatorio": false, "activo": true, "orden": 1,
     "opciones": [{"valor": "a", "etiqueta": "Ciudad A"}, {"valor": "b", "etiqueta": "Ciudad B"}]}
  ]
}
```

| Clave | Obligatoria | Significado |
|---|---|---|
| `id` | sí | Identificador estable (minúsculas, números y guiones). No depende de la etiqueta. |
| `nombre` | sí | Nombre del campo en la solicitud. Sin repetir, y distinto de los campos de identidad, contraseña, adicionales, token y MFA. |
| `etiqueta` | sí | Texto visible, de 1 a 80 caracteres, sin caracteres de control. Se trata como dato, nunca como HTML. |
| `tipo` | sí | `texto`, `correo`, `numero`, `seleccion`, `fecha` o `booleano`. |
| `obligatorio` | sí | `true` o `false`. |
| `activo` | no (por defecto `true`) | Un campo desactivado no se envía, no se valida frente a valores y no genera casos. Sus límites siguen comprobándose al cargar el archivo. |
| `orden` | sí | Entero único de 0 a 999. Define el orden de la lista. |
| `predeterminado` | no | Valor de la línea base. Debe cumplir el tipo y los límites del campo. |
| `longitud_minima`, `longitud_maxima` | no | Solo en `texto`. De 0 a 1000. |
| `minimo`, `maximo` | no | Solo en `numero`. Decimales escritos como texto, con punto: `"18"`, `"0.5"`. |
| `fecha_minima`, `fecha_maxima` | no | Solo en `fecha`. Formato `AAAA-MM-DD`. |
| `opciones` | sí en `seleccion` | De 1 a 50 pares `{"valor", "etiqueta"}`. Sin valores ni etiquetas repetidos. |

Un formulario admite como máximo 20 campos. Cualquier clave que no corresponda al tipo es un error, no se ignora.

**Validación por tipo**

| Tipo | Valor válido |
|---|---|
| `texto` | Dentro de los límites de longitud y sin caracteres de control. |
| `correo` | Formato `usuario@dominio.ext`. Acepta etiquetas con `+`, `.` y subdominios; rechaza espacios y arrobas dobles. Solo caracteres ASCII: no admite direcciones internacionales. |
| `numero` | Decimal con punto y solo dígitos ASCII, sin notación científica, dentro de mínimo y máximo. `0` es un valor válido. |
| `seleccion` | Exactamente uno de sus valores. Sin normalizar mayúsculas ni espacios. |
| `fecha` | Fecha real en `AAAA-MM-DD` (rechaza 30 de febrero), dentro de sus límites. |
| `booleano` | Exactamente `true` o `false`. `false` es un valor, no una ausencia. |

**Semántica de obligatorio y opcional**

- Un valor tiene tres estados: **ausente** (no se envía), **vacío** (se envía `""`) o **con valor**.
- Un campo **obligatorio** debe estar presente y no vacío.
- Un campo **opcional** puede estar ausente o vacío sin error. Si tiene valor, debe cumplir su tipo.
- Un opcional **omitido** no se envía como valor vacío, salvo que tenga un predeterminado.
- Un campo **desactivado** no existe para la prueba.

**Cómo se envía**

- `texto`, `correo` y `seleccion` se envían tal cual. `numero` y `fecha` en su notación canónica. `booleano` como `true` o `false`.
- Con `"metodo": "GET"`, los campos van en la cadena de consulta y no hay cuerpo. Un formulario con credenciales no admite `GET` (ver la protección más abajo).
- **Protección GET:** la contraseña y el código MFA son campos sensibles. Un formulario que los declara y usa `GET` se rechaza al cargar, al guardar y antes de ejecutar, con el motivo «GET enviaría la contraseña en la URL; use POST». No hay excepción administrativa.
- **Cambio incompatible:** un formulario de la etapa 5.2 con `GET` y credenciales ya no carga, y con él se para todo el archivo `config/pruebas/formularios.json`. Cámbielo a `POST` para volver a usarlo.
- Un campo personalizado con un secreto no se marca como sensible todavía; ver «Pendiente».

**Suite `custom-fields`**

`forms test --suite custom-fields` (o `test suites run custom-fields`) y el botón de la GUI generan un caso global `formulario-valido` con la línea base completa, y, para cada campo activo, un caso por propiedad:

- obligatorio ausente u obligatorio vacío;
- opcional omitido u opcional vacío;
- valor válido;
- según el tipo: `false` (booleano), `0` (número), valor de tipo incorrecto, valor fuera de límites o una opción no permitida.

El caso `formulario-valido` se espera aceptado si todos los campos activos cumplen su declaración. Cada caso de campo cambia un único campo sobre una línea base válida; nunca se combinan fallos, así que el número de casos crece en línea con los campos (como máximo ocho por campo activo, más el caso global). La expectativa de cada caso sale de la declaración del campo, no de una lista escrita a mano.

Con muchos campos, la matriz puede superar `max_solicitudes` (100 por defecto; el máximo es 500). Los casos que no caben quedan `SKIPPED` con motivo de presupuesto; subir el presupuesto los ejecuta.

Un opcional omitido se espera **aceptado**: su omisión no es, por sí misma, un fallo. Si el servidor rechaza una solicitud que cumple la declaración, el caso es **FAIL** con el motivo «se esperaba aceptada y el servidor respondió rechazada», seguido del motivo de la respuesta: es una diferencia entre la declaración y el servidor que conviene revisar.

Las suites de siempre (`validation`, `format`, `credentials`, `synthetic-accounts`) no cambian: usan la línea base de los campos obligatorios, que se rellena con un valor válido de prueba o con su predeterminado.

### Cuentas sintéticas (`cuentas.json`)

```json
{
  "version": 1,
  "cuentas": [
    {
      "id": "a",
      "usuario": "prueba-a",
      "variable_contrasena": "NATXAJO_PRUEBA_CONTRASENA_A",
      "variable_mfa": "NATXAJO_PRUEBA_MFA_A",
      "correo": "prueba-a@example.com"
    }
  ]
}
```

- El usuario debe empezar por `prueba-` o `sintetica-`, y el correo debe ser de un dominio de
  prueba (`example.com`, `example.org`, `example.net`, `*.invalid` o `*.test`).
- La contraseña **no está en el archivo**. Se lee del entorno en cada ejecución, con el nombre de
  la variable declarado (`NATXAJO_PRUEBA_…`). Si falta, la ejecución se rechaza antes de enviar nada
  y el mensaje nombra la variable, nunca su valor.
- `variable_mfa` es el código de prueba del segundo factor. Solo lo usan las pruebas MFA.
- Un usuario igual a una cuenta de la plataforma se rechaza: las cuentas reales no se usan.

### Límites (`limites.json`)

| Clave | Por defecto | Mínimo | Máximo | Qué controla |
|---|---|---|---|---|
| `max_solicitudes` | 100 | 1 | 500 | Peticiones por ejecución (incluye las GET de token) |
| `max_cuentas` | 10 | 1 | 50 | Cuentas sintéticas por ejecución |
| `concurrencia` | 1 | 1 | 4 | Peticiones simultáneas. También aplica a los trabajos con credencial de continuidad, cada hilo con su propia conexión a la base (ver `docs/seguridad.md`) |
| `pausa_ms` | 0 | 0 | 5000 | Pausa antes de cada envío |
| `timeout_s` | 5 | 0.5 | 30 | Tiempo máximo por petición |
| `max_intentos` | 6 | 1 | 10 | Intentos del procedimiento de límite de frecuencia |

Un valor fuera de rango es un error de configuración que nombra el campo.

### Autoridades propias para TLS (`autoridades.json`)

Opcional. Sirve para laboratorios que usan una autoridad interna. Sin este archivo, `security tls` verifica
contra el almacén de confianza del sistema.

```json
{
  "version": 1,
  "autoridades": [
    {"origen": "https://127.0.0.1:8443", "archivo": "ca-laboratorio.pem"}
  ]
}
```

- `origen`: origen `https` canónico. La autoridad se usa solo para ese origen; el resto sigue usando el almacén del sistema.
- `archivo`: nombre simple dentro de `config/pruebas/` (sin rutas), en PEM. Puede contener la cadena de la autoridad.
- La verificación de cadena y de nombre sigue activa. No hay ninguna opción para desactivarla.
- Una configuración inválida impide la ejecución: origen `http`, archivo inexistente o no PEM, o un origen repetido. Nunca se cae a una verificación menos estricta.
- Los errores TLS dan su causa en castellano: certificado caducado, todavía no válido, autofirmado, autoridad desconocida o nombre que no coincide.
- `security tls` indica si usó la autoridad propia o el almacén del sistema.

### Objetivos y cuentas por línea de comandos

```text
natxajo targets add http://127.0.0.1:8080 --autorizacion "Laboratorio local, propietario: equipo de QA" --confirmar
natxajo targets list
natxajo accounts list
```

## Comandos

Todos piden usuario y contraseña. Los comandos marcados con **(crítico)** ejecutan pruebas activas
o cambian la lista de objetivos: exigen `--confirmar` y reautenticación con la misma contraseña.

| Comando | Qué hace | Crítico |
|---|---|---|
| `forms list` | Formularios configurados | |
| `forms inspect <id>` | Campos, longitudes, CSRF, MFA y reglas | |
| `forms validate <id>` | Cuentas, variables de entorno, código MFA y declaración del token CSRF (sin red) | |
| `forms discover --url <página>` | Lee una página de un objetivo registrado con una petición GET y describe sus formularios: método, destino, campos, cabeceras, cookies y desafíos humanos. No envía credenciales | sí |
| `forms test --suite validation\|format\|login-validation` | Suite de formulario | sí |
| `auth test --suite credentials\|synthetic-accounts` | Credenciales y cuentas | sí |
| `auth policy inspect` | Longitudes declaradas del formulario (sin red) | |
| `auth mfa test` | Primer factor, código incorrecto y código de prueba | sí |
| `auth sessions inspect` | HttpOnly, Secure y SameSite de las cookies | sí |
| `security rate-limit test` | Intentos incorrectos hasta observar bloqueo (con tope) | sí |
| `security csrf test` | Envío sin token, con token incorrecto y con token válido | sí |
| `security response-check` | Misma respuesta para cuenta existente e inexistente | sí |
| `security headers` | Cabeceras de la página de login: CSP, nosniff, encuadre, Referrer-Policy y HSTS (solo con HTTPS) | sí |
| `security tls` | Certificado verificado con el almacén del sistema, protocolo TLS y días hasta su caducidad (solo HTTPS) | sí |
| `security timing` | Mediana de cinco muestras: cuenta existente frente a inexistente | sí |
| `requests history [--limite N]` | Ejecuciones registradas | |
| `requests inspect [--run ID]` | Resultados de una ejecución (por defecto, la última cerrada) | |
| `requests recover` | Cierra como `cancelada` las ejecuciones cuyo arrendamiento lleva más de 10 min sin renovarse. No borra resultados | sí |
| `reports generate [--run ID]` | Informe en JSON, CSV, HTML y TXT | |
| `reports export --format json\|csv\|html\|txt [--run ID]` | Informe en un formato | |
| `reports verify` | Compara cada informe exportado con su huella registrada | |
| `test suites list` | Suites y procedimientos | |
| `test suites run <suite>` | Ejecuta cualquier suite (por ejemplo, `login-validation`) | sí |
| `targets list` | Objetivos registrados | |
| `targets add <URL> --autorizacion TEXTO [--excepcion-publica MOTIVO --referencia REF --dias N --evidencia SHA256]` | Registra el origen de una URL completa; la ruta se indica aparte, como endpoint. `--autorizacion` es la autorización del propietario (10 a 300 caracteres), que queda en la auditoría. Un destino público exige además la declaración: `--excepcion-publica` es su motivo y `--referencia` es obligatoria | `add` sí |
| `targets estado <origen>` | Muestra la declaración y la verificación técnica por separado | |
| `targets allow-public <origen> --motivo MOTIVO --referencia REF` | Declara la autorización de un objetivo ya registrado | sí |
| `targets revocar <origen> --motivo MOTIVO` | Revoca la declaración vigente: las peticiones siguientes se detienen | sí |
| `targets verificar iniciar <origen> --metodo dns_txt` o `http_token` | Crea un desafío y muestra su token una sola vez. No contacta el destino | sí |
| `targets verificar completar <origen> --desafio ID` | Comprueba el desafío. Con `http_token` contacta el destino y exige `--contacto-confirmado` | sí |
| `accounts list` | Cuentas sintéticas y si sus variables están definidas | |

Opciones comunes: `--formulario <id>` (por defecto `login`, o `mfa` en `auth mfa test`),
`--objetivo <origen>` (obligatorio si hay varios objetivos), `--cuenta <id>` (repetible; sin él,
`synthetic-accounts` usa todas las cuentas configuradas, las demás suites la primera, y los
procedimientos una sola; los procedimientos aceptan un único `--cuenta`), `--json`.

## Resultados

Cada caso produce un resultado estructurado con código HTTP, duración, tipo de formulario,
identificador del caso, cuenta y motivo.

| Resultado | Significado |
|---|---|
| `PASS` | El servidor se comportó como se esperaba. |
| `FAIL` | El servidor se comportó de forma distinta a la esperada, o la respuesta es inconsistente. Es un hallazgo. |
| `BLOCKED` | Un control del servidor bloqueó la solicitud (429, 423 o un marcador de bloqueo). |
| `ERROR` | Fallo técnico: conexión, tiempo máximo, error 5xx o 404, o no poder leer la página del formulario (por ejemplo, el token CSRF). |
| `SKIPPED` | El caso no se ejecutó: presupuesto agotado, cancelación o un prerrequisito no cumplido. |

Códigos de salida de la CLI: `0` correcto y sin FAIL ni ERROR; `1` hay resultados FAIL o ERROR (o un
informe alterado o ausente en `reports verify`); `2` uso incorrecto o plan no válido; `3` autorización, sesión
o confirmación denegada; `4` error técnico, ejecución cancelada, interrupción o ejecución detenida por
verificación humana (sus casos restantes no se evaluaron, así que nunca sale como `0`).

### Límites del motor de respuesta

- **Cuerpo de respuesta**: se leen como máximo 256 KiB (`MAX_CUERPO_BYTES`). Si una respuesta 2xx supera ese
  tamaño y no contiene el marcador de éxito dentro de lo leído, el caso sale `FAIL` con el motivo «cuerpo mayor
  de 256 KiB»: no se puede afirmar que el marcador falte, porque el resto del cuerpo no se leyó. Un marcador de
  éxito o de fallo visible dentro de lo leído se clasifica igual que siempre.
- **Cookies de sesión**: para las peticiones siguientes de un mismo caso se conservan como máximo 32 cookies
  (`MAX_COOKIES_SESION`), 4096 bytes por valor (`MAX_VALOR_COOKIE`) y 8192 bytes entre nombres y valores
  (`MAX_BYTES_COOKIES`). Una cookie que excede esos límites no se guarda, pero sí aparece en el resultado, con sus
  atributos. Actualizar una cookie ya guardada siempre es posible.
- **Plazo total**: el tiempo máximo (`timeout_s`) cubre la petición entera: conexión, handshake TLS, cabeceras y
  cuerpo. Un temporizador corta cada socket en cuanto se abre y sigue cortándolo al cumplirse el plazo; el caso
  queda con el motivo «tiempo máximo de la petición agotado». Antes, cada operación de socket tenía su propio
  plazo, y un servidor que enviaba un byte por intervalo podía retener la conexión mucho más allá del máximo.
  Lo mismo vale para `informe_tls`, que antes solo tenía el timeout por operación. Un socket abierto después del
  plazo se corta en el acto.
  - El socket TLS se registra en el plazo antes del handshake, que se hace por separado (`do_handshake_on_connect`
    desactivado). Antes, al envolver el socket, el plazo perdía la referencia y el handshake solo tenía su timeout
    por operación. Con un plazo de 0,5 s y una conexión de 0,4 s, un handshake mudo tardaba 0,9 s; ahora tarda 0,5 s.
  - Cortar un socket TLS se hace con el shutdown del socket de transporte. El de `SSLSocket` anula antes su objeto
    TLS, y un envío concurrente en ese instante habría escrito datos sin cifrar.
  - Las pruebas usan servidores locales reales de loopback y una conexión retrasada de forma determinista. En
    Windows no se ha ejecutado: no se afirma que el corte de un socket bloqueado funcione igual allí.
- **Carpeta de informes**: se crea con permisos 0700 y cada archivo con 0600 (en POSIX). En Windows el modo se
  ignora y no se verifica.

## Control de la ejecución

- **Presupuesto**: al agotarse, los casos restantes quedan `SKIPPED` con su motivo.
- **Concurrencia y pausas**: aplicadas por el motor antes de cada petición. Los trabajos con credencial de
  continuidad usan la concurrencia configurada; cada hilo del grupo cierra su conexión a la base al terminar
  cada caso.
- **Cancelación**: durante una ejecución, Ctrl+C solo solicita la cancelación. El motor no envía más
  peticiones, una pausa en curso termina de inmediato y la ejecución se cierra como `cancelada` con los
  resultados ya evaluados. Una petición en curso termina o expira según `timeout_s`. Ctrl+C no fuerza
  la salida: pulsarlo otra vez solo vuelve a pedir la cancelación. Fuera de una ejecución, Ctrl+C
  interrumpe la CLI con código 4.
- **Ejecución registrada**: se abre (con su evento de auditoría) antes de la primera petición y se
  cierra con sus resultados. Si el proceso se detiene a mitad, la ejecución queda abierta hasta que `requests recover`
  la cierre como `cancelada`; los resultados ya guardados se conservan.
- **Plan validado antes de empezar**: objetivo, formulario, cuentas, variables de entorno y límites
  se comprueban antes de abrir la ejecución. Un plan no válido no deja rastro en la base de datos.

## Permisos y auditoría

- Registrar un objetivo, ejecutar pruebas y exportar informes son permisos de la plataforma
  aplicados por el guardián del núcleo. Por defecto, solo el rol `administrador` los tiene.
- Los roles `operador` y `auditor` pueden leer formularios, cuentas (sin valores), ejecuciones e
  informes verificados.
- Las operaciones críticas exigen confirmación explícita y reautenticación reciente.
- Eventos de auditoría: `pruebas.objetivo_registrado`, `pruebas.ejecucion_iniciada`,
  `pruebas.ejecucion_terminada` (con recuentos por resultado) y `pruebas.informe_exportado` (con la
  huella del informe). Ninguno contiene contraseñas, códigos MFA, cookies ni cuerpos de respuesta.
- Caducidad: `pruebas.autorizacion_caducada` se registra una sola vez por declaración, la primera vez que una
  operación observa que caducó (ejecución, inicio o finalización de la verificación, revocación o una petición en
  curso). La fila en `http_authorization_expirations` tiene la misma clave, así que no hay duplicados. Ningún
  proceso la registra por tiempo: si nadie intenta usar la declaración, no hay evento.
- Trazabilidad de destinos públicos: `pruebas.autorizacion_verificada` incluye el `verificacion_id`, y
  `pruebas.ejecucion_con_destino_publico` incluye la autorización, la verificación y la caducidad (`expira_en`)
  que permitieron contactar el destino público. Así la ejecución se enlaza con la declaración y la verificación
  que la justificaron, solo con la auditoría.

## Informes y verificación

Un informe contiene la cabecera de la ejecución, los totales por resultado, la metodología y cada
caso con su código, duración y motivo. **No contiene** contraseñas, códigos MFA, valores de cookies,
tokens CSRF ni cuerpos de respuesta: ninguno de esos datos se guarda.

- Cada exportación se guarda en `reports/pruebas/` como `<ejecución>-<identificador único>.<formato>`.
- CSV neutraliza las celdas que empiezan por `=`, `+`, `-`, `@`, tabulador o retorno de carro.
- HTML escapa todo el contenido.
- **Redacción**: cada campo de texto libre (suite, origen, solicitante, caso, formulario, tipo, cuenta, esperado,
  observado y motivo) se redacta antes de escribirse, en los cuatro formatos. Un valor con forma de secreto se
  sustituye por `[REDACTADO]` conservando su etiqueta (`token=[REDACTADO]`). Usa las mismas reglas que el detector
  de `core/secretos.py`. El TXT, que se lee en terminal, además escapa los caracteres de control como `\x0a`.
  Los hashes y los identificadores no se redactan: la regla sin etiqueta los marcaría y se perdería la huella.
- Cada exportación registra su SHA-256 y su tamaño. `reports verify` marca cada archivo como
  `correcto`, `alterado`, `faltante` o `fuera_de_carpeta`. Un enlace simbólico dentro de la carpeta que apunta
  fuera de ella se marca `fuera_de_carpeta`, aunque su contenido coincida con la huella.
- **Retención**: no hay ninguna operación para borrar informes ni sus registros. Las filas son inmutables por
  disparadores de la base de datos. Si hace falta borrar, es una decisión de operación fuera de la plataforma.
- Si la escritura del archivo falla, no queda ningún archivo parcial ni registro. Si falla el registro, el archivo
  escrito se borra.

La huella comprueba integridad, no autoría. No es una firma digital.

## Base de datos

La migración 14 crea `http_targets`, `http_runs`, `http_results` y `http_exports`. Las tablas son
añadir-solo: disparadores impiden modificar o borrar objetivos, ejecuciones, resultados y
exportaciones ya guardados; una ejecución se cierra una sola vez; y solo acepta resultados mientras
está en curso.

## Servidor de laboratorio

`tests/laboratorio_http.py` es un servidor HTTP local (solo `127.0.0.1`, biblioteca estándar) con
dos cuentas sintéticas (la A tiene un segundo factor de prueba) y escenarios controlados: CSRF
exigido o permisivo, bloqueo tras varios fallos, mensajes que revelan si una cuenta existe, errores
500, latencia y cookies con o sin HttpOnly. Las pruebas de integración lo usan
para comprobar que el motor clasifica cada comportamiento como debe.

## Política de destinos y autorización

Un objetivo solo se prueba si sus direcciones están dentro de la política:

| Clase de dirección | Tratamiento |
|---|---|
| Bucle local (`127.0.0.0/8`, `::1`) y redes privadas (RFC 1918, ULA) | Admitidas sin excepción. |
| Públicas y espacio compartido (`100.64.0.0/10`) | Requieren declaración de autorización y verificación técnica. |
| Multicast, reservadas, enlace local y no especificadas | No se admiten nunca. |

La política se evalúa al registrar el objetivo (si el nombre ya resuelve), antes de cada ejecución y en cada
petición, sobre la resolución de ese momento. Si el nombre pasa a apuntar a una dirección que la política no
admite, la ejecución se detiene aunque comparta alguna dirección con las fijadas al inicio.
Si ninguna de las direcciones actuales coincide con las fijadas, la ejecución también se detiene (cambio de
DNS). Una coincidencia parcial sí permite continuar, pero la política se aplica al conjunto completo de direcciones actuales, no solo a las que coinciden.
Cada conexión va a una dirección fijada, así que una respuesta DNS nueva nunca redirige una conexión ya planificada.

Las direcciones públicas exigen dos cosas distintas, que el sistema registra por separado:

1. **Declaración de autorización**: quién autoriza el objetivo, para qué (motivo), con qué referencia (ticket, contrato o expediente) y hasta cuándo. Es un registro de quien declara. No prueba que exista permiso legal para auditar la aplicación.
2. **Verificación técnica**: prueba que quien opera el sistema controla el nombre o la dirección del objetivo. No prueba que exista autorización para auditarlo.

Superar la verificación no equivale a una autorización, y una declaración sin verificación no permite ejecutar nada contra un destino público. Hacen falta las dos. Concretamente: no se puede iniciar ni completar una verificación sin una declaración vigente, y una verificación cuya declaración está revocada o caducada no concede ninguna dirección. Las pruebas de `tests/test_separacion_control_legal.py` fijan esas reglas.

```text
natxajo targets add https://ejemplo.example --autorizacion "Propietario: equipo de QA del ejemplo" --excepcion-publica "Laboratorio contratado, ticket 1234" --referencia "Ticket 1234" --confirmar
natxajo targets verificar iniciar https://ejemplo.example --metodo dns_txt --confirmar
natxajo targets verificar completar https://ejemplo.example --desafio ID --confirmar
natxajo targets estado https://ejemplo.example
natxajo targets revocar https://ejemplo.example --motivo "Revocada tras finalizar el laboratorio" --confirmar
```

Reglas de la declaración:

- Motivo de 10 a 300 caracteres, sin saltos de línea ni valores secretos. Referencia de 3 a 120 caracteres.
- Vigencia de 30 días por defecto (`authorizations.validity_days` en la configuración), entre 1 y 90 días. Al vencer, el estado pasa a `caducada` y deja de servir.
- La evidencia es opcional y se guarda solo como huella SHA-256 (64 caracteres hexadecimales). El documento no se guarda.
- Cada declaración nueva necesita su propia verificación. La anterior no se traslada, ni la autorización se extiende a otros orígenes o direcciones.
- Se registra en `http_authorizations`, tabla inmutable, con quién declaró y cuándo, y deja el evento `pruebas.autorizacion_declarada`.

Reglas de la verificación:

- **DNS TXT** (`dns_txt`): debe publicarse un registro TXT en `_natxajo-verificacion.<host>` con el valor que muestra el sistema. No contacta el destino. Un nombre que es una dirección IP no admite este método.
- **HTTP** (`http_token`): debe servirse el mismo valor en `/.well-known/natxajo-verificacion.txt` por HTTPS. Solo se admite HTTPS, para que el token no viaje sin cifrar. Se contacta el objetivo en las direcciones que el nombre resuelve en ese momento, sin seguir redirecciones y con el certificado comprobado contra el host. Exige confirmación expresa de contacto y comprueba que el nombre no cambió de dirección durante la comprobación.
- El desafío caduca a las 24 horas y solo puede usarse una vez. El token se muestra una sola vez: el sistema guarda únicamente su huella SHA-256.
- Cada intento fallido deja el evento `pruebas.verificacion_fallida`, sin el token.

Revocar detiene las peticiones siguientes: la política se comprueba en cada petición, también dentro de una ejecución en curso. Las direcciones de bucle local y privadas no cambian: se admiten sin declaración.

Ventana entre la comprobación y el envío. La política se vuelve a aplicar en cada petición en estos puntos: antes de resolver el nombre; justo antes de abrir la conexión; tras abrirla, antes de negociar TLS en HTTPS o antes de enviar en HTTP; y, solo en HTTPS, tras el handshake y antes del primer byte de la petición. Así, una revocación o una caducidad confirmada mientras la conexión se establece impide que la petición salga. Límites que se mantienen y se documentan:
- Una revocación confirmada después de la última comprobación, en el instante previo a escribir los primeros bytes, no se ve en esa petición. Es el mismo límite de cualquier comprobación seguida de una acción.
- Una petición ya escrita en el socket no se puede recuperar ni cancelar. Lo que se garantiza es que ninguna petición que empiece después de una revocación confirmada llega a enviarse.
- Las ejecuciones contra destinos públicos siguen abriéndose en una sola transacción que comprueba la autorización. Esa garantía no cambia.
- La ejecución se cancela con el motivo `cambio_dns`, igual que un cambio de resolución; el motivo describe el tipo de corte, no su causa.

Las pruebas de `tests/test_ventana_autorizacion_http.py` simulan la revocación y la caducidad en mitad de la conexión, antes y después del handshake, y comprueban que el servidor no recibe la petición ni el ClientHello.

Migración: las excepciones públicas de la versión anterior (`http_public_exceptions`) no autorizan nada. Para ejecutar contra esos destinos hay que declararlos de nuevo y verificarlos.

### Equivalencia entre la CLI, la terminal y la GUI

Las tres interfaces hacen lo mismo con el mismo servicio: registrar una URL completa, declarar la autorización,
consultar el estado, iniciar y completar la verificación DNS TXT o HTTP, y revocar. Los permisos, las
confirmaciones, la reautenticación, la auditoría y las restricciones de contacto son los mismos. Las pruebas de
equivalencia (`tests/test_equivalencia_autorizaciones.py`) hacen cada flujo por las tres interfaces y comparan el
estado del servicio, las direcciones verificadas, las peticiones al laboratorio y los tipos de evento de auditoría.
Del estado se comparan el estado, la referencia, la verificación, la evidencia SHA-256 y la vigencia en días (la
duración entre la declaración y su caducidad). No se comparan horas absolutas: cada interfaz tiene su propio reloj.

En la terminal, las opciones de autorización están en el submenú de pruebas HTTP (opción `34` del menú principal):

| Opción | Qué hace | Permiso | Confirma |
|---|---|---|---|
| `5` | Registra una URL completa: separa la ruta, pide la autorización del propietario y, si se indica, la declaración | objetivo | sí |
| `13` | Estado de la autorización de un objetivo (si se indica su origen) o de todos (si se deja vacío): declaración, evidencia y verificación por separado | lectura | |
| `14` | Declara la autorización de un objetivo ya registrado | objetivo | sí |
| `15` | Inicia la verificación DNS TXT o HTTP y muestra el token una sola vez. No contacta el objetivo | objetivo | sí |
| `16` | Completa la verificación. Con HTTP pide además un permiso de contacto aparte | objetivo | sí |
| `17` | Revoca la autorización: las peticiones siguientes se detienen | objetivo | sí |

Diferencias que se mantienen a propósito:

- La opción `13` pide un origen opcional: con origen muestra ese objetivo, como `targets estado`; vacío lista todos.
  La GUI muestra la lista completa de objetivos con su estado. Su consulta por origen,
  `GET /api/pruebas/autorizacion?origen=…`, usa el mismo servicio que `targets estado`: un origen no registrado se
  rechaza con el mismo texto en las tres interfaces.
- En la terminal, el permiso de contacto HTTP es una pregunta propia antes de la confirmación general. En la CLI
  es `--contacto-confirmado` y en la GUI una casilla. Sin ese permiso no se abre ninguna conexión.
- La CLI conserva el nombre `--excepcion-publica` para la declaración. Renombrarlo cambiaría un comando ya existente.
  El nombre induce a error: no es una excepción a la regla, sino la declaración de autorización de un destino público.
  Investigación: el argumento aparece en la CLI, en la documentación, en el CHANGELOG (etapa 4) y en pruebas. No aparece
  en ningún script `.ps1` ni `.cmd` del repositorio. Migración segura propuesta, pendiente de decisión: 1) añadir un
  nombre más claro como alias, con el mismo destino y la misma ayuda; 2) mantener `--excepcion-publica` como alias
  sin fecha de retirada; 3) documentar ambos nombres; 4) retirar el antiguo solo en una versión mayor, avisando antes.
  Las pruebas de `tests/test_compatibilidad_excepcion_publica.py` fijan que el nombre actual sigue funcionando.

Los días de vigencia se validan igual en las tres interfaces. Un texto que no es un entero con signo opcional
(`30.5`, `abc`, `+5`) da «los días de caducidad deben ser un número entero». Un valor fuera de 1 a 90, también un
negativo, da «la caducidad debe estar entre 1 y 90 días». La CLI aceptaba `+5` y mostraba el texto de uso de
argparse ante un valor no numérico; ahora sigue las mismas reglas que la GUI y la terminal.

Limitaciones de esta parte:

- La terminal permite declarar y verificar (opciones `5` y `13` a `17`), pero sus pruebas usan entrada simulada: no se ha probado en una consola real.
- El adaptador DNS real (`dnspython`, versión 2.9.2 fijada en el lock) se ha probado contra un servidor DNS local
  (`tests/test_dns_adaptador_real.py`). La resolución DNS pública no se ha probado: no se consulta ningún dominio externo.

## Editor de formularios (GUI)

En la página «Pruebas HTTP», el panel Formularios permite crear un formulario («Nuevo formulario») o editar uno existente («Abrir editor»).

- **Campos:** identificador, tipo, ruta, nombres de los campos de identidad y de contraseña, longitudes mínima y máxima, y campos obligatorios.
- **Obligatorio:** en los campos de identidad y contraseña se expresa como longitud mínima mayor que cero, como antes. Los campos personalizados tienen su propia clave `obligatorio`.
- **Campos personalizados:** lista ordenada de hasta 20 campos. Cada uno tiene **Editar** (abre el editor del campo), **Duplicar** (crea una copia con identificador, nombre y etiqueta nuevos), **Subir** y **Bajar** (cambian el orden), **Activar** o **Desactivar**, y **Eliminar**, que pide confirmación. El editor valida el campo antes de aceptarlo y muestra los motivos concretos. El servidor repite todas las comprobaciones al guardar.
- **Método de envío:** `POST` o `GET`.
- **Campos adicionales:** valores fijos que se envían con cada solicitud. No hay un límite de número; cada valor admite hasta 200 caracteres.
- **Token CSRF** y, para el tipo MFA, **segundo factor** con su marcador.
- **Respuestas esperadas:** textos de éxito, de fallo y de bloqueo, y la ruta de login.
- **Vista previa:** muestra la solicitud que se enviaría y cuántos casos genera cada suite. No envía nada y no muestra contraseñas.
- **Guardar:** es una acción crítica (confirmación y reautenticación). Antes de reemplazar `formularios.json` se guarda una copia con fecha y un identificador único en `config/pruebas/`. La copia se vuelve a leer y debe coincidir byte a byte con el archivo anterior; si no, el guardado se rechaza. Si el guardado no llega a cambiar el archivo, su copia se borra, así que un fallo no deja copias huérfanas. El resultado indica cuántas copias hay y avisa a partir de 50, sin borrar ninguna (`formularios.json.<fecha>.<identificador>.bak`). La escritura es atómica. El archivo completo debe volver a cargarse con el mismo parser que usa el motor, así que nunca queda guardado algo que el motor no pueda leer.

Límites conocidos:

- Los demás formularios no cambian: se conservan tal cual estaban en el archivo. No hay ninguna operación para eliminar formularios.
- Los campos se reordenan con botones, no arrastrando. La eliminación de un campo pide confirmación y no se guarda hasta confirmar el formulario.
- La CLI solo lee los campos (`forms inspect`); la terminal solo lista formularios. La edición de campos está en la GUI y en el archivo.
- Toda edición (guardar y deshacer) va con un bloqueo de la carpeta: exclusión entre hilos y entre procesos (`formularios.json.lock`), con espera máxima de 10 s; si no se obtiene, el guardado falla sin tocar nada. El bloqueo es de POSIX (`fcntl`) o de Windows (`msvcrt`); el de Windows no se ha ejecutado. Un editor externo que escriba el archivo sin pasar por la plataforma no está sujeto a este bloqueo: la comprobación previa al reemplazo sigue siendo la única barrera frente a esos cambios.
- Las copias se acumulan en `config/pruebas/`. No se borran automáticamente.
- Solo en la GUI. La CLI y la terminal no crean ni editan formularios.
- Permiso: `pruebas:nucleo:formulario:administrar` (crítico). Evento: `pruebas.formulario_guardado`, con el formulario, la acción, la copia previa y las huellas SHA-256 antes y después. No incluye el contenido.

Si el evento de auditoría de un guardado no se puede registrar, el archivo de formularios vuelve a su contenido anterior y se borra la copia que el guardado creó; el error llega al llamador. Un cambio sin evento no se deja en el archivo. El guardado y su registro de auditoría van dentro del mismo bloqueo, así que dos guardados simultáneos se ejecutan uno tras otro. Si el bloqueo no se obtiene en 10 s, el guardado se rechaza sin tocar el archivo. Si la reversión también falla, el error indica que hay que revisar `formularios.json` y la copia creada, porque el cambio ya está escrito.

## Instalación en Windows y PATH

`scripts/instalar-natxajo.ps1` funciona con Windows PowerShell 5.1 y PowerShell 7:

- `-Accion instalar`: instala el comando `natxajo` con pip (modo editable) y define `NATXAJO_HOME`. Añade la carpeta de scripts de pip al PATH **del usuario** si allí está `natxajo.exe`.
- `-Accion actualizar`: hace `git pull --ff-only` si la carpeta es un repositorio, reinstala y comprueba el PATH.
- `-Accion desinstalar`: quita el comando, `NATXAJO_HOME` y solo la entrada del PATH que el propio script añadió. Los datos (`config`, `storage`, `reports`) se conservan.
- `-Accion estado`: muestra el intérprete, la variable, el PATH y las carpetas de datos.

El script no modifica el PATH del sistema ni pide permisos de administrador. No duplica entradas: compara expandiendo variables de entorno y sin distinguir mayúsculas. Conserva las entradas que ya existían.

**Sin validar en Windows.** Ver la sección 9 de `docs/PRUEBAS_WINDOWS.md`.

## Descubrimiento de formularios

`forms discover` (y el panel «Descubrir formularios desde una página» de la GUI) lee una página del objetivo
con una única petición GET y describe lo que contiene, para que el operador configure el formulario sin
copiar a mano los nombres de los campos:

- Método (`GET` o `POST`), destino y campos de cada formulario. El destino se resuelve contra la página; si
  apunta a otro origen, el formulario se marca como no utilizable.
- Campos ocultos: se listan solo por nombre. Su valor, que puede ser un token CSRF, no se muestra ni se guarda.
- Sugerencias orientativas: `contrasena` para el campo de tipo contraseña, `identidad` para el primer campo
  de texto o correo que parezca un usuario, `csrf` para un campo oculto con nombre de token. El operador las
  confirma al escribir el formulario en `formularios.json` o en el editor.
- Cabeceras de seguridad, redirección, tiempo de respuesta y cookies con sus atributos (`HttpOnly`, `Secure`,
  `SameSite`). Los valores de las cookies no se incluyen en el resultado.

La URL debe ser la de una página de un objetivo registrado. No admite consulta, fragmento ni credenciales.
Deja el evento `pruebas.formulario_descubierto` con el origen, el código y el número de formularios. No registra la
ruta de la página, porque puede llevar un token en un segmento.

## Desafíos humanos (CAPTCHA)

Las ejecuciones y el descubrimiento detectan los widgets de reCAPTCHA, hCaptcha y Turnstile, y los campos
llamados «captcha», en las respuestas del objetivo. La petición interactiva no aplica esta detección: envía lo que
el operador confirma. Cuando aparece un desafío en una ejecución:

- La respuesta se clasifica como bloqueo y la prueba queda `BLOCKED` con el motivo «la página exige una
  verificación humana (CAPTCHA); la prueba no intenta resolverla».
- La ejecución no reserva más solicitudes. Los casos que faltan quedan `SKIPPED` con el motivo de detención. Con concurrencia mayor que uno, las peticiones que ya estaban en vuelo pueden terminar. Si el
  desafío aparece al leer el formulario (token CSRF), no se envía ninguna credencial.
- La CLI devuelve `4` y lo indica en el texto: una ejecución detenida no puede contar como correcta.
- Las páginas que solo cargan reCAPTCHA v3 (que puntúa sin mostrar desafío) o que enlazan a la política de un
  proveedor no cuentan como desafío. Solo cuentan los contenedores de widget visibles y los campos captcha.
- El descubrimiento informa del desafío y no configura nada automáticamente.

El motor no resuelve, no esquiva ni reintenta un desafío. Si una página lo muestra, la prueba debe hacerse
con un entorno sin CAPTCHA o con un procedimiento acordado con el propietario del sistema.

## Qué NO hace

- No sigue redirecciones. Cada petición la decide el motor, de modo que nunca se contacta un host no
  registrado.
- No usa una autoridad distinta del almacén del sistema salvo la configurada en `autoridades.json` para un origen concreto.
- No genera contraseñas candidatas a partir de nombres, fechas, datos personales ni datos de
  personas reales. Las matrices usan valores fijos de prueba: la contraseña incorrecta es siempre la misma
  cadena (`clave-incorrecta-sintetica-0001`) y no se varía.
- No hace fuerza bruta, credential stuffing ni adivinación. El procedimiento de límite de frecuencia
  hace como mucho `max_intentos` (tope absoluto de 10) intentos incorrectos contra una cuenta
  sintética y se detiene en el primer bloqueo. No reintenta tras un bloqueo.
- No guarda contraseñas en configuración, base de datos, registros ni informes.
- No resuelve, esquiva ni reintenta un desafío CAPTCHA. Se detiene y lo registra.
- No lee ni muestra el cuerpo de la página en el descubrimiento: solo su estructura de formularios.
- No registra un objetivo sin la autorización escrita de su propietario.

## Petición HTTP interactiva (GUI)

Página **Pruebas HTTP**, sección «Petición HTTP interactiva». Permite una petición real a un servidor de laboratorio
registrado, con confirmación manual antes del envío.

Flujo:

1. **Configuración.** Origen registrado, endpoint, tipo de contenido (`application/x-www-form-urlencoded` o
   `application/json`), campos (nombre, valor y si es sensible), intentos de comprobación (20 por defecto, máximo 20),
   intervalo (2 s por defecto) y tiempo máximo por petición (10 s por defecto).
2. **Apertura del navegador.** Se abre la dirección del endpoint con el navegador predeterminado del sistema. La
   aplicación no asume ningún navegador concreto. Si no puede abrirlo, la dirección queda visible para abrirla a mano.
3. **Comprobación del servidor.** Un GET sin campos al mismo endpoint, con reintentos. Una respuesta 4xx indica un
   servidor en marcha y no se reintenta. Los errores de conexión y los 5xx sí se reintentan hasta agotar los intentos.
   Si el servidor no está disponible, no se envía nada.
4. **Confirmación manual.** La pantalla dice «Comprueba el navegador y confirma que deseas enviar la petición al
   servidor de laboratorio», con el método y el endpoint. Solo «Confirmar y enviar POST» envía la petición.
5. **Envío y respuesta.** Un único POST con el tipo de contenido elegido. La respuesta muestra código, descripción,
   tipo de contenido, tiempo, ubicación, cabeceras de seguridad y el cuerpo como texto, que nunca se ejecuta. El cuerpo
   completo (hasta 64 KiB) se pide aparte.

Garantías:

- Usa el mismo cliente HTTP que el motor de pruebas: verificación TLS, política de destinos y DNS fijado. No hay un
  segundo cliente.
- Iniciar la petición es una operación crítica: exige confirmación y reautenticación reciente.
- Cancelar, vencer el plazo de decisión, o no estar disponible el servidor, no envía nada y descarta los valores.
- Los valores sensibles se sustituyen por `[redactado]` en el cuerpo, la ubicación y las cabeceras mostradas.
- Las cookies y la cabecera `Authorization` no se muestran. El navegador no comparte cookies ni sesiones con el motor.
- El panel muestra nombres y marcas de los campos, nunca sus valores.
- La auditoría registra la sesión, el origen, el método, el código HTTP, la duración, la confirmación y el
  motivo de cancelación. Nunca registra valores de campos.

Límites:

- La comprobación hace un GET al mismo endpoint. Si ese endpoint tuviera efectos con GET, los tendría.
- La apertura del navegador depende del sistema. No está verificada en Windows; ver `docs/PRUEBAS_WINDOWS.md`.
- No hay excepción administrativa para enviar credenciales por GET.

## Pendiente

Declarado y no resuelto en esta rama:

- **Cabeceras y cookies por intento**: el descubrimiento y los procedimientos de seguridad muestran cabeceras, redirecciones y cookies. Las suites de formulario registran el código, el resultado y el motivo de cada caso, pero no sus cabeceras ni sus cookies.
- **Marcadores de éxito y fallo**: el descubrimiento no los deduce de la página. Hay que configurarlos a mano.
- **Campos personalizados en versiones anteriores del motor**: un archivo de versión 2 no puede leerlo una versión anterior del motor. Hay que actualizar todas las copias antes de usarlo.
- **Validación del editor**: las comprobaciones de la GUI son orientativas. El servidor es quien decide, y un motivo de la GUI puede diferir del del servidor en casos límite.
- **Campos sin edición en la terminal ni en la CLI**: solo existen en la GUI y en el archivo.
- **Campos personalizados sensibles**: solo la contraseña y el código MFA son sensibles. Un campo personalizado con un secreto no se marca como sensible: si se envía por GET, quedará en la URL.
- **Correos internacionales**: las direcciones con caracteres no ASCII se rechazan. Un formulario que las acepte no puede probarse con esta versión.
- **Validación en Windows**: la CI (`.github/workflows/windows.yml`) ejecuta la suite en `windows-latest` con PowerShell 5.1, PowerShell 7 y CMD. No se ha ejecutado desde este entorno, así que la compatibilidad con Windows no está verificada. Riesgos conocidos: pruebas que dependen de permisos POSIX (modo 0600 de la clave de firma, `tests/test_informes.py`) y de enlaces simbólicos (`tests/test_mantenimiento.py`, `tests/test_auditoria_motor.py`, `tests/test_plugin_package.py`).
- **PATH en Windows**: la lógica de PATH del instalador no se ha ejecutado en Windows. Hay que comprobar que el valor del PATH del usuario conserva su tipo y que `natxajo` funciona en una ventana nueva tras instalar y tras desinstalar.
- **Windows Terminal y la terminal de VS Code**: no se han probado.
- **Terminal en una consola real**: la declaración y la verificación de la terminal se prueban con entrada simulada. Falta una comprobación en una consola de Windows.
- **Progreso en la GUI**: la página consulta el estado del trabajo por sondeo. No hay flujo continuo. La CLI y la terminal muestran el resultado al terminar.
- **Dirección pública en el editor de formularios**: el editor no valida la política de destinos; la política se aplica al registrar, al verificar y al ejecutar.
- **MFA real**: el segundo factor usa un código de prueba configurado en el entorno. No hay generación TOTP ni integración con un proveedor real.
- **Ámbito por empresa**: las ejecuciones son de la plataforma. No hay aislamiento de objetivos ni de ejecuciones por empresa.
- **Especificación alternativa**: la especificación `771fc6bf`, también titulada etapa 5, no se ha aplicado.
- **Detección de secretos en la auditoría**: `core/secretos.py` combina tres reglas. Una palabra sensible con valor, también con prefijo (`token=…`, `access_token=…`, `client_secret: …`, `pass=…`, `pwd: …`, `Bearer …`, `Authorization: Basic …`, `Cookie: …`, `Set-Cookie: …`, `phpsessid=…`, `laravel_session=…`). Un parámetro de consulta cuya clave es sensible (`?token=`, `?code=`, `?sig=`, `?key=`, `?session=`…), o cuyo valor tiene forma de secreto con las mismas reglas que un token suelto (`?x=Xq7#mZ2!vLp9`). Un parámetro corriente como `?mode=ro`, `?pagina=3` o `?id=44` no se marca. Una cabecera `Cookie:` o `Set-Cookie:` se oculta entera, y en `Authorization` se oculta la credencial y se conserva el esquema. Una cadena larga sin etiqueta de al menos 20 caracteres alfanuméricos con entropía alta. Y una cadena corta sin etiqueta de 10 a 19 caracteres que mezcla minúsculas, mayúsculas, dígitos y un símbolo de contraseña (`!#$%&+?^~`), sin barra, dos puntos, arroba ni punto dentro. Se aplica a los campos de texto libre del catálogo de auditoría (`pruebas.objetivo_registrado` → autorización; `pruebas.formulario_descubierto` → error; `pruebas.excepcion_publica_autorizada` y `pruebas.interactiva_cancelada` → motivo) y a las rutas. Una palabra sensible con valor se aplica a cualquier campo, no solo al texto libre. No se aplica a hashes ni identificadores, que tienen esa misma forma (un SHA-256, por ejemplo). Medido sobre el texto del repositorio (62 mil tokens de documentación): ningún falso positivo de la regla corta. Límites: una credencial de menos de 10 caracteres, una sin símbolo o sin mezcla de mayúsculas y minúsculas no se detecta; un par `nombre=valor` suelto fuera de una cabecera `Cookie:` solo se detecta si su nombre es sensible; una frase como «la clave: ver anexo» se marca por la forma etiquetada; una cadena larga y aleatoria legítima puede rechazarse. Un falso positivo en un campo de auditoría hace fallar la operación, así que no sustituye a no escribir secretos en los campos de texto.
- **Rutas de formularios en `config/`**: `ruta`, `ruta_login`, `pagina` y `mfa.ruta` de `config/pruebas/formularios.json` se validan con `/[A-Za-z0-9_./-]{0,199}` (sin consulta) y ningún segmento puede tener forma de secreto. En ese caso el archivo no carga y el error no repite el valor: un `formularios.json` existente con una ruta así debe corregirse a mano. Cada guardado válido crea una copia `formularios.json.<fecha>.<identificador>.bak`; un guardado rechazado no crea copia. Las copias no se borran automáticamente: revísalas y bórralas a mano cuando ya no las necesites. La carpeta `config/` está en `.gitignore`.
- **Ventana entre la comprobación y el envío**: la política de destinos y la autorización se comprueban justo antes de cada petición. Una revocación que llegue entre esa comprobación y el envío de esa petición no la detiene; las siguientes sí. Cerrarla del todo exigiría mantener un bloqueo durante la petición, que no se ha hecho.
- **Bloqueo de formularios en Windows**: el bloqueo de `formularios.json.lock` usa `msvcrt`. No se ha ejecutado en Windows, ni el comportamiento cuando un proceso termina con el bloqueo tomado.
- **Plazo total de las peticiones en Windows**: el corte de un socket bloqueado al vencer el plazo usa `shutdown`. Su comportamiento en Windows no está verificado.
- **Cambio de contraseña propia**: está expuesto en la CLI (`natxajo accounts password change --confirmar`), en la terminal (opción 36) y en la GUI (botón «Cambiar mi contraseña»). Solo cambia la cuenta de la sesión y nunca otra. No concede ningún permiso. La contraseña actual es la reautenticación de esta operación: el servicio la verifica en el mismo instante del cambio, con el contador de intentos del inicio de sesión, y no se exige una reautenticación reciente previa, porque repetiría esa misma comprobación. Una sesión caducada o revocada no cambia la contraseña. Queda fuera de este laboratorio decidir si la organización exige un segundo factor o una política distinta.
- **Evento sin emisor**: `pruebas.excepcion_publica_autorizada` está declarado en el catálogo, pero ningún código lo registra. Es un resto del modelo de excepción pública (migración 17), que no tiene escritor. Se mantiene para que el historial siga legible, y `tests/test_compatibilidad_excepcion_publica.py` fija su especificación. Retirarlo del catálogo queda pendiente de decisión; no se retirará mientras existan eventos históricos con ese nombre.
- **Reversión de la migración 20**: sin `discard_data` la reversión se rechaza si hay filas en `http_authorization_expirations`. Con `discard_data` esas filas se borran. Las tablas de auditoría no se borran en ningún caso.
- **Eventos de auditoría de las pruebas**: el evento que registra una operación de estado (declaración, revocación, inicio de ejecución, caducidad) se escribe en la misma transacción que el cambio. Los eventos de las rutas de error de restauración, exportación de informes, rechazo de plugins y restauración de configuración también se intentan registrar y, si ese registro falla, el error original sigue llegando al llamador en lugar de quedar enmascarado. En una restauración de configuración, si falla el registro del éxito, la configuración vuelve a la versión anterior. La anotación genérica `operation.executed` sigue siendo de mejor esfuerzo por diseño: si no se puede escribir, el fallo queda solo en el log. Algunos eventos de ejecuciones largas se escriben fuera de una transacción compartida.
