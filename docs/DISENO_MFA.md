# Diseño del segundo factor (MFA) para administradores

Estado: propuesta de diseño. No implementada. Este documento no cambia código, configuración ni pruebas.

Fecha: 2026-12-05. Rama `instalacion-windows-powershell`, commit `682eefa`.

Las rutas de código son relativas a `src/natxajo_auditor/`, salvo que se indique otra cosa. Documentos relacionados: `docs/PLANIFICACION_HTTPS.md` (la exposición en red debe esperar a este factor), `docs/seguridad.md` y `docs/AUDITORIA_MOTOR.md` (regla AUT-015).

## Resumen

- Segundo factor TOTP (RFC 6238) obligatorio para las cuentas con rol `administrador`.
- Sin dependencias: implementación propia en `core/totp.py` con la biblioteca estándar.
- Secreto TOTP cifrado con DPAPI en Windows. En otros sistemas el factor no se activa.
- Un paso más tras la contraseña. Ninguna ficha de sesión existe antes de verificar el factor.
- Recuperación solo por otro administrador con permiso crítico, o por un procedimiento local documentado.

## 1. Estado actual

No existe ningún segundo factor en la plataforma. El término "MFA" aparece en tres sitios que no lo implementan:

- `pruebas/procedimientos.py:prueba_mfa:197` prueba formularios MFA de aplicaciones objetivo. No autentica a nadie en la plataforma.
- `auditing/catalog.py:277` (AUT-015) es una regla que evalúa `mfa.administradores_obligatorio` (`auditing/snapshot.py:73`) en una configuración declarada. No cambia el inicio de sesión.
- `interfaces/cli/comandos.py:auth_mfa:113` es un procedimiento de pruebas.

Inicio de sesión actual, en un solo paso:

| Paso | Lugar | Qué hace |
|---|---|---|
| 1 | `interfaces/gui/app.py:_login:412` | Rechaza si la instalación está pendiente (línea 416), admite la petición con `_admit` (423) y llama a `security.login` (425). |
| 2 | `security/service.py:login:89` | `accounts.check_password` y después `sessions.open`. |
| 3 | `security/accounts.py:check_password:200` | Si la cuenta no existe, verifica contra un hash ficticio (`_dummy`, 357) y lanza `INVALID_CREDENTIALS` (30). Si existe, `_register_attempt` (226) decide. |
| 4 | `security/accounts.py:_register_attempt:226` | Bloqueo activo (243-248). Fallo: suma, y a los 5 (`MAX_FAILED_ATTEMPTS`, línea 28) bloquea 15 minutos (`LOCKOUT`, línea 29). Acierto: pone el contador a cero (263-267). Cuenta deshabilitada: `_DISABLED` (268-269). |
| 5 | `security/sessions.py:open:53` | Crea la ficha con `secrets.token_urlsafe(32)` (55), guarda solo su SHA-256 (`_digest`, 228) y aplica el límite de 3 sesiones (`MAX_CONCURRENT_SESSIONS`, 23; comprobación en 60). |
| 6 | `interfaces/gui/app.py:_login:430` | Todo `AuthorizationError` se convierte en 401 con `CREDENTIALS_MESSAGE` (constante en la línea 91). |

Otras dos entradas llaman a `security.login` directamente: la terminal (`interfaces/terminal/app.py:_login:181`) y la CLI (`interfaces/cli/app.py:320`), que admite la contraseña por entrada estándar con `--contrasena_desde_entrada`.

La reautenticación de operaciones críticas es la contraseña más una ventana de 5 minutos: `security/sessions.py:reauthenticate:156` y `recently_reauthenticated:169`, con `REAUTH_WINDOW` en la línea 22. El guardián exige confirmación y reautenticación reciente para los permisos de `CRITICAL_PERMISSIONS` (`security/guard.py:43`, comprobación en `_authorize:160`, líneas 174-177). El permiso `seguridad:nucleo:cuenta:administrar` está en esa lista.

Carencias relacionadas, según `docs/seguridad.md`: no hay recuperación de acceso ni desbloqueo manual, y la base de datos y sus copias no están cifradas.

## 2. Alcance

- Dentro: cuentas con rol `administrador` (`security/roles.py`, `ADMINISTRATOR`, línea 23). La pertenencia se evalúa en cada inicio de sesión y no se guarda. Un cambio de rol surte efecto en el siguiente inicio.
- Fuera: el resto de cuentas no cambia. No se les pide código, no se migran y su inicio de sesión y su reautenticación siguen igual.
- Fuera: otros factores (FIDO2/WebAuthn, códigos por correo o SMS, SSO) y el MFA de los usuarios de las aplicaciones auditadas.
- No habrá interruptor de configuración que desactive el factor para administradores. El esquema ya trata así la exigencia de autorización: `configuration/schema.py` dice que no puede desactivarse "porque es un límite de seguridad y no una preferencia".

Pendiente D1. El alcance podría ser más amplio. Un rol personalizado (`security/roles.py:create_custom:128`) o una concesión temporal (`security/grants.py`) puede dar permisos críticos sin el rol `administrador`. Recomendación: exigir el factor a toda cuenta que tenga en efecto algún permiso de `CRITICAL_PERMISSIONS`, calculado con `Authorizer.effective` (`security/authorization.py:23`).

## 3. TOTP según RFC 6238

Parámetros fijos: HMAC-SHA1, paso de 30 segundos, 6 dígitos, instante inicial T0 = 0 y ventana de verificación de ±1 paso. HMAC-SHA1 es el algoritmo que soportan prácticamente todas las aplicaciones de autenticación, y la seguridad de HMAC no depende de la resistencia a colisiones de SHA-1.

Secreto: 20 bytes aleatorios (160 bits, la longitud que recomienda RFC 4226), generados con `secrets.token_bytes(20)`. Se muestran en base32 sin relleno (`base64.b32encode`).

Cálculo, solo con la biblioteca estándar (`hmac`, `hashlib`, `base64`):

```
contador = floor(instante_unix / 30)
h        = HMAC-SHA1(secreto, contador como entero de 8 bytes big-endian)
desplaz  = h[-1] & 0x0F
binario  = int(h[desplaz:desplaz+4]) & 0x7FFFFFFF
codigo   = binario mod 10^6, con ceros a la izquierda hasta 6 dígitos
```

Verificación: se calculan los códigos de los pasos T-1, T y T+1, y se comparan con `hmac.compare_digest`. Se evalúan los tres sin parar en el primero que coincida.

Anti-repetición: cada cuenta guarda el último paso aceptado (`last_step`). Un paso igual o anterior se rechaza, así que un código no sirve dos veces dentro de su ventana. Lo mismo vale para el código de confirmación del enrolamiento (sección 6).

Reloj: se inyecta como `Clock` (`core/utilities.py`, línea 12), igual que en `accounts` y `sessions`. Las pruebas usan un reloj fijo.

Ubicación: `core/totp.py`. El precedente es `core/ed25519.py`, que implementa Ed25519 en Python puro con la biblioteca estándar (RFC 8032). Se valida con vectores oficiales y con OpenSSL, y documenta que no es de tiempo constante (líneas 1-9). El TOTP sigue el mismo criterio. La comparación final sí es de tiempo constante; el cálculo en Python no lo es, y el riesgo se acepta porque cada código caduca en 30 segundos (sección 10).

Vectores de prueba: RFC 6238, apéndice B, SHA-1, con el secreto ASCII `12345678901234567890`. En T = 59, el valor de 8 dígitos es 94287082 y el de 6 dígitos, 287082. En T = 1111111109, el de 8 dígitos es 07081804 y el de 6 dígitos, 081804.

## 4. Códigos de recuperación

- 10 códigos de un solo uso por cuenta. Se generan al confirmar el enrolamiento y al regenerarlos.
- Formato: 16 caracteres del alfabeto base32 de RFC 4648 (80 bits), en cuatro grupos de cuatro separados por guiones. Al introducirlos se quitan los guiones y los espacios, y se pasa a mayúsculas. El alfabeto no contiene 0, 1, 8 ni 9, así que hay menos confusiones.
- Almacenamiento: con `security/passwords.py:hash_password` (línea 47), el mismo formato `pbkdf2_sha256$iteraciones$sal$digest` y el mismo número de iteraciones que las contraseñas (`kernel/composition.py`, `DEFAULT_PASSWORD_ITERATIONS`, línea 45). Ningún código se guarda en claro.
- Verificación: la entrada se compara con los hashes de los códigos no usados. Se recorren todos, aunque uno coincida antes, para que el tiempo no revele cuál era. Cada comprobación cuesta unos 0,1 s con los parámetros por defecto (`docs/seguridad.md`, "Coste de inicio"), así que el peor caso ronda el segundo.
- Uso único: la marca `used_at` se fija con `UPDATE ... WHERE used_at IS NULL` dentro de la transacción, y se comprueba el número de filas modificadas. Dos usos simultáneos del mismo código no pueden tener éxito los dos.
- Se muestran una sola vez, en la pantalla de confirmación del enrolamiento o de la regeneración. No se vuelven a mostrar y no se escriben en registros ni en auditoría. Si el usuario los pierde, los regenera con reautenticación y código TOTP (`mfa.recovery_regenerated`). Regenerar invalida los anteriores.
- Al entrar con un código de recuperación, la cuenta debe enrolar un secreto nuevo en el siguiente inicio (pendiente D3). Un código puede haberse filtrado junto con el dispositivo.
- Los códigos no dependen de la clave DPAPI (sección 5). Por eso son la vía de salida cuando el secreto deja de ser legible.

## 5. Protección del secreto TOTP

El secreto de 20 bytes es el segundo factor: quien lo tenga genera códigos válidos. Se trata como una credencial.

Punto de partida: la base de datos está en texto plano (`docs/seguridad.md`, "Cifrado de datos sensibles"). La única clave del proyecto, la de firma de informes, está en `storage/` y solo tiene permisos 0600 en POSIX (`reporting/signing.py:4`, y `_write_private:108`, con `os.open` en la línea 111). La propia línea 4 indica que en Windows esos permisos no se aplican. Ese esquema no basta para el secreto TOTP.

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| A. DPAPI (`CryptProtectData` y `CryptUnprotectData` vía `ctypes` sobre `crypt32`) | La clave la gestiona Windows y queda ligada a la cuenta de usuario. No hay archivo de clave que copiar junto con la base. Sin dependencias. | Solo Windows. Los datos quedan ligados a una cuenta concreta de Windows. |
| B. Clave local en un archivo con permisos restringidos | Funciona en cualquier sistema. | En Windows el modo 0600 no se aplica, y hace falta una ACL con `icacls`. Si la clave está junto a la base, cualquier copia de la carpeta revela los secretos. Además, cifrar con una clave propia exige un cifrado autenticado que la biblioteca estándar no ofrece; implementarlo a mano sería criptografía propia. |

Decidido: opción A en Windows, con ámbito `CurrentUser`.

Razones:

1. La plataforma se lanza en la sesión de la cuenta que la ejecuta: `start.ps1` lanza `main.py --gui` (línea 27), y los scripts de la raíz no la registran como servicio. Esa misma cuenta puede descifrar.
2. La clave maestra no está en `storage/`. Una copia de `natxajo.db` o de `storage/backups` no basta para leer el secreto.
3. No añade dependencias.
4. La CI corre en `windows-latest` (`.github/workflows/windows.yml`), así que DPAPI real puede probarse.

Detalles: se usa `CRYPTPROTECT_UI_FORBIDDEN` para que nunca aparezca un diálogo, y una entropía opcional fija de la aplicación (`natxajo-auditor/mfa/v1`), que separa dominios y no es secreta. La columna guarda el blob y el nombre del esquema (`scheme = 'dpapi-currentuser'`), para poder cambiarlo después.

En sistemas que no son Windows no hay protector de producción. El enrolamiento se rechaza con un mensaje claro, y las pruebas usan un protector falso inyectado. Activar MFA en Linux exigiría una dependencia de cifrado, lo que contradice `docs/DEPENDENCIAS.md` (pendiente D6).

Qué protege DPAPI y qué no: protege frente a la copia de la base o del disco y frente a otras cuentas del equipo. No protege frente a código que se ejecute como la misma cuenta de Windows, porque ese código puede llamar a `CryptUnprotectData`.

### Qué pasa si se pierde la clave

La clave maestra de DPAPI depende de la contraseña de la cuenta de Windows.

| Caso | Efecto | Respuesta |
|---|---|---|
| El usuario cambia su propia contraseña de Windows | Nada. Windows vuelve a cifrar sus claves maestras. | Ninguna. |
| Un tercero restablece la contraseña del usuario, reinstala el sistema o se borra el perfil | `CryptUnprotectData` falla y todos los secretos de esa cuenta de Windows quedan ilegibles. | Ver abajo. |
| La base se copia a otro equipo o a otra cuenta | Los secretos no se descifran. Lo mismo ocurre con la copia previa a la migración y con `storage/backups`. | Re-enrolar las cuentas administradoras. |

Qué hace la plataforma si el secreto no se puede leer:

- No deja entrar a esa cuenta con un código. El paso 2 falla con el mensaje genérico.
- Registra `mfa.secret_unreadable`, sin causa detallada en la respuesta.
- La cuenta solo puede entrar con un código de recuperación (sección 4), que no depende de DPAPI. Después debe enrolar un secreto nuevo.
- Si no quedan códigos, la vía es la recuperación de la sección 8.
- Nunca desactiva el factor en silencio para que la cuenta vuelva a entrar.

Que las copias no sean portables entre cuentas de Windows debe figurar en `docs/MANTENIMIENTO.md`, junto con el procedimiento de restauración.

## 6. Enrolamiento

Quién: una cuenta administradora cuya contraseña acaba de verificarse y que no tiene factor activo. Son los casos de las cuentas existentes tras la migración (sección 9) y de las nuevas.

Flujo:

1. Tras la contraseña correcta, la cuenta sin factor recibe el estado `enrolamiento_requerido`. No se abre ninguna ficha de sesión.
2. `POST /api/mfa/enrolar/iniciar` genera el secreto de 20 bytes y lo devuelve en base32 agrupado, junto con la URI `otpauth://totp/NatxajoAuditor:<usuario>?secret=...&issuer=NatxajoAuditor&algorithm=SHA1&digits=6&period=30`.
3. El secreto pendiente vive solo en memoria, en la `WebSession` (`interfaces/gui/app.py:WebSession:119`), con caducidad de 10 minutos. No se escribe en la base de datos.
4. `POST /api/mfa/enrolar/confirmar` recibe un código de la aplicación y lo verifica con la ventana ±1.
5. Solo si el código es correcto, en una única transacción: se cifra el secreto con DPAPI, se inserta el factor con `last_step` igual al paso confirmado, se crean los 10 códigos de recuperación y se registra `mfa.enrolled`. Los códigos se muestran después, una sola vez.
6. Si el código es incorrecto, se cuenta el intento. A los 5 intentos el secreto pendiente se descarta y hay que empezar de nuevo. Aquí el mensaje puede ser específico, porque este paso solo se alcanza con la contraseña ya verificada.
7. Abandonar el enrolamiento no deja nada: no hay factor en la base hasta el paso 5.
8. Re-enrolar una cuenta que ya tenía factor (tras un código de recuperación o un restablecimiento) sigue el mismo flujo. El factor anterior se borra en la misma transacción que inserta el nuevo, nunca antes.

Pantalla: el secreto se muestra como texto. El código QR queda pendiente (D4). Sin dependencias exige un codificador QR en Python puro, así que no entra en la primera fase.

## 7. Desafío en el inicio de sesión

Flujo para una cuenta administradora con factor activo:

1. `POST /api/sesion/entrar` con usuario y contraseña. `check_password` funciona como hoy, con sus contadores de contraseña.
2. Si la contraseña es correcta, no se abre ninguna sesión. La interfaz guarda un desafío en la `WebSession` (usuario, caducidad de 2 minutos, 3 intentos) y responde `desafio: "segundo_factor"`.
3. `POST /api/sesion/segundo-factor` con un código TOTP de 6 dígitos o con un código de recuperación. Si es correcto, se llama a `sessions.open`, se descarta el desafío y se devuelve el estado de sesión como hoy.

Hasta el paso 3 no existe ficha de sesión. Las rutas protegidas exigen `route.auth` (`interfaces/gui/app.py:_dispatch`, línea 295), así que ninguna petición llega a ellas sin ficha. La terminal y la CLI usan la misma lógica a través de `SecurityService`, con dos operaciones nuevas (propuesta: `iniciar_login` y `completar_login`), para no duplicarla en cada interfaz.

Límites, separados:

| Contador | Dónde | Regla |
|---|---|---|
| Contraseña | `accounts.failed_attempts` y `locked_until` | Sin cambios: 5 fallos y 15 minutos. Los fallos de código no la incrementan, y un código correcto no la reinicia. |
| Código TOTP por cuenta | Columnas nuevas en `mfa_factors` | 5 fallos seguidos y 15 minutos de bloqueo. Un código correcto pone el contador a cero. Los fallos de contraseña no lo incrementan. |
| Por desafío | `WebSession` | 3 intentos y 2 minutos. Agotado el desafío hay que volver a introducir la contraseña. |
| Desafíos pendientes en el proceso | `interfaces/gui/app.py` | Límite global (propuesta: 64), con el mismo criterio que `_admit` (líneas 330-348), para que la memoria no crezca sin control. |

El contador por cuenta es el que limita de verdad la adivinación. Quien conozca la contraseña puede repetir el paso 1 para obtener tres intentos nuevos, pero los fallos se acumulan en el contador de la cuenta.

El bloqueo de código también puede usarse para molestar al administrador: 5 fallos bloquean su código durante 15 minutos. Es un coste aceptado, y el motivo queda en la auditoría.

Mensajes: todos los fallos del paso 2 (código incorrecto, bloqueo, desafío caducado, código de recuperación no válido, secreto ilegible) devuelven `CREDENTIALS_MESSAGE` con 401, igual que los fallos del paso 1. Un mensaje más preciso revelaría que la contraseña era correcta.

Riesgo de oráculo: en una cuenta administradora, una contraseña correcta produce el desafío y una incorrecta produce el 401 genérico. Quien pruebe contraseñas puede distinguir ambos casos. Las cuentas no administradoras no cambian. Recomendación: aceptar el riesgo y documentarlo, porque el bloqueo de contraseña sigue aplicando y el atacante aún necesita el factor (pendiente D7).

Terminal y CLI: piden el código después de la contraseña. La CLI con `--contrasena_desde_entrada` tendría que recibir también el código por entrada estándar. Las automatizaciones que usan cuentas administradoras dejan de funcionar sin ese cambio (pendiente D9).

Reautenticación: propuesta de que, para administradores con factor, `sessions.reauthenticate` (línea 156) pida además el código. Así el robo de una sesión combinado con la contraseña no basta para operaciones críticas (pendiente D8).

## 8. Recuperación administrativa

Restablecer el segundo factor de otra cuenta:

- Lo hace otra cuenta con `seguridad:nucleo:cuenta:administrar`, a través del guardián: `guard.run` (`security/guard.py:114`), con confirmación y reautenticación reciente (`_authorize`, líneas 174-177).
- La cuenta que actúa debe tener su propio factor activo. No se puede restablecer el factor de uno mismo.
- Operación en una transacción: se borran el secreto y los códigos de recuperación del objetivo. El objetivo queda sin factor, y en su siguiente inicio debe enrolar uno (el enrolamiento es la regla y no un estado que haya que guardar). Se cierran todas sus sesiones (`sessions.close_all`, línea 147) y se registra `mfa.reset` con el actor y el objetivo.
- El administrador restablecido conserva su rol. Por eso no hace falta la comprobación de `_ensure_another_administrator` (`security/accounts.py:345`).

Reglas:

- No hay ninguna operación para desactivar el factor. Solo se puede restablecer, y el restablecimiento obliga a enrolar de nuevo.
- Cada cambio de estado del factor deja un evento: `mfa.enrolled`, `mfa.reset`, `mfa.recovery_used`, `mfa.recovery_regenerated`, `mfa.secret_unreadable`, `mfa.challenge_blocked`. Se declaran en `core/events.py`, cuyo catálogo es cerrado: `build_event` (línea 128) rechaza nombres no declarados y claves con nombres sensibles. Ninguna carga contiene el código ni el secreto.
- Un evento deja constancia, pero no impide nada. Por eso la página de seguridad (`PAGE_RULES`, clave `seguridad`, `interfaces/gui/app.py:111`) debe mostrar cuántos administradores tienen factor activo.

Qué pasa si no queda ningún administrador con factor:

| Situación | Resultado | Respuesta |
|---|---|---|
| Tras la migración, los administradores todavía no han enrolado | Nadie tiene factor aún, pero nadie entra sin enrolar. La primera contraseña correcta obliga al enrolamiento. | Ninguna. Es el estado normal durante la transición. |
| Todos los administradores con factor han perdido el dispositivo, no tienen códigos y el secreto es ilegible | Nadie puede completar el paso 2, y no hay ningún actor que restablezca el factor por la API. | Procedimiento local (abajo). |
| Solo queda un administrador y su factor está activo | No hay otro actor que pueda restablecer el factor de otro. | Procedimiento local. |

Procedimiento local (pendiente D10): un comando de la terminal que solo se ejecuta en el equipo, con la cuenta de Windows que instaló la plataforma, con confirmación escrita y un evento `mfa.reset_local`. No es un atajo desde la interfaz. Quien escribe en `storage/` puede alterar la base de datos (`docs/seguridad.md`, "Integridad de la auditoría"), así que esta vía es una frontera de confianza del equipo y no de la aplicación. Editar la base a mano queda prohibido.

## 9. Migración

- Migración de esquema nueva, versión 18, nombre `segundo_factor_administradores`. La última existente es la 17 (`storage/migrations.py`, `MIGRATIONS`, línea 21; la versión 17 empieza en la línea 708).
- Tablas:
  - `mfa_factors`: `username` como clave primaria con clave externa a `accounts` (`ON DELETE CASCADE`), `scheme`, `secret_protected BLOB NOT NULL`, `last_step INTEGER NOT NULL DEFAULT -1`, `failed_totp_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_totp_attempts >= 0)`, `totp_locked_until TEXT` y `enrolled_at TEXT NOT NULL`.
  - `mfa_recovery_codes`: `id` autoincremental, `username` con clave externa a `accounts` (`ON DELETE CASCADE`), `code_hash TEXT NOT NULL` y `used_at TEXT`, con índice por usuario.
- Sin datos iniciales. La migración no crea filas para los administradores existentes. La regla "administrador sin factor activo" se evalúa en cada inicio de sesión, así que no hay nada que copiar.
- Sin `down` (pendiente D11). `Migration.down` vacío marca la migración como no reversible (`storage/migrations.py`, línea 18). Si pudiera revertirse, los secretos se perderían sin aviso. Además, `apply_migrations` (línea 757, comprobación en 765-767) rechaza una base con migraciones que el código no conoce, así que una versión anterior no arranca sobre una base migrada y no puede desactivar el factor en silencio.
- Copia previa: ya existe. `kernel/composition.py` (líneas 102-105) crea `natxajo-previa-v<versión pendiente>-<sello>.db` antes de aplicar las migraciones, si la base ya existía. Con esta migración el nombre será `natxajo-previa-v18-...`. `Database.snapshot` (`storage/database.py:81`) no sobrescribe archivos. La restauración es manual, copiando el archivo, porque `BackupManager.restore` no tiene llamadores (`docs/seguridad.md`).
- Cierre de sesiones de administradores tras la migración (propuesta): el arranque cierra las sesiones vigentes de las cuentas administradoras con `sessions.close_all`, para que ninguna sesión abierta antes del factor siga viva. Queda registrado en la auditoría.
- Orden de despliegue: (1) copia previa automática; (2) migración; (3) cierre de sesiones de administradores; (4) enrolamiento obligatorio en el primer inicio de cada administrador (sección 6).

## 10. Pruebas previstas, riesgos y decisiones pendientes

### 10.1 Pruebas previstas

No se han ejecutado. Son el plan para la implementación.

- TOTP (`core/totp.py`): vectores RFC 6238 (T = 59 da 287082 y T = 1111111109 da 081804, en 6 dígitos). La ventana acepta T-1 y T+1 y rechaza T-2 y T+2. Un paso aceptado no se acepta otra vez. La ida y vuelta en base32 conserva el secreto, que mide 20 bytes.
- Códigos de recuperación: el hash verifica, el código no aparece en claro en la base, el uso es único (dos usos simultáneos dan un solo éxito) y regenerar invalida los anteriores.
- DPAPI: solo en la CI de Windows (`windows-latest`). Cifrar y descifrar, el blob no contiene el secreto, otra cuenta no descifra, y el error se trata como secreto ilegible. En otros sistemas, con el protector falso, el enrolamiento sin protector se rechaza.
- Inicio de sesión: contraseña incorrecta da 401 con el mensaje genérico, idéntico al de cuenta inexistente. Un administrador con contraseña correcta recibe el desafío, y no aparece ninguna fila en `sessions` hasta el código correcto. Un usuario no administrador no cambia (regresión con `tests/test_security.py`, `tests/test_gui_http.py` y `tests/test_sesiones_limite.py`). Los límites son independientes en ambos sentidos, el desafío caduca y sus 3 intentos se agotan. Todos los fallos del paso 2 devuelven el mismo cuerpo de respuesta.
- Enrolamiento: ninguna fila en `mfa_factors` antes de la confirmación, un código erróneo no escribe nada, el correcto escribe y muestra los códigos una sola vez, y un paso ya usado se rechaza.
- Recuperación: el guardián exige permiso, confirmación y reautenticación; no hay autorrecuperación; un actor sin factor no puede restablecer; se cierran las sesiones del objetivo y se registran los eventos.
- Migración: de la versión 17 a la 18 con datos existentes. Se crea la copia `natxajo-previa-v18`, un administrador existente debe enrolar en su siguiente inicio, y una base 18 no arranca con código 17. Plantillas: `tests/test_migraciones_etapa4.py`, `tests/test_migrations_stage2.py` y `tests/test_copias_sqlite.py`.
- Eventos: todos declarados en el catálogo, y ninguna carga contiene el código ni el secreto.
- Terminal y CLI: flujo con código. La CLI no interactiva se ajusta según D9.
- Windows: añadir a `docs/PRUEBAS_WINDOWS.md` el enrolamiento con una aplicación de autenticación real, y comprobar que DPAPI sigue descifrando después de cambiar la contraseña de Windows.

### 10.2 Riesgos

| Riesgo | Mitigación |
|---|---|
| Oráculo de contraseña en cuentas administradoras (sección 7) | Aceptar y documentar (D7). El bloqueo de contraseña sigue aplicando. |
| Bloqueo de código usado para molestar al administrador (15 minutos) | Coste aceptado. Queda en la auditoría. |
| DPAPI no protege frente a código que se ejecute como la misma cuenta | Límite documentado. Reduce la exposición frente a copias y a otras cuentas. |
| Pérdida de la clave DPAPI tras restablecer la contraseña de Windows | Códigos de recuperación independientes de DPAPI. Procedimiento de la sección 8. |
| Copias que no son portables entre equipos | Las contraseñas no se ven afectadas. Re-enrolar tras restaurar. |
| Phishing en tiempo real del código | TOTP no resiste el phishing. Se acepta en la versión 1. FIDO2 queda como evolución. |
| Reloj del equipo desfasado (la ventana es de ±30 segundos) | Sincronización horaria de Windows, indicada en el manual. |
| El cálculo TOTP en Python no es de tiempo constante | Aceptado: el código es de un solo uso y dura 30 segundos. La comparación sí es de tiempo constante. |
| Códigos de recuperación impresos o guardados en papel | Advertencia al mostrarlos. Regeneración disponible. |
| Automatizaciones de la CLI con cuentas administradoras | Pendiente D9. |
| Secretos pendientes y desafíos en memoria se pierden al reiniciar | Aceptado: el usuario repite el paso. |

### 10.3 Decisiones pendientes

- D1. Alcance: rol `administrador` (propuesto en la sección 2) o cualquier permiso crítico en efecto.
- D2. Longitud de los códigos de recuperación: 80 bits (recomendado) o 50 bits.
- D3. Tras usar un código de recuperación, enrolar de nuevo (recomendado) o no.
- D4. Código QR en la primera fase: no (recomendado, porque exige un codificador QR en Python puro) o sí.
- D5. Ámbito DPAPI: `CurrentUser` (recomendado) o `LocalMachine`, que permite descifrar a cualquier cuenta local.
- D6. Sistemas sin DPAPI: MFA deshabilitado (recomendado) o aceptar una dependencia de cifrado.
- D7. Oráculo de contraseña: aceptar y documentar (recomendado) o un desafío uniforme para todas las cuentas, que cambiaría el flujo de las cuentas no administradoras.
- D8. Reautenticación de administradores con código además de la contraseña (recomendado).
- D9. CLI no interactiva para administradores: pedir el código por entrada estándar (recomendado, documentando la automatización afectada) o restringir esas cuentas.
- D10. Procedimiento local para cuando no queda ningún administrador con factor: sí, con confirmación y evento (recomendado), o solo reinstalación.
- D11. Migración 18 irreversible (recomendado) o reversible con pérdida de factores.
- D12. Bloqueo TOTP de 5 fallos y 15 minutos, igual que la contraseña (propuesto).
