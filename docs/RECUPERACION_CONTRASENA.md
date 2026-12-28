# Recuperación de contraseña

Este documento describe cómo recupera una persona el acceso a NATXAJO cuando olvida su contraseña, qué garantías
da el mecanismo y qué no cubre. No hay correo verificado ni servidor SMTP en la plataforma, así que la recuperación
la autoriza un administrador de la propia plataforma.

## 1. Diagnóstico previo

Antes de cambiar nada se revisó la arquitectura existente:

- **Cuentas** (`security/accounts.py`): el nombre de usuario se normaliza a ASCII en minúsculas. La contraseña se
  guarda como PBKDF2-HMAC-SHA256 (`security/passwords.py`), con la política de longitud, caracteres distintos y lista
  de contraseñas comunes. Tras 5 fallos seguidos la cuenta se bloquea 15 minutos.
- **Sesiones** (`security/sessions.py`): los tokens se guardan por resumen. `close_all` cierra todas las sesiones de
  una cuenta dentro de la misma transacción que un cambio de contraseña.
- **Instalador** (`security/installer.py`): ya existía un patrón de código de un solo uso: 128 bits, hash PBKDF2,
  caducidad de 30 minutos, 5 intentos, transacción `BEGIN IMMEDIATE`. La recuperación reutiliza ese patrón.
- **Auditoría** (`storage/audit.py`): los eventos se validan contra un catálogo que rechaza claves con nombres
  sensibles. No había eventos de recuperación.
- **Interfaces**: la GUI, la CLI y la terminal llaman al mismo servicio (`SecurityService`), que pasa por el guardián
  para las operaciones críticas.
- **Migraciones**: 1 a 20 con reversión protegida. La 21 es la primera de esta fase.

Lo que no existía: un canal para verificar la identidad de una persona fuera de la plataforma. Por eso el
mecanismo no depende de conocer la contraseña anterior ni de un correo, y tampoco permite cambiar una contraseña
conociendo solo el nombre de usuario.

## 2. Diseño

Hay tres pasos. Ninguno cambia una contraseña sin el código que emite un administrador.

1. **Solicitud pública.** Cualquiera indica un nombre de cuenta. La respuesta es idéntica exista la cuenta o no
   (mismo mensaje, mismo cuerpo HTTP). Si la cuenta puede recuperarse, se registra una solicitud pendiente.
2. **Autorización administrativa.** Un administrador con permiso de administración de cuentas sobre la empresa de la
   cuenta aprueba la solicitud. La aprobación es crítica: exige confirmación y reautenticación reciente. El
   administrador elige la caducidad del código (de 5 a 60 minutos, 15 por defecto). El código se muestra una sola
   vez; en la base de datos solo queda su hash.
3. **Cambio con el código.** Quien tiene el nombre de cuenta y el código elige una contraseña nueva. Todo ocurre en
   una transacción: se cambia la contraseña, se cierran todas las sesiones de la cuenta, se quita el bloqueo por
   intentos y el código queda consumido.

### Garantías

| Garantía | Cómo se cumple |
| --- | --- |
| El código no se guarda en claro | Se genera con `secrets.token_urlsafe(16)`; solo se persiste su hash PBKDF2. `IssuedCode` oculta el código en `repr`. |
| Un solo uso | Tras el cambio la solicitud pasa a `usada`, el hash se borra y una transición de estado en la base lo impide de nuevo. |
| Caducidad limitada | El código caduca a los 5–60 minutos que elige el aprobador. La solicitud pendiente caduca a las 24 horas. |
| Intentos limitados | 5 códigos incorrectos bloquean la solicitud (`bloqueada`). Hace falta una aprobación nueva. |
| Solicitudes limitadas | Una solicitud abierta por cuenta (índice único parcial) y 3 solicitudes por cuenta cada 24 horas. |
| Concurrencia | Cada decisión va en `BEGIN IMMEDIATE`. Dos completados simultáneos con el mismo código: solo uno gana (prueba incluida). |
| Sin enumeración | Solicitud y completado responden igual para cuentas inexistentes, deshabilitadas o sin solicitud. |
| Sin autoaprobación | El servicio lo rechaza y la base lo impone con un `CHECK` (`approved_by <> username`). |
| Autoridad y ámbito | Autorizar exige `seguridad:nucleo:cuenta:administrar`, comprobado antes del ámbito. Una solicitud fuera de la empresa responde como si no existiera. |
| Sesiones cerradas | Tras el cambio se cierran todas las sesiones de la cuenta, en la misma transacción. |
| Auditoría sin secretos | Los eventos `recovery.*` llevan solo identificadores, nombres de cuenta, motivos y contadores. Ninguna prueba encuentra códigos ni contraseñas en la auditoría. |
| Datos intactos | Las cuentas, roles, permisos y la auditoría previa no se modifican (prueba de fotografía antes y después). |

Lo que **no** existe, a propósito: contraseñas maestras, claves universales, cuentas ocultas, puertas traseras ni
un cambio de contraseña por la ruta pública sin código.

## 3. Instrucciones exactas

### 3.0 Antes de necesitarlo: dos administradores o una clave de recuperación

Cree una segunda cuenta con el rol `administrador` mientras todavía puede entrar. Si solo hay una y pierde su
contraseña, nadie puede autorizar la recuperación. Si va a ser el único administrador, genere una clave de
recuperación: `docs/CLAVE_RECUPERACION.md`.

En la terminal: inicie sesión, reautentique con la opción **17**, elija la opción **14** (**Crear cuenta**), confirme,
pulse Enter en la empresa para usar `plataforma`, escriba el usuario y la contraseña, y ponga `administrador` como rol.
Guarde esa contraseña en un lugar distinto del de la cuenta principal.

Los nombres de cuenta, empresas e identificadores de solicitud son ejemplos.

### 3.1 Recuperar una cuenta, paso a paso

1. **La persona que perdió la contraseña pide la recuperación.**
   - GUI: en la pantalla de acceso, pulse **¿Olvidaste tu contraseña?**, escriba su usuario y pulse **Solicitar
     recuperación**.
   - Terminal: en la pantalla de usuario, deje el campo vacío. Escriba la cuenta cuando se lo pida.
   - CLI: `natxajo recuperacion solicitar --usuario operador_acme`
2. **Un administrador autoriza la solicitud.**
   - GUI: inicie sesión, abra **Usuarios**, localice el panel **Recuperaciones de contraseña**, elija la caducidad,
     pulse **Autorizar (crítica)**, confirme y reautentique si se lo pide. Copie el código que aparece.
   - Terminal: inicie sesión, reautentique con la opción **17** y elija la opción **37**, **Autorizar recuperaciones
     de contraseña**. Confirme, indique el identificador de la solicitud, escriba **a** y la caducidad en minutos.
   - CLI: `natxajo recuperacion pendientes --usuario admin` para ver el identificador y después
     `natxajo recuperacion aprobar --usuario admin --solicitud ID --minutos 15 --confirmar`.
3. **El administrador entrega el código a la persona titular**, en persona o por un canal que solo ella usa. El
   código no se vuelve a mostrar. Si se pierde, rechace la solicitud y repita desde el paso 1.
4. **La persona cambia la contraseña.**
   - GUI: pulse **¿Olvidaste tu contraseña?**, escriba su usuario y pulse **Solicitar recuperación**. En el segundo
     paso escriba el usuario, el código, la nueva contraseña dos veces y pulse **Cambiar contraseña**.
   - Terminal: deje el usuario vacío, escriba la cuenta, responda **sí** a la pregunta del código y escriba el código
     y la nueva contraseña dos veces, en lectura oculta.
   - CLI: `natxajo recuperacion completar --usuario operador_acme`, y escriba el código y las contraseñas cuando se
     lo pida, en lectura oculta. Para automatizar, `--contrasena-desde-entrada` lee tres líneas: código, nueva y
     repetición. En Windows esa opción solo admite contraseñas ASCII sin «?» (ver «Limitaciones»).
5. **La persona inicia sesión con la contraseña nueva.** Las sesiones anteriores de la cuenta ya no sirven.

### 3.2 Cancelar o revocar

- `natxajo recuperacion rechazar --usuario admin --solicitud ID --confirmar` cierra una solicitud abierta o revoca
  un código ya emitido. No se puede reabrir.
- En la GUI y la terminal, la misma acción está en el panel de recuperaciones y en la opción **37**.

### 3.3 Comandos de la CLI

| Comando | Sesión | Crítico | Argumentos |
| --- | --- | --- | --- |
| `recuperacion solicitar` | no | no | `--usuario` |
| `recuperacion completar` | no | no | `--usuario`, `--contrasena-desde-entrada` |
| `recuperacion pendientes` | sí | no | `--usuario`, `--json` |
| `recuperacion aprobar` | sí | sí | `--usuario`, `--solicitud ID`, `--minutos N` (5 a 60; 15 por defecto), `--confirmar` |
| `recuperacion rechazar` | sí | sí | `--usuario`, `--solicitud ID`, `--confirmar` |

El código y las contraseñas no aparecen en argumentos ni en registros. El código se imprime solo por la salida
estándar de `aprobar`, y solo una vez.

## 4. Migración 21

`recuperacion_contrasena` añade la tabla `account_recovery_requests`, con:

- estados `pendiente`, `aprobada`, `usada`, `bloqueada`, `caducada` y `rechazada`;
- un índice único parcial que permite una sola solicitud abierta por cuenta;
- índices por empresa y estado, y por cuenta y fecha;
- restricciones `CHECK` que impiden la autoaprobación, exigen el hash y la caducidad en una aprobación, y exigen
  `used_at` y ausencia de hash en una solicitud usada;
- tres disparadores: no borrar, no modificar una solicitud cerrada, y pasar a `usada` solo desde `aprobada`.

La migración no modifica ninguna migración anterior. Su reversión está protegida: revertirla con solicitudes dentro
exige `discard_data=True` explícito, como las demás tablas con datos de auditoría.

## 5. Pruebas

| Archivo | Qué cubre |
| --- | --- |
| `tests/test_recuperacion_contrasena.py` | Núcleo: flujo completo, cuenta inexistente, caducidad, token incorrecto, reutilizado, intentos, concurrencia, sin autorización, administrador sin permiso, ámbito, autoaprobación, política débil, cuenta deshabilitada, límite diario y restricciones de la base. |
| `tests/test_gui_recuperacion.py` | GUI: respuesta sin enumeración, campos ajenos, límite de frecuencia, flujo completo por HTTP, confirmación, permiso, ámbito de empresa, código fuera de auditoría y de listados. |
| `tests/test_cli_recuperacion_contrasena.py` | CLI: comandos sin sesión, flujo completo, entrada estándar, contraseñas que no coinciden, códigos de salida, el recorrido desde el punto de entrada real (`main`) y las tuberías de Windows que alteran la contraseña. |
| `tests/test_terminal_recuperacion.py` | Terminal: usuario vacío sin contar intentos, flujo completo, alcance de empresa, reautenticación previa. |
| `tests/test_migracion_21_recuperacion.py` | Esquema, índice único parcial, autoaprobación en la base, transiciones, borrado y reversión protegida. |

Los resultados de la última ejecución se registran en el informe de la fase.

## 6. Limitaciones

- **Sin correo ni canal verificado.** El código lo transmite el administrador a la persona titular por un canal
  fuera de la plataforma. Esa transmisión no está automatizada ni verificada por la plataforma.
- **Un solo administrador sin acceso.** Si la única cuenta con permiso de administración pierde su contraseña, este
  mecanismo no puede recuperarla: no hay otro administrador que autorice. No se añadió ninguna puerta trasera.
  Restaurar una copia de seguridad tampoco sirve: la restauración exige iniciar sesión y reautenticarse como
  administrador, y la copia contiene la contraseña que la cuenta tenía entonces. La protección es preventiva: una clave
  de recuperación generada antes (`docs/CLAVE_RECUPERACION.md`) o un segundo administrador (sección 3.0).
- **Tiempo de respuesta.** La solicitud no hace trabajo criptográfico para cuentas inexistentes, así que una diferencia
  de tiempo puede medirse. Las respuestas son idénticas en contenido. El completado sí iguala el coste para cuentas sin
  solicitud.
- **Límites de frecuencia.** La GUI aplica 5 peticiones por minuto por cuenta y 30 en total a los dos pasos públicos.
  La CLI y la terminal no tienen límite de frecuencia propio: su protección son los 5 intentos por código, las 3
  solicitudes diarias y la caducidad.
- **Contraseñas por tubería en Windows.** PowerShell 5.1 convierte en «?» cada letra con tilde o eñe que envía por una
  tubería a otro programa, y con otras codificaciones añade una marca inicial o altera esas letras. En Windows,
  `recuperacion completar --contrasena-desde-entrada` rechaza la entrada con «?» o con caracteres no ASCII antes de
  usar el código: no gasta ningún intento. La lectura oculta (sin esa opción) no tiene este límite. Los demás comandos
  que aceptan `--contrasena-desde-entrada` no hacen esta comprobación. Además, una tubería no llega al programa a
  través de `.\cli.ps1`, `.\natxajo.ps1` o `.\launcher.ps1`: use el comando `natxajo` o la lectura oculta.
- **Windows 10 y PowerShell 5.1.** Esta fase no cambió ningún script de PowerShell. Comprobado sin Windows: los
  scripts del repositorio contra el perfil de compatibilidad de Windows 10 con PowerShell 5.1 (PSScriptAnalyzer), los
  tipos de Python con la plataforma `win32` (mypy), la salida de los comandos en cp1252, cp850 y cp437, y una ruta con
  espacios y eñes. No comprobado: la ejecución en un Windows real, la lectura oculta en su consola y los permisos NTFS.
- **Base de la rama.** La rama parte de `origin/main` (33f73ba). No incluye los cambios de la Fase 12 que siguen sin
  confirmar en otra rama.
