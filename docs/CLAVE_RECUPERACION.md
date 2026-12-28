# Clave de recuperación del administrador

Para una instalación con un solo administrador. La recuperación normal (`docs/RECUPERACION_CONTRASENA.md`) necesita
que la autorice otro administrador. La clave de recuperación permite que el administrador recupere **su propia**
cuenta, con un secreto que generó antes y guarda fuera de la plataforma.

**Hay que generarla antes de olvidar la contraseña.** Si ya la olvidó y no tiene clave, vaya a la sección 4.

## 1. Preparar el respaldo

### En la terminal

1. Inicie sesión y reautentique con la opción **17**.
2. Elija la opción **38** (**Mi clave de recuperación**), escriba `g` y confirme con `sí`.
3. Indique los días de vigencia, de 30 a 1825 (Intro: 365).
4. Escriba la ruta de un archivo nuevo, mejor en una memoria USB, por ejemplo `E:\clave-natxajo.txt`. Con Intro, la
   clave se muestra en pantalla una sola vez.
5. Compruébela: opción **38**, `c`, y escriba la clave. El ensayo no la gasta.

### En la CLI

```powershell
natxajo recuperacion clave generar --usuario natxajo_admin --archivo E:\clave-natxajo.txt --confirmar
natxajo recuperacion clave comprobar --usuario natxajo_admin --archivo E:\clave-natxajo.txt --confirmar
natxajo recuperacion clave estado --usuario natxajo_admin
```

La contraseña se pide en lectura oculta.

### Dónde guardarla

- **Fuera del equipo**: un gestor de contraseñas de otro dispositivo, una memoria USB guardada o una hoja en un lugar
  cerrado. Si la deja en el equipo, quien lo robe tiene las dos cosas que necesita.
- La plataforma no permite guardarla dentro de su propia carpeta: quien copiara la base se llevaría la clave.
- En Windows, el archivo hereda los permisos de la carpeta donde se crea.

La terminal avisa al entrar si no tiene clave, si ha caducado o si le quedan 30 días o menos. La interfaz web muestra
el mismo aviso en **Usuarios**.

## 2. Recuperar el acceso

Se hace en el equipo donde está instalada la plataforma. La interfaz web no permite usar la clave.

**Antes, descarte dos causas que muestran el mismo mensaje que una contraseña incorrecta:** 5 fallos seguidos
bloquean la cuenta 15 minutos, y no se admiten más de 3 sesiones abiertas por cuenta.

**Terminal**

1. Abra NATXAJO y deje el usuario vacío (Intro).
2. Escriba la cuenta y responda `sí` cuando pregunte si tiene el código o la clave.
3. Escriba la clave y la contraseña nueva dos veces. No se ven al escribir.

**CLI**

```powershell
natxajo recuperacion clave usar --usuario natxajo_admin --archivo E:\clave-natxajo.txt
```

Sin `--archivo`, la clave se pide en lectura oculta. Las mayúsculas, los espacios y los guiones dan igual.

**Después**, inicie sesión con la contraseña nueva y **genere otra clave**: la usada ya no sirve.

## 3. Qué garantiza

| Garantía | Cómo |
|---|---|
| Demuestra posesión legítima | Solo la obtiene el administrador, con sesión, confirmación y reautenticación. Vale para su cuenta y su instalación |
| No está en la base | 160 bits aleatorios que se entregan una vez. La base guarda su hash PBKDF2, y lo borra al cerrarse la clave |
| Un solo uso | Contraseña, sesiones, clave y auditoría cambian en una sola transacción. Con dos usos a la vez, gana uno |
| Sesiones anteriores | Se cierran todas las de la cuenta. También sus solicitudes de recuperación abiertas |
| Caducidad | La elegida al generarla. Una clave caducada se cierra y atrasar el reloj no la recupera |
| Intentos | 5 fallos la bloquean 15 minutos. No se anula: si no, cualquiera podría destruir la única salida |
| Errores al copiarla | Se detectan antes de comprobarla y no gastan intentos |
| Sin pistas | Cuenta inexistente, sin clave, caducada, bloqueada o incorrecta: mismo mensaje. El motivo queda en la auditoría |
| Contención | Si otra cuenta cambia la contraseña del administrador, su clave se anula: pudo generarla un intruso |
| Cuenta no autorizada | No sirve si la cuenta está deshabilitada o ya no administra cuentas |

No es una contraseña maestra: no abre sesión, no sirve para otra cuenta y no existe hasta que su titular la genera.

### Auditoría

Eventos de seguridad: `recovery_key.issued`, `.checked`, `.revoked`, `.expired`, `.rejected` y `.used`. No contienen la
clave ni su hash. Los disparadores de la base rechazan modificar o borrar eventos, reabrir una clave cerrada y cambiar
la cuenta, las fechas o el hash de una clave activa.

Una clave mal copiada no llega a comprobarse, así que no genera ningún evento.

## 4. Si ya olvidó la contraseña y no tiene clave

Ninguna función de la plataforma puede devolverle el acceso, y es a propósito: cualquier vía sin un secreto previo
serviría también a otra persona sentada en el equipo.

| Alternativa | Qué hace falta | Qué se pierde |
|---|---|---|
| Esperar 15 minutos y volver a probar | Nada. Descarta el bloqueo temporal | Nada |
| Otro administrador de `plataforma` autoriza la recuperación | Que ya exista esa cuenta | Nada |
| Volver a una copia de `storage/backups` cuya contraseña sí recuerde | **Intervención del propietario**: cerrar NATXAJO, guardar aparte la carpeta `storage` completa y sustituir `natxajo.db` por la copia | Todo lo posterior a la copia en la base activa. La actual queda guardada |
| Instalación nueva en otra carpeta | **Configuración nueva**: cuentas, objetivos y autorizaciones desde cero | Nada se borra, pero los datos anteriores no se ven desde la plataforma nueva |

La restauración desde la terminal no sirve aquí, porque exige haber entrado. El cambio manual de la copia no queda en la
auditoría de la plataforma: anótelo aparte.

**Lo que no se ha implementado:** un restablecimiento que solo pida tener acceso al equipo. Es posible técnicamente,
pero convierte cualquier sesión de Windows abierta en acceso de administrador. Sería una decisión del propietario.

## 5. Límites

- **Quien puede escribir en `storage/natxajo.db` puede alterarlo todo**: contraseñas, claves y auditoría, quitando antes
  los disparadores. La clave no empeora ni evita ese riesgo. Proteja la cuenta de Windows y cifre el disco. La
  auditoría no está encadenada ni firmada (`docs/seguridad.md`).
- **Clave robada.** Con ella y acceso al equipo se puede tomar la cuenta. Si sospecha, anúlela: opción **38**, `a`.
- **Restaurar una copia antigua** devuelve también la contraseña y la clave de esa fecha. Genere otra después.
- **Clave perdida o caducada** con la contraseña olvidada: es el caso de la sección 4. Un segundo administrador sigue
  siendo la mejor protección, y las dos cosas se complementan.
- **Contraseñas por tubería en Windows**: `usar --contrasena-desde-entrada` solo admite ASCII sin «?», como
  `recuperacion completar`.

## 6. Migración 22

Añade la tabla `account_recovery_keys`, un índice y tres disparadores. No modifica datos existentes. Se aplica sola al
abrir la base, con copia previa automática. Si hay claves registradas, revertirla exige `discard_data=True`.

## 7. Pruebas

| Archivo | Qué cubre |
|---|---|
| `tests/test_clave_recuperacion.py` | Formato, éxito, conservación de datos, repetición, concurrencia, caducidad, abuso, contención, atomicidad, secretos, auditoría y migración 22 |
| `tests/test_clave_recuperacion_interfaces.py` | CLI desde `main()`, terminal, archivo de la clave y aviso de la interfaz web |
