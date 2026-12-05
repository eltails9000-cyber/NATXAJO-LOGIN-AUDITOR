# Diagnóstico del panel en solo lectura

`scripts/diagnostico_panel_solo_lectura.py` consulta la base de datos de NATXAJO-LOGIN-AUDITOR y
muestra dos cosas: las alertas de gravedad alta del panel y las sesiones que no están revocadas.

Solo lee. No modifica la base, no crea archivos, no ejecuta migraciones y no muestra secretos.

## Requisitos

- Python 3.11 o posterior.
- Solo usa la biblioteca estándar. No necesita instalar nada ni el entorno `.venv`.

## Cómo ejecutarlo en Windows (PowerShell)

1. Abra PowerShell y vaya a la carpeta del proyecto:

   ```powershell
   cd C:\ruta\a\natxajo-login-auditor
   ```

2. Ejecute el diagnóstico. Usa `storage\natxajo.db` del proyecto:

   ```powershell
   python scripts\diagnostico_panel_solo_lectura.py
   ```

   Si `python` no responde o abre la Microsoft Store, use el lanzador de Python:

   ```powershell
   py -3 scripts\diagnostico_panel_solo_lectura.py
   ```

3. Para revisar otra copia de la base, indique su ruta con `--base`:

   ```powershell
   python scripts\diagnostico_panel_solo_lectura.py --base "D:\copias\natxajo.db"
   ```

No hace falta cerrar la aplicación. Si la aplicación está escribiendo en ese momento, el script
espera hasta 5 segundos antes de rendirse.

## Qué muestra

**Alertas de gravedad alta.** Son los siete tipos que `interfaces/gui/readmodels.py` clasifica
como `alta`. El resultado sale del tipo de evento:

| Tipo de evento | Resultado mostrado |
| --- | --- |
| `operation.denied` | rechazo esperado |
| `plugin.rejected` | rechazo esperado |
| `installation.code_rejected` | rechazo esperado |
| `plugin.quarantined` | bloqueo |
| `plugin.publisher_revoked` | bloqueo |
| `account.login_blocked` | bloqueo |
| `report.failed` | error |

Para cada alerta se muestran el `event_id`, la fecha y hora (UTC), el tipo, la categoría, el
componente (lo que hay antes del primer punto del tipo), el resultado y la acción (lo que hay
después del punto, por ejemplo `denied`). Se listan las últimas 50 alertas y el total.

Solo aparecen hasta cuatro datos del payload, y únicamente de una lista blanca de claves cortas:
`permission`, `format`, `intentos` y `version`. Con valores sin espacios y de longitud limitada.

**Sesiones activas.** Son las sesiones con `revoked_at` vacío. Por cada una se muestran un número
de sesión interno, la cuenta como hash truncado, la creación, la última actividad, la expiración
y el estado, con las reglas de `security/sessions.py`:

- `vigente`.
- `caducada: más de 15 min sin actividad` (inactividad).
- `caducada: pasó la caducidad absoluta` (8 h desde el inicio, guardadas en `expires_at`).
- `caducada: fecha no válida`.

**Resumen y avisos.** Conteos por tipo de alerta, alertas mostradas, sesiones vigentes y caducadas.
Avisa si hay sesiones caducadas que siguen sin revocar y si alguna cuenta supera las 3 sesiones
vigentes. Las cuentas se identifican por hash, nunca por nombre.

## Qué no muestra

- No muestra el payload completo ni el texto de los motivos. Pueden contener rutas con el nombre
  del usuario de Windows.
- No muestra nombres de usuario. Cada cuenta aparece como los 8 primeros caracteres del SHA-256
  de su nombre.
- No muestra tokens, hashes de fichas de sesión, hashes de contraseña, códigos de instalación,
  cookies ni configuración.
- No muestra las sesiones revocadas, ni las empresas ni el campo `actor`.
- No muestra eventos de gravedad media o baja. Por ejemplo `operation.failed`,
  `account.login_failed` o `session.limit_reached` no están en el conjunto de gravedad alta.
- No decide si una alerta es un ataque. Solo clasifica y cuenta.

El hash de cuenta sirve para correlacionar eventos, pero no anonimiza: quien tenga una lista de
nombres posibles puede comprobar cuál corresponde a cada hash.

Antes de enviar la salida a otra persona, revísela. Contiene identificadores de evento y fechas.

## Garantías de lectura

- La base se abre con `sqlite3.connect("file:...?mode=ro", uri=True)` y además con
  `PRAGMA query_only`. Cualquier escritura falla.
- No usa `Database`, `Kernel` ni migraciones.
- Si el archivo no existe, sale con código 1 y no crea nada, ni el archivo ni su carpeta.

## Códigos de salida

- `0`: diagnóstico completado. Puede haber alertas o avisos.
- `1`: no existe el archivo, no se puede abrir, o no tiene el esquema esperado.

## Limitaciones

- El panel muestra como máximo cinco alertas de gravedad alta. Este diagnóstico muestra hasta 50.
- Las fechas se muestran en UTC, como se guardan en la base.
- La caducidad absoluta se comprueba con la fecha `expires_at` que guarda la aplicación.

## Pruebas

Las pruebas usan bases temporales creadas con las migraciones reales de la aplicación:

```powershell
python -m pytest -p no:cacheprovider tests\test_diagnostico_panel_solo_lectura.py
```
