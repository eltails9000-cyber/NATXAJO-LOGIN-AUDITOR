# Mantenimiento

Estado: diagnóstico y limpieza implementados y probados en Linux (etapa 4). Windows no verificado.

El mantenimiento es de **plataforma**: solo las cuentas de la empresa `plataforma` lo usan. El
diagnóstico no repara nada; indica qué revisar. La única acción que borra archivos es la limpieza de
temporales, y exige confirmación y reautenticación recientes.

## Diagnóstico

`diagnose(token)` ejecuta ocho comprobaciones de solo lectura. Cada una devuelve un estado y un detalle
en español.

| Comprobación | Qué mira | `ok` | `aviso` | `error` |
|---|---|---|---|---|
| `python` | Versión del intérprete | 3.11 o posterior | — | anterior a 3.11 |
| `sqlite` | Versión de SQLite | 3.35.0 o posterior | anterior a 3.35.0 (revertir las migraciones 6 y 8 la necesita) | — |
| `base_de_datos` | `PRAGMA integrity_check` | `ok` | — | cualquier otro resultado |
| `migraciones` | Versiones pendientes | todas aplicadas | hay pendientes | — |
| `eventos` | Eventos fallidos y pendientes de entrega | sin fallidos | hay eventos fallidos | — |
| `copias` | Integridad de las copias (`BackupManager.integrity`) | sanas | — | hay problemas |
| `temporales` | Archivos `*.tmp` en las carpetas gestionadas | ninguno | hay alguno | — |
| `escritura` | Que las carpetas gestionadas se puedan escribir | escribibles | — | alguna no se puede escribir |

El estado general es el peor de los ocho: `error` si alguno falla, `aviso` si alguno avisa y `ok` en
otro caso.

Las carpetas gestionadas son `config/`, `storage/` y `reports/`, con sus subcarpetas directas.

## Limpieza de temporales

Un temporal es un archivo regular cuyo nombre termina en `.tmp` dentro de una carpeta gestionada. Los
escritores atómicos del proyecto crean un `.tmp` junto al destino y lo sustituyen al terminar; si el
proceso se interrumpe, el `.tmp` queda. La limpieza solo borra esos archivos.

Reglas:

- Nunca borra bases de datos, copias, informes, configuración ni ningún archivo sin el sufijo.
- Nunca sigue enlaces simbólicos, ni los considera temporales.
- Nunca toca archivos fuera de las carpetas gestionadas.
- Solo mira las subcarpetas directas: `reports/<empresa>/` sí, `reports/<empresa>/<otra>/` no.
- La antigüedad se mide con la fecha de modificación y debe estar entre 1 y 8760 horas. El valor por
  defecto es 24.

Dos operaciones:

1. `plan_cleanup(token, antigüedad)`: lista los temporales que se borrarían. No borra nada. Permiso
   de diagnóstico.
2. `apply_cleanup(token, antigüedad, confirmada)`: vuelve a calcular el plan en el momento de aplicar,
   registra primero el evento `maintenance.cleanup_started` con los archivos planeados, borra solo
   los que siguen cumpliendo las reglas y registra después `maintenance.cleanup_applied` con los
   eliminados. Es una operación **crítica**: sin confirmación explícita o sin reautenticación reciente,
   no hace nada.

Orden y fallos. Borrar no se puede deshacer, así que el inicio se registra antes del primer borrado:

- Si no se puede registrar el inicio, no se borra nada y el error original llega sin cambios.
- Si se borra y después no se puede registrar el resultado, la operación falla con un error que lo
  dice. El inicio queda en la auditoría como constancia. No se devuelve éxito.
- Un temporal borrado no se recupera. Un `.tmp` abandonado por un corte puede contener la única copia de
  una escritura no terminada: la limpieza lo elimina tras la antigüedad indicada, por diseño.

Devuelve `planeados` y `eliminados`. Si entre el plan y la aplicación un archivo cambia o desaparece,
no se borra y no cuenta como eliminado.

## Permisos

| Operación | Permiso | Ámbito |
|---|---|---|
| Diagnóstico y plan de limpieza | `mantenimiento:nucleo:diagnostico:leer` | solo plataforma |
| Aplicar la limpieza | `mantenimiento:nucleo:limpieza:ejecutar` | solo plataforma, crítica |

Una cuenta de empresa, aunque tenga rol de administrador, recibe «acceso denegado» en todas estas
operaciones. La prueba `test_company_administrators_cannot_diagnose_or_clean` lo cubre.

### Permisos de los archivos (POSIX)

En POSIX, la base de datos nueva, las copias de seguridad (la base y sus manifiestos), los snapshots previos a
una migración y el temporal de una restauración se crean con modo `0600`, que no depende del umask. Una base
que ya existe no se modifica: quien la creó decide sus permisos. Las copias de archivos que no son SQLite se
fuerzan también a `0600`, aunque el origen sea legible. La prueba `tests/test_permisos_archivos_sensibles.py`
lo comprueba con un umask abierto (`0022`).

En Windows el modo POSIX se ignora y se aplican las ACL heredadas de la carpeta. Esas pruebas se omiten allí:
no se afirma nada sobre permisos en Windows.

## Terminal

- Opción 26: diagnóstico general, con el estado de cada comprobación y su detalle.
- Opción 27: limpieza en dos pasos. Primero se muestra el plan con su antigüedad; después se pide la
  confirmación. Si no hay temporales, termina sin preguntar. Si la sesión no está reautenticada, la
  limpieza se rechaza y los archivos se conservan.

## Recuperación ante errores

Lo que el sistema hace cuando algo se interrumpe, y dónde está probado:

| Situación | Comportamiento | Prueba |
|---|---|---|
| Migración que falla a mitad | La transacción se revierte. La base queda en la versión anterior y se puede volver a migrar | `test_an_interrupted_evaluation_migration_leaves_the_v9_schema_intact`, `test_recovery_after_an_interruption_applies_the_real_migration` |
| Evaluación que falla al guardarse | No queda ninguna fila de la evaluación ni de sus hallazgos | `test_an_interrupted_evaluation_leaves_no_rows_behind` |
| Exportación que falla al registrarse | Se borra el archivo, no queda fila y se registra `report.failed` | `test_a_failed_export_leaves_no_file_and_no_row_and_is_recorded` |
| Temporal dejado por un corte | `temporales` lo reporta como `aviso`; la limpieza lo borra tras confirmación | `test_a_leftover_temporary_file_is_reported_as_a_warning` |
| Reversión de migraciones con SQLite antiguo | Se comprueba la versión antes de cambiar nada | `test_the_rollback_checks_the_sqlite_version_before_changing_anything` |
| Reversión que borraría datos | Se niega sin cambiar nada si hay filas en una tabla protegida (cola de eventos, auditoría, empresas creadas, evaluaciones, informes, etc.). Solo se revierte con `discard_data=True` | `test_rolling_back_to_7_refuses_while_the_outbox_holds_pending_events`, `test_every_table_dropped_by_a_reversion_is_protected_or_derived` |

Revertir la migración 8 (y, por tanto, cualquier versión anterior a ella) exige confirmación siempre que
la auditoría tenga eventos, porque quita las columnas de trazabilidad (`event_id`, `category`,
`company_id`, `actor`). La empresa `plataforma` no cuenta como dato del administrador: revertir la 6 solo
exige confirmación si hay empresas creadas después. `PROTECTED_BY_MIGRATION` y `DERIVED_TABLES` en
`storage/migrations.py` deciden qué tablas se protegen. Cualquier `DROP TABLE` nuevo de una reversión
debe figurar en una de las dos listas, y la prueba lo exige.

No existe una herramienta general de reparación automática. Una base dañada se diagnostica con la
opción 26. La restauración de la base desde una copia está en la opción 35 de la terminal; no existe
otra vía que sustituya la base viva (ver «Restauración de copias»).

## Restauración de copias

La base se restaura desde la opción 35 de la terminal. Es una operación crítica de plataforma:

1. La terminal lista las copias de `storage/backups` con su estado. Una copia no válida se muestra
   con su motivo y no se puede elegir.
2. Muestra el plan: copia, tamaño, fecha, base que se sustituye y los siete pasos.
3. Exige escribir `RESTAURAR` y reautenticarse. Cualquier otra respuesta cancela sin cambiar nada.
4. Al terminar, la sesión se cierra y la terminal sale. **Reinicie la plataforma** antes de volver a
   usarla: el proceso anterior tenía la base abierta.

Antes de sustituir la base se guarda una copia previa en la misma carpeta, con la etiqueta
`previa-restauracion`, y se verifica. Si falla algún paso antes de la sustitución, la base no cambia.
Si falla después, la base se recupera desde esa copia previa, y queda `backup.restore_failed` con la
fase en que falló. Si también falla la recuperación, la base queda con el contenido de la copia de
origen, el motivo lo dice y la copia previa sigue en la carpeta de copias.

**Constancia.** `backup.restore_started` y `backup.restore_completed` quedan en la auditoría de la
base restaurada. `backup.restore_started` persiste aunque después falle la sustitución o la base
previa se recupere. El diario `storage/restauraciones.jsonl` registra el mismo proceso fuera de la
base, con escritura sincronizada, y en el fallo incluye la fase, el SHA-256 de la copia y el nombre
de la copia previa. No guarda contraseñas ni contenido.

Los motivos de fallo se sanean antes de persistirse: no llevan rutas locales ni el nombre de la cuenta
del sistema, que se sustituyen por `<ruta>` y `<usuario>`. Se conservan el tipo de error, su mensaje
y la fase. Para un error de SQLite el motivo es, por ejemplo, `OperationalError: …`. El error que ve
quien ejecuta la restauración no cambia. El manifiesto de cada copia sí guarda la ruta de origen (campo
`source`); no se ha cambiado porque su formato es el de las copias existentes.

Un rechazo antes de escribir (copia alterada, versión incompatible, manifiesto ajeno) deja solo
`backup.restore_failed` en la auditoría y una línea en el diario. No cambia los datos de negocio de
la base ni la copia.

**Antes de restaurar, compruebe:**

- Que la copia es la que quiere. Una restauración deshace todo lo ocurrido en la base desde la fecha
  de la copia, incluidas las cuentas y la auditoría.
- Que hay espacio en disco para la copia previa.
- Que ninguna otra instancia de la plataforma tiene abierta la base. Si la tiene, la restauración se
  rechaza sin tocar nada (ver «Bloqueo de instancia»).
- Que ningún otro hilo de esta misma instancia tiene una conexión abierta a la base. Una conexión así seguiría
  escribiendo en el archivo desplazado (en POSIX) o haría fallar la sustitución (en Windows). La restauración la
  comprueba antes de cerrar la base y, si la encuentra, no sustituye nada. El rechazo deja registrado el intento
  como fallido, la base vuelve a abrirse y el resto de hilos sigue usándola. Para restaurar, cierre antes esas
  otras conexiones y repita la operación. Las pruebas están en `tests/test_restauracion_otros_hilos.py`.

**Límites conocidos:**

- **Versión de la copia.** Antes de restaurarla, la copia se compara con las migraciones de esta
  instalación, sin migrarla. Se rechaza si es de una versión posterior, si tiene una migración
  desconocida, si el nombre de una migración no coincide, si le faltan migraciones intermedias o si
  su control de versiones está vacío o no existe. Una de versión anterior se admite: la base
  restaurada conserva su versión y la migración pendiente la aplica el siguiente arranque, que antes
  guarda su copia en `storage/migraciones`.
- **Nombres de las copias.** Llevan el instante con microsegundos. Si el nombre ya existe, la copia
  nueva toma el siguiente número (`-2`, `-3`…). Ninguna copia se sobrescribe, y el nombre de una copia
  existente no cambia.
- **Manifiesto.** Campos de `<copia>.manifest.json`:
  - `sha256`: obligatorio. Sin él el manifiesto no valida ninguna copia.
  - `backup`: nombre de la copia. Lo escriben todas las copias nuevas. Es opcional solo por
    compatibilidad: los manifiestos anteriores no lo tienen, y en ese caso solo valida el hash. Si la
    clave está, debe ser igual al nombre del archivo; un valor nulo o de otro tipo no se acepta.
  - `source` y `created_at`: informativos. No intervienen en la verificación.

  Una copia solo supera la verificación si su hash coincide con `sha256` y, cuando el manifiesto
  tiene `backup`, si ese campo nombra ese archivo. Un manifiesto de otra copia no puede validar esta,
  porque el hash no coincide con un contenido distinto, y el nombre no coincide aunque el contenido
  sea igual. Una copia renombrada, con su manifiesto, deja de superar la verificación.
- El bloqueo de instancia en Windows (`msvcrt.locking`) no se ha comprobado en Windows.

## Bloqueo de instancia

El núcleo toma `storage/natxajo.lock` antes de abrir la base y lo libera al parar. Si el proceso
termina de forma abrupta, el sistema operativo libera el bloqueo y no queda uno viejo. Una segunda
instancia recibe el mensaje «Otra instancia de NATXAJO tiene abierta la base de datos» y no toca
la base.

Los trabajos en segundo plano de la interfaz (pruebas HTTP y similares) crean su propio núcleo con
`bloqueo_compartido=True`. Ese núcleo no toma ni libera el bloqueo: usa el del proceso. Su arranque
se rechaza si el proceso no tiene el bloqueo de esa carpeta, por ejemplo si el núcleo principal ya se
paró. Un núcleo compartido nunca abre la base de otra instancia. Si el arranque del principal falla,
el bloqueo se libera, y la siguiente instancia puede tomarlo.

Ningún trabajo puede liberar el bloqueo del principal: el núcleo compartido no tiene el objeto de
bloqueo (su `stop()` no lo toca) y solo el `stop()` del principal lo libera. En el código actual, solo
`interfaces/gui/trabajos.py` construye un núcleo con `bloqueo_compartido=True`; `main.py` construye el
principal sin esa opción. Esa restricción es una práctica del código, no una comprobación de la
clase: un nuevo llamador debería revisarse como esta.

**Límites de este bloqueo:**

- Es exclusión entre procesos y, dentro de un proceso, un registro de los bloqueos que ese proceso
  tiene tomados. Cualquier código del mismo proceso que construya un núcleo compartido mientras el
  principal tiene el bloqueo lo podrá arrancar. No hay una protección extra dentro del proceso.
- Al cerrar la interfaz, `GuiServer.server_close` espera hasta 30 s a cada trabajo. Si un trabajo no
  termina en ese plazo, el principal para y libera el bloqueo mientras el trabajo aún tiene abierta
  su conexión a la base. El proceso termina enseguida y el sistema operativo cierra esa conexión,
  pero durante ese intervalo otra instancia podría tomar el bloqueo. Evitarlo exigiría contar los
  núcleos compartidos activos y retrasar la liberación hasta que el último se cierre. No está
  implementado: es un mecanismo nuevo y su necesidad debe decidirla quien mantiene la plataforma.

## Pendiente

- Reparación automática de incidencias. El diagnóstico solo informa.
- Comprobación de migraciones desde una instalación anterior real (la cobertura usa una base
  construida con las migraciones 1 a 9, no una copia de una instalación en producción).
