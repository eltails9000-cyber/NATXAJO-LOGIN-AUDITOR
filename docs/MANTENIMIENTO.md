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
   borra solo los archivos que siguen cumpliendo las reglas y registra el evento
   `maintenance.cleanup_applied` con los archivos eliminados. Es una operación **crítica**: sin
   confirmación explícita o sin reautenticación reciente, no hace nada.

Devuelve `planeados` y `eliminados`. Si entre el plan y la aplicación un archivo cambia o desaparece,
no se borra y no cuenta como eliminado.

## Permisos

| Operación | Permiso | Ámbito |
|---|---|---|
| Diagnóstico y plan de limpieza | `mantenimiento:nucleo:diagnostico:leer` | solo plataforma |
| Aplicar la limpieza | `mantenimiento:nucleo:limpieza:ejecutar` | solo plataforma, crítica |

Una cuenta de empresa, aunque tenga rol de administrador, recibe «acceso denegado» en todas estas
operaciones. La prueba `test_company_administrators_cannot_diagnose_or_clean` lo cubre.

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
`previa-restauracion`, y se verifica. Si falla algún paso, la base queda como estaba o se recupera
desde esa copia previa, y queda `backup.restore_failed` con la fase en que falló.

**Constancia.** `backup.restore_started` y `backup.restore_completed` quedan en la auditoría de la
base restaurada. `backup.restore_started` persiste aunque después falle la sustitución o la base
previa se recupere. El diario `storage/restauraciones.jsonl` registra el mismo proceso fuera de la
base, con escritura sincronizada, y en el fallo incluye la fase, el SHA-256 de la copia y el nombre
de la copia previa. No guarda contraseñas ni contenido.

Un rechazo antes de escribir (copia alterada, versión incompatible, manifiesto ajeno) deja solo
`backup.restore_failed` en la auditoría y una línea en el diario. No cambia los datos de negocio de
la base ni la copia.

**Antes de restaurar, compruebe:**

- Que la copia es la que quiere. Una restauración deshace todo lo ocurrido en la base desde la fecha
  de la copia, incluidas las cuentas y la auditoría.
- Que hay espacio en disco para la copia previa.
- Que ninguna otra instancia de la plataforma tiene abierta la base. Si la tiene, la restauración se
  rechaza sin tocar nada (ver «Bloqueo de instancia»).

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
- **Manifiesto.** Cada copia nueva guarda el nombre de la copia en su manifiesto, y una copia solo
  supera la verificación si el manifiesto nombra ese archivo. Una copia renombrada deja de superarla.
  Los manifiestos anteriores, sin ese campo, se validan solo por hash.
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

## Pendiente

- Reparación automática de incidencias. El diagnóstico solo informa.
- Comprobación de migraciones desde una instalación anterior real (la cobertura usa una base
  construida con las migraciones 1 a 9, no una copia de una instalación en producción).
