# Duración de los trabajos sin sesión frente al límite de 120 minutos

Estado: medición de laboratorio completada. Código medido: commit `098aab6`, rama `instalacion-windows-powershell`. Esta medición no cambia código de producto, ni el límite de 120 minutos, ni la base real `storage/natxajo.db` (SHA-256 `dcc87c19504bd0676e7f6bb75598844e301e5c9d1f8e645e5e91529bf32fe6da` antes y después de todas las ejecuciones).

## Conclusión

- **Con los datos disponibles, 120 minutos son suficientes para los trabajos que la interfaz gráfica puede lanzar.** El peor caso derivado es de unos 23 minutos, con margen de más de cinco veces. Ese peor caso supone que cada petición agota el timeout máximo (30 s) y que la pausa es la máxima permitida (5 s).
- **No hay datos suficientes para afirmar que el límite sea adecuado frente a objetivos reales.** Todas las latencias medidas son de bucle local. No se ha medido el perfil con MFA en todos sus casos, ni TLS, ni la escala con campos personalizados.
- **No se recomienda aumentar el límite.** No hay evidencia que lo justifique.
- **Defecto introducido por `098aab6`, corregido:** los trabajos con concurrencia mayor que 1 fallaban en su primera petición (ver «Hallazgos»). La mitigación temporal (`cc00e03`) limitó a 1 la concurrencia de los trabajos con credencial. La corrección definitiva da a cada hilo su propia conexión a la base y retira esa mitigación. Con la concurrencia por defecto (1) nunca afectó. La duración de los trabajos no se ha vuelto a medir con concurrencia mayor que 1.
- **El límite no es una cota dura frente a un servidor que gotea.** Se comprueba entre peticiones, y `timeout_s` no acota el tiempo total de una petición.

Comprobado en todas las ejecuciones completadas: los trabajos no renuevan la sesión, la revalidación de permisos actúa en cada petición, y el vencimiento absoluto se aplica en 7200 s.

## Hallazgos que requieren decisión

### 1. Concurrencia mayor que 1 falla en trabajos desde `098aab6`

Es una regresión de mi commit de continuidad. Lo he comprobado con una prueba A/B: mismo trabajo, misma configuración (`concurrencia = 4`, laboratorio local).

| Árbol | Resultado | Peticiones enviadas |
|---|---|---|
| `8b1f7bd` (antes de la continuidad) | completado | 12 |
| `098aab6` (HEAD) | fallido: `SQLite objects created in a thread can only be used in that same thread` | 0 |

- En las mediciones, los 31 trabajos con `concurrencia = 4` fallaron así, sin enviar ninguna petición.
- **Causa:** con `098aab6`, cada petición de un trabajo revalida la credencial (`Contexto.reservar` → `revalidar`). La revalidación consulta la tabla de cuentas con la conexión SQLite del hilo del trabajo, pero se ejecuta desde los hilos de concurrencia (`ThreadPoolExecutor` en `pruebas/motor.py`). SQLite rechaza ese acceso.
- **Por qué no lo detectaron las pruebas:** el test de concurrencia (`test_concurrencia_limitada_y_resultados_en_orden`) ejecuta el servicio directamente, sin credencial de trabajo. No hay ninguna prueba por la interfaz con concurrencia mayor que 1. Con el mismo servicio directo y `concurrencia = 4` la suite completa correctamente.
- **Alcance:** la concurrencia por defecto (1) no se ve afectada. Están afectadas las configuraciones con concurrencia mayor que 1, probadas con 4. Con 2 y 3 no se ha probado por la ruta de trabajos.

Mitigación temporal aplicada (fase 1, `cc00e03`): los trabajos con credencial usaron concurrencia efectiva 1, sin cambiar la configuración guardada. Corrección definitiva (fase 2): opción (b), implementada tras aprobar su diseño. Opciones consideradas:

- **a.** Revalidar en el hilo del trabajo y no en los hilos de concurrencia.
- **b.** Dar a cada hilo su propia conexión de lectura a la base.
- **c.** Limitar la concurrencia de los trabajos a 1 mientras tanto.
- **d.** Revertir `098aab6`, con la pérdida de la continuidad sin sesión.

### 2. `timeout_s` no acota el tiempo total de una petición

`ClienteHttp` aplica el timeout a cada operación de socket, no a la petición completa (`pruebas/cliente.py`: `socket.create_connection` y `respuesta.read(MAX_CUERPO_BYTES)`). La resolución DNS (`socket.getaddrinfo`, que se llama en cada petición) no lleva timeout propio: depende del resolutor del sistema.

Reproducido con un servidor local de goteo y `timeout_s = 2 s`:

| Servidor | Duración medida | Resultado |
|---|---|---|
| Silencio de 3 s | 2,00 s | cortada por timeout |
| Cuerpo de 10 bytes, uno cada 0,5 s | 5,00 s | respuesta completa, sin error |

Consecuencia: una petición puede durar más que `timeout_s`, y el peor caso de la sección «Peor caso» solo vale para servidores que no gotean.

### 3. El vencimiento y la cancelación se comprueban entre peticiones

`Contexto.reservar` comprueba la cancelación y revalida la credencial antes de cada petición. Una petición en vuelo no se interrumpe. Un servidor que gotee puede retrasar el vencimiento y también la cancelación. Es el mismo punto que el hallazgo 2.

## Método

### Entorno

- Plataforma real (`Kernel`) con una raíz de proyecto temporal por ejecución. La base real no se abre.
- Laboratorio HTTP local (`tests/laboratorio_http.py`, 127.0.0.1). Cuentas sintéticas `prueba-a` y `prueba-b`, y contraseñas de prueba. No se usa ninguna credencial real.
- Los trabajos se lanzan por la misma ruta que la interfaz gráfica: `GuiApp` → `Actions.iniciar_ejecucion` → `GestorTrabajos`, que crea su propio `Kernel` en el hilo del trabajo.
- Python 3.13.18. Valores de medición: `pausa_ms = 0`, `concurrencia = 1`, `timeout_s = 2` salvo que se indique otra cosa.

### Separación de tiempos

- **Preparación** (`t_preparacion`): arranque del kernel, laboratorio, inicio de sesión, reautenticación y registro del objetivo. No es duración de la suite.
- **Creación** (`t_creacion`): petición que valida el plan y emite la credencial del trabajo. Tampoco es duración de la suite.
- **Ejecución** (`t_ejecucion`): desde que la petición crea el trabajo hasta que la base marca la ejecución como terminada. Es la cifra que se compara con 120 minutos. Se sondea la base cada 20 ms, así que la resolución es de ±20 ms.

### Instrumentación (solo en el arnés, fuera del repositorio)

- Contadores de revalidaciones y de validaciones de sesión mediante parches de clase (`OperationGuard.revalidar`, `SessionStore.validate`), activos durante toda la ejecución del arnés. Se reinician al empezar la ventana de medición y se leen en el instante en que la base marca el fin, para no contar las consultas posteriores.
- Contador de peticiones que llegan al laboratorio: envoltorio sobre `LaboratorioHttp._atender`, independiente del motor.
- Ventana sin peticiones de la GUI: la sesión se deja inactiva 16 minutos antes de la ventana, con el mismo criterio que la prueba de continuidad, y se comprueba que no se renueva.
- Reloj simulado solo en `security/guard.py` y `core/credenciales.py`, para la prueba de vencimiento. La constante `DURACION_CREDENCIAL_TRABAJO_S` (7200 s) se usa tal cual.

### Estadística

- Se calculan mínimo, máximo, media, mediana y desviación típica.
- P95 solo con n ≥ 20 y P99 solo con n ≥ 100 (regla 1/(1−p)). Con n = 100, el P99 es el penúltimo valor: está en el límite de lo interpretable.
- Los grupos con n ≤ 5 no tienen percentiles.

## Resultados

### 1. Suites completas (100 ejecuciones por suite, latencia cero)

| Suite | Casos | Peticiones | Mín (s) | Máx (s) | Media (s) | Mediana (s) | Desv. (s) | P95 (s) | P99 (s) |
|---|---|---|---|---|---|---|---|---|---|
| validation | 6 | 12 | 0,0274 | 0,0543 | 0,0420 | 0,0418 | 0,0030 | 0,0451 | 0,0498 |
| format | 4 | 8 | 0,0211 | 0,0434 | 0,0347 | 0,0396 | 0,0085 | 0,0429 | 0,0431 |
| credentials | 3 | 6 | 0,0210 | 0,0564 | 0,0299 | 0,0294 | 0,0076 | 0,0419 | 0,0429 |
| synthetic-accounts (2 cuentas) | 4 | 8 | 0,0212 | 0,0533 | 0,0364 | 0,0413 | 0,0079 | 0,0435 | 0,0456 |
| login-validation | 10 | 20 | 0,0411 | 0,0715 | 0,0477 | 0,0434 | 0,0082 | 0,0629 | 0,0676 |
| custom-fields | 1 | 2 | 0,0192 | 0,0396 | 0,0241 | 0,0225 | 0,0037 | 0,0311 | 0,0395 |

Preparación ≈ 0,05 s y creación ≈ 0,004 s por ejecución. No se incluyen en la duración de la suite.

### 2. Procedimientos (una ejecución cada uno, `max_intentos = 10`)

| Procedimiento | Peticiones | Duración (s) | Estado |
|---|---|---|---|
| csrf | 6 | 0,040 | completado |
| mfa (formulario `mfa`) | 3 | 0,021 | completado |
| rate-limit | 20 | 0,041 | completado |
| response-check | 4 | 0,029 | completado |
| security-headers | 1 | 0,045 | completado (5 FAIL: el laboratorio por defecto no envía cabeceras de seguridad) |
| sessions | 2 | 0,022 | completado |
| timing | 20 | 0,043 | completado |
| tls | — | — | no medido (necesita certificado HTTPS) |

### 3. Sensibilidad a latencia y pausa (`validation`, 12 peticiones, concurrencia 1, 5 repeticiones)

| Retardo del servidor (s) | Pausa (ms) | Media (s) | Mediana (s) | R·P (s) | Σ latencias (s) | Residuo medio (s) |
|---|---|---|---|---|---|---|
| 0 | 0 | 0,042 | 0,042 | 0 | 0 | 0,042 |
| 0 | 100 | 1,257 | 1,257 | 1,20 | 0 | 0,057 |
| 0,1 | 0 | 0,648 | 0,648 | 0 | 0,6 | 0,048 |
| 0,1 | 100 | 1,858 | 1,857 | 1,20 | 0,6 | 0,058 |
| 0,25 | 0 | 1,588 | 1,559 | 0 | 1,5 | 0,088 |
| 0,25 | 100 | 2,846 | 2,755 | 1,20 | 1,5 | 0,146 |

El modelo observado es T ≈ R·P + Σᵢ Lᵢ + ε, con ε ≈ 0,04 a 0,15 s para 12 peticiones. El retardo del laboratorio solo afecta a las 6 peticiones POST de login, por eso Σ Lᵢ = 6 × retardo. Con concurrencia 4 el experimento falló (ver hallazgo 1), así que el efecto de la concurrencia no está medido.

### 4. Pausa máxima permitida (5000 ms, una ejecución)

Se usa la pausa máxima permitida, no la del código por defecto, que es 0. `validation` con retardo 0,2 s: **61,25 s** para 12 peticiones. El modelo predice 12 · 5 + 6 · 0,2 + 0,04 = 61,24 s.

### 5. Escala por la interfaz gráfica (3 repeticiones)

- `synthetic-accounts` con 10 cuentas, que es el máximo seleccionable en la GUI: **40 peticiones**, entre 0,062 y 0,084 s. Los 10 FAIL corresponden a las cuentas `c0` a `c9`, que no existen en el laboratorio; no afectan a la medición de tiempo.
- `rate-limit` con el límite de intentos por defecto (6): 12 peticiones, entre 0,041 y 0,043 s.

### 6. Vencimiento absoluto (7200 s, reloj simulado en el guardián)

| Salto de reloj con el trabajo en curso | Repeticiones | Resultado | Peticiones enviadas |
|---|---|---|---|
| +7190 s | 3 | completado | 12 (6 después del salto) |
| +7199 s | 3 | fallido: «la credencial del trabajo ha vencido» | 6, ninguna después del salto |
| +7201 s | 3 | fallido: «la credencial del trabajo ha vencido» | 6, ninguna después del salto |

El vencimiento se produce cuando el tiempo monótono transcurrido alcanza 7200 s. Con +7190 s (más ~1,5 s reales) no vence. La revalidación de la séptima petición detecta el vencimiento antes de enviarla. En el JSONL, las filas 1 a 3 son +7190 s y las filas 4 a 6 son +7199 s, por orden de ejecución.

### 7. Comprobaciones de seguridad

| Comprobación | Resultado |
|---|---|
| Revalidaciones = peticiones del motor | 647 de 647 |
| Peticiones recibidas por el laboratorio = peticiones del motor | 647 de 647 |
| Validaciones de sesión durante el trabajo | 0 en 647 de 647 |
| Última actividad de la sesión sin cambios tras 16 min de inactividad | 647 de 647 |

En las 6 ejecuciones de vencimiento, las validaciones de sesión durante el trabajo también fueron 0.

## Peor caso y margen

Supuestos: concurrencia 1 (medición hecha antes de la corrección del hallazgo 1), pausa de 5 s, y cada petición agotando el timeout de 30 s. Sin goteo.

| Caso | Peticiones | Duración máxima derivada | Frente a 120 min |
|---|---|---|---|
| Suite más grande por la GUI (`synthetic-accounts`, 10 cuentas) | 40 (medido) | 23,3 min | margen de 5,1 veces |
| Procedimiento más grande medido (`rate-limit` o `timing`, 10 intentos) | 20 (medido) | 11,7 min | margen de 10 veces |
| Interactiva (calculado: 20 · 30 + 19 · 10 + 600 + 30 s) | ≤ 21 | ≤ 23,7 min | margen de 5 veces |
| 50 cuentas a nivel de servicio, no alcanzable desde la GUI | 200 (medido) | 116,7 min | margen de 3,3 min |
| Presupuesto máximo de 500 peticiones | 500 | 4,9 h | superado; no alcanzable con el catálogo actual |

Con una latencia real de 1 s y pausa de 5 s, la suite de 40 peticiones tarda unos 4 minutos. En la práctica, la pausa domina y las latencias realistas quedan muy por debajo del peor caso.

El caso de 50 cuentas se ha confirmado a nivel de servicio (100 casos, 200 peticiones), pero la GUI admite como máximo 10 cuentas seleccionadas (`interfaces/gui/app.py`), así que no es alcanzable por un trabajo lanzado desde la interfaz. La terminal ejecuta las suites de forma síncrona con la sesión, no como trabajo con credencial, por lo que queda fuera de este límite.

## Limitaciones estadísticas y de alcance

1. **Latencia de bucle local.** Los tiempos de red reales no están medidos. El modelo es lineal en lo observado, pero la latencia de un objetivo real no se conoce.
2. **Muestras pequeñas en algunos grupos.** Sensibilidad con n = 5 y escala con n = 3. Las suites tienen n = 100, pero con un único perfil de laboratorio. Su variabilidad (desviación de milisegundos) refleja el bucle local, no la red.
3. **Concurrencia no medida por la ruta de trabajos.** La medición se hizo con concurrencia 1, antes de la corrección del hallazgo 1. El efecto de la concurrencia 4 sobre la duración no se ha medido.
4. **Perfiles incompletos.** Un solo caso por procedimiento. TLS no medido. Formulario MFA medido solo como procedimiento, no con todas sus suites.
5. **Escala por campos personalizados no medida.** El conteo de peticiones sale de un perfil de laboratorio con 2 peticiones por caso en el formulario de login.
6. **Goteo.** El límite no acota las peticiones en vuelo. La duración máxima de una petición no está acotada por `timeout_s`. Reproducido, no cuantificado para un ataque o un servidor real.
7. **Resolución de tiempos en la base.** `to_iso` guarda segundos enteros, así que los tiempos de la base solo sirven como comprobación gruesa. La medida principal es el reloj monótono.
8. **Interactiva calculada, no medida.** Requiere confirmación manual en cada ejecución.

## Reproducibilidad

Los scripts de medición están fuera del repositorio, en el directorio de trabajo de la sesión, porque añadirlos sería código de medición y se ha decidido no hacerlo sin autorización. Los datos en bruto (JSONL) están en `resultados/` de ese mismo directorio. El resumen agregado, con todas las cifras de este documento, está en `docs/mediciones/duracion_trabajos_resumen.json`.

Comandos ejecutados, en orden:

```
# Humo, base, sensibilidad, pausa máxima, escala, procedimientos, vencimiento y frontera
PYTHONDONTWRITEBYTECODE=1 python3 medir.py humo
PYTHONDONTWRITEBYTECODE=1 python3 medir.py base 100
PYTHONDONTWRITEBYTECODE=1 python3 medir.py sensibilidad 5
PYTHONDONTWRITEBYTECODE=1 python3 medir.py defecto
PYTHONDONTWRITEBYTECODE=1 python3 medir.py escala 3
PYTHONDONTWRITEBYTECODE=1 python3 procedimientos.py
PYTHONDONTWRITEBYTECODE=1 python3 medir.py expiracion 3
PYTHONDONTWRITEBYTECODE=1 python3 medir.py limite 3

# Diagnósticos: pilas de la regresión, A/B de concurrencia, plazo total, 50 cuentas por servicio
git archive 8b1f7bd | tar -x -C ab/8b1f7bd
PYTHONDONTWRITEBYTECODE=1 python3 ab/ab_trabajo.py ab/8b1f7bd
PYTHONDONTWRITEBYTECODE=1 python3 ab/ab_trabajo.py /home/claude/natxajo-login-auditor
PYTHONDONTWRITEBYTECODE=1 python3 diag/diagnostico_plazo.py
PYTHONDONTWRITEBYTECODE=1 python3 diag/servicio_50_cuentas.py

# Agregación (solo lectura de los JSONL)
python3 resumir.py
python3 contar_escala.py
```

## Lo que no cambia

- Ningún cambio de código de producto.
- El límite de 120 minutos sigue en 7200 s.
- La base real `storage/natxajo.db` no se ha abierto ni modificado.
- Ni cambio de rama, ni merge, ni borrado de archivos o copias.
