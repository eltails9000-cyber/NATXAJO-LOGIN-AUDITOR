# Instalación de NATXAJO-LOGIN-AUDITOR en Windows

> **NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE · STATUS: NOT PRODUCTION READY**
>
> This is a pre-release version intended for testing and evaluation. It is not recommended for production environments.
>
> Esta instalación no está verificada en Windows: los scripts tienen pruebas estáticas en Linux, pero no
> se han ejecutado en un equipo Windows. El procedimiento de validación está en `docs/PRUEBAS_WINDOWS.md`
> y en `scripts/validacion-windows.ps1`.

Esta guía parte de cero. No hace falta saber Python, pip, Git ni los entornos virtuales: cada paso
trae el comando listo para copiar y pegar en PowerShell.

Si algo no funciona, empiece por `.\diagnostico.ps1` (sección 10) y por la lista de errores frecuentes
(sección 11).

## 1. Qué necesita instalar

- **Python 3.11 o posterior, de 64 bits.** Es el único programa que hay que instalar a mano.
- **PowerShell.** Ya viene con Windows (Windows PowerShell 5.1). PowerShell 7 también funciona.
- **Conexión a Internet** solo para la primera instalación: pip descarga las herramientas de empaquetado.
- **Permisos de escritura** en la carpeta del proyecto. No hacen falta permisos de administrador.

## 2. Versiones compatibles

| Componente | Compatible |
|---|---|
| Windows | 10 u 11, de 64 bits |
| Python | 3.11 o posterior, de 64 bits (3.11, 3.12 o 3.13) |
| PowerShell | Windows PowerShell 5.1 o PowerShell 7.x |

Python de 32 bits, Python anterior a 3.11 y los alias de la Microsoft Store no se usan.

## 3. Comprobar si Python está instalado

Abra PowerShell (sección 6) y ejecute:

```powershell
python --version
py -3.11 --version
```

Si aparece algo como `Python 3.12.4`, Python está instalado. Si se abre la Microsoft Store o aparece
«no se encontró», no lo está: siga la sección 4.

## 4. Instalar Python si falta

1. Entre en la página oficial: https://www.python.org/downloads/windows/
2. Descargue **«Windows installer (64-bit)»** de la versión 3.11 o posterior.
3. Ejecútelo y marque **«Add python.exe to PATH»**. Esa opción la pone el instalador de Python, no
   NATXAJO-LOGIN-AUDITOR.
4. Cierre PowerShell, ábralo de nuevo y compruebe con `python --version`.

Si solo aparecen alias de la Microsoft Store, desactívelos en **Configuración > Aplicaciones >
Configuración avanzada de aplicaciones > Alias de ejecución de aplicaciones**.

## 5. Descargar el proyecto

Dos opciones:

- **Sin Git:** en la página del repositorio, **Code > Download ZIP**. Descomprima el archivo en una
  carpeta de su usuario, por ejemplo `Documentos\NATXAJO-LOGIN-AUDITOR`.
- **Con Git:**

  ```powershell
  git clone https://github.com/eltails9000-cyber/NATXAJO-LOGIN-AUDITOR.git "$HOME\Documentos\NATXAJO-LOGIN-AUDITOR"
  ```

No lo instale en `C:\Program Files` ni en carpetas que necesiten permisos de administrador.

## 6. Abrir PowerShell en la carpeta del proyecto

Opción fácil: abra la carpeta en el Explorador, haga clic en la barra de direcciones, escriba
`powershell` y pulse Intro.

O bien: Inicio > PowerShell, y después:

```powershell
cd "$HOME\Documentos\NATXAJO-LOGIN-AUDITOR"
```

Los comandos de esta guía funcionan desde cualquier carpeta, pero así es más fácil seguirlos.

## 7. Ejecutar el instalador

```powershell
.\install.ps1
```

El instalador:

1. Comprueba Windows, la arquitectura de 64 bits y que la carpeta se puede escribir.
2. Busca Python 3.11 o posterior de 64 bits. Si no lo encuentra, muestra cómo instalarlo y se detiene.
3. Crea el entorno virtual `.venv` dentro del proyecto.
4. Instala el paquete en modo editable: el comando sigue funcionando al actualizar el código.
5. Crea las carpetas `config`, `storage` y `reports` si no existen.
6. Comprueba que la aplicación responde y muestra un resumen.

Si se ejecuta otra vez, reutiliza el entorno que funciona y no borra nada.

**Si Windows bloquea el script** («la ejecución de scripts está deshabilitada en este sistema»), permita
los scripts solo en esta ventana de PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install.ps1
```

Ese cambio dura hasta que cierre la ventana: no modifica la configuración de Windows ni la de su usuario.
No recomendamos cambiar la política de ejecución de forma permanente.

Si los archivos se descargaron como ZIP, Windows puede marcarlos como bloqueados. Para quitar esa marca
solo de los scripts del proyecto:

```powershell
Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File
```

## 8. Iniciar la interfaz gráfica

```powershell
.\start.ps1
```

Se abre el navegador predeterminado de Windows en una dirección del tipo `http://127.0.0.1:PUERTO/`.
Solo escucha en su propio equipo. Para detenerla, pulse **Ctrl+C** en la ventana de PowerShell.

Para ver la dirección sin abrir el navegador:

```powershell
.\start.ps1 -SinNavegador
```

## 9. Usar la línea de comandos

```powershell
.\cli.ps1 --help
.\cli.ps1 forms list --usuario admin
.\cli.ps1 requests history --json
```

`--help` muestra los grupos de comandos (`forms`, `auth`, `security`, `requests`, `reports`, `test`,
`targets` y `accounts`). Para ver las acciones de un grupo: `.\cli.ps1 forms --help`.
La contraseña se pide sin mostrarla en pantalla.

Desde el Símbolo del sistema (CMD) use `natxajo.cmd` con los mismos argumentos. CMD interpreta los
caracteres `&`, `|`, `<`, `>` y `^` que aparezcan sin comillas en un argumento, antes de que llegue al
programa. Entrecomille siempre esos argumentos, por ejemplo `natxajo.cmd forms list --usuario "a&b"`.
Esto no se ha comprobado en Windows todavía (vea la sección 16).

## 10. Comprobar el estado de la instalación

```powershell
.\diagnostico.ps1
```

Muestra la versión de Windows y de PowerShell, Python, el entorno, el paquete, los archivos principales,
la configuración y los recursos de la GUI. Después arranca la interfaz en segundo plano, comprueba que
responde y la detiene. Termina con código 1 si hay algún error. Para omitir la comprobación de inicio:
`.\diagnostico.ps1 -SinInicio`.

El diagnóstico nunca muestra contraseñas, tokens ni el contenido de la configuración.

## 11. Errores frecuentes

| Mensaje | Qué hacer |
|---|---|
| «No se encontró Python 3.11 o posterior» | Instale Python (sección 4) y abra PowerShell de nuevo. |
| Solo aparecen alias de la Microsoft Store | Desactive los alias de `python.exe` (sección 4). |
| «La ejecución de scripts está deshabilitada» | Use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` en esa ventana (sección 7). |
| «No se puede escribir en …» | Copie el proyecto a `Documentos` o a otra carpeta de su usuario. |
| «pip no pudo instalar el paquete» | Compruebe la conexión a Internet y vuelva a ejecutar `.\install.ps1`. |
| «El entorno anterior no funcionaba. Se ha renombrado a `.venv.roto-…`» | Es informativo. La carpeta renombrada puede borrarse a mano cuando quiera. |
| «La GUI no ha indicado su dirección» | Revise `.\diagnostico.ps1`. Un antivirus o un cortafuegos de terceros puede bloquear el arranque local. |
| Rutas largas o errores de archivos inexistentes | Windows 10 limita las rutas a 260 caracteres por defecto. Mueva el proyecto a una ruta corta, como `C:\NATXAJO`. |

## 12. Actualizar la aplicación

Si instaló con Git:

```powershell
cd "$HOME\Documentos\NATXAJO-LOGIN-AUDITOR"
git pull
.\install.ps1
```

Si usa el ZIP: descargue la versión nueva y copie sus archivos sobre la carpeta del proyecto. **No borre
ni sobrescriba** `config`, `storage` ni `reports`. Después ejecute `.\install.ps1`.

## 13. Desinstalar sin perder los datos

```powershell
.\uninstall.ps1
```

El script pide escribir `SI` antes de borrar nada. Borra solo la carpeta `.venv`. Conserva `config`,
`storage`, `reports`, `versions`, `modules` y el código del proyecto. Para desinstalar sin preguntar:
`.\uninstall.ps1 -Confirmar`.

Si `.venv` o la carpeta del proyecto contienen una unión o un enlace simbólico, el script no borra nada
y lo indica. Quite esos enlaces a mano desde el Explorador y vuelva a ejecutarlo. Si el borrado falla
por un archivo en uso, el script lo dice y no declara la desinstalación completa.

Para volver a usarla después: `.\install.ps1`.

### Borrar también los datos (`-EliminarTodo`)

```powershell
.\uninstall.ps1 -EliminarTodo
```

Borra toda la carpeta del proyecto: código, `config`, `storage` (con `natxajo.db`, la auditoría y las
copias), `reports`, `versions`, `modules` y `.venv`. No se puede deshacer. Pide escribir `ELIMINAR`
exactamente; `-Confirmar` no salta esa confirmación. Antes:

- Copie `storage` y `config` a otra carpeta si los necesita.
- Si usó `scripts\instalar-natxajo.ps1`, quite el PATH y `NATXAJO_HOME` antes con
  `.\scripts\instalar-natxajo.ps1 -Accion desinstalar`. El script de borrado no toca el PATH ni las
  variables del usuario.

Si Windows no puede borrar algún archivo porque está en uso, el script lo indica: cierre los programas y
ventanas que usan la carpeta y vuelva a ejecutarlo, o bórrela a mano.

## 14. Dónde están los datos y los registros

| Carpeta o archivo | Contenido |
|---|---|
| `config\` | Configuración: `interfaz.json` y `pruebas\` (formularios, cuentas sintéticas y límites). |
| `storage\natxajo.db` | Base de datos y **auditoría**. Se crea al iniciar la aplicación. |
| `storage\` | También contiene copias de seguridad de la base de datos y los datos de plugins. |
| `reports\` | Informes exportados. Se crean al exportar. |
| `versions\` y `modules\` | Versiones de plugins y módulos. |
| `.venv\` | Entorno de Python. Puede borrarse y se recrea con `.\install.ps1`. |

No hay un archivo de registro de texto: la auditoría está en `storage\natxajo.db`.

## 15. Lo que el instalador no hace

- No modifica el PATH ni las variables de entorno de su usuario ni del sistema.
- `scripts\instalar-natxajo.ps1` es el instalador anterior. Solo cambia `NATXAJO_HOME` y el PATH del
  usuario si se autoriza (`-ModificarEntorno` o una respuesta afirmativa en la consola). Sin autorización
  instala el paquete y deja esas variables como estaban. El PATH se escribe sin expandir sus `%VAR%` ni
  cambiar su tipo, y se restaura si la escritura falla. `NATXAJO_HOME` solo se retira al desinstalar si lo
  creó el propio script; si ya existía con otro valor, se conserva. No lo use para esta instalación;
  `.\install.ps1` no lo necesita.
- No cambia la política de ejecución de PowerShell de forma permanente.
- No descarga ejecutables de sitios desconocidos: usa pip con el índice por defecto de Python.
- No pide, guarda ni muestra contraseñas.

## 16. Limitaciones conocidas

- Estas instrucciones se han probado en la CI de GitHub (Windows, PowerShell 5.1 y PowerShell 7), no en
  todos los equipos. Vea el estado en `docs/PRUEBAS_WINDOWS.md`.
- La primera instalación necesita Internet.
- La GUI se abre en el navegador predeterminado de Windows: no está probado con todos los navegadores.
- `natxajo.cmd` pasa sus argumentos tal cual a `launcher.ps1`. Los caracteres de CMD sin comillas
  (`&`, `|`, `<`, `>`, `^`) no se escapan automáticamente. El entrecomillado de argumentos con comillas
  dobles dentro de Windows PowerShell 5.1 tampoco se ha comprobado. Ninguno de los dos casos se ha
  ejecutado en Windows.
- `uninstall.ps1` no borra a través de uniones ni enlaces simbólicos. El flujo `windows` de GitHub lo ejecuta
  con una unión real dentro de `.venv` (vea `docs/PRUEBAS_WINDOWS.md`, M2). `-EliminarTodo` usa la misma
  comprobación, pero solo se ha revisado su texto.
