# Planificación de HTTPS para la interfaz gráfica

Estado: **planificación, no activada**. La configuración actual no cambia. Este documento describe
qué habría que hacer para servir la interfaz por HTTPS, qué decisiones faltan y en qué orden. No
implementa nada.

## 1. Situación actual

- `src/natxajo_auditor/interfaces/gui/server.py` escucha solo en `127.0.0.1` (constante `HOST`) con
  `HTTPServer` de la biblioteca estándar, sin TLS. El servidor atiende las peticiones en un único
  hilo; esa restricción es intencionada.
- `run_gui` abre el navegador en `http://127.0.0.1:<puerto>/` mediante `webbrowser.open`.
- La cookie de sesión la genera `session_cookie` en `interfaces/gui/http_security.py`:
  `HttpOnly; SameSite=Strict`, sin `Secure`. Sin HTTPS, el atributo `Secure` impediría que el
  navegador devolviera la cookie, así que no puede añadirse hasta activar TLS.
- Las cabeceras de seguridad (`security_headers`) incluyen Content-Security-Policy, `nosniff` y las
  demás de la misma función. No incluyen HSTS, que solo tiene sentido sobre HTTPS.
- Las comprobaciones de host y de origen (`check_host`, `check_origin`) comparan con listas
  construidas a partir del esquema y del puerto actuales. Cambiar el esquema obliga a cambiarlas.

Relación con AUT-010: la regla (`src/natxajo_auditor/auditing/catalog.py`, descrita en
`docs/AUDITORIA_MOTOR.md`) evalúa el campo `cookies.secure` de un documento de configuración que
prepara el responsable del sistema **auditado** (`auditing/snapshot.py`). No describe la cookie de
esta interfaz. La cookie de la interfaz no lleva `Secure` porque sirve HTTP: es una limitación de
esta interfaz, distinta de la regla. Por eso la clasificación de AUT-010 en la matriz anterior debe
revisarse separando ambos casos, y el atributo `Secure` de la cookie propia entra en el paso 2 de la
sección 4.

## 2. Qué protege HTTPS aquí y qué no

HTTPS protegería el tráfico entre el navegador y el servidor cuando ese tráfico sale del equipo o
cruza una red. Con el servidor limitado a `127.0.0.1`, el tráfico no sale del equipo: el beneficio
principal es que la cookie de sesión tenga `Secure` y que el navegador trate el origen como seguro.

Lo que HTTPS **no** resuelve: software malicioso con acceso al equipo, ni la protección de la clave
privada del certificado si queda accesible para el mismo usuario de Windows.

## 3. Opciones de certificado

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| A. Mantener HTTP en loopback (estado actual) | Sin certificados que gestionar ni que caduquen. | AUT-010 sigue sin aplicar a la letra. |
| B. Certificado autofirmado generado por la instalación | Sin dependencias externas. | El navegador muestra advertencia salvo que se importe en el almacén del usuario. |
| C. Autoridad local creada por la instalación | Un único certificado de hoja para `127.0.0.1` firmado por una CA local que el usuario confía. | Hay que proteger la clave de la CA y gestionar su caducidad y su retirada. |

Recomendación técnica: si se quiere TLS, la opción C, porque evita advertencias y permite rotar la
hoja sin tocar el navegador. La opción A es defendible si se acepta explícitamente que el riesgo de
transporte queda cubierto por la restricción a loopback. **Esta elección requiere aprobación.**

## 4. Cambios necesarios si se activa TLS

1. **Servidor.** Envolver el socket del `GuiServer` con un `ssl.SSLContext` de servidor, versión de
   protocolo mínima TLS 1.2, cargando la hoja y su clave desde la carpeta de datos de la instalación.
2. **Cookie.** Añadir `Secure` a `session_cookie`. Debe activarse en el mismo cambio que TLS: antes,
   el navegador no devolvería la cookie.
3. **Cabeceras.** Añadir `Strict-Transport-Security` solo cuando la conexión sea HTTPS. Un HSTS
   emitido sobre HTTP no tiene efecto y no debe enviarse.
4. **Host y origen.** `allowed_hosts` y `allowed_origins` deben aceptar `https://127.0.0.1:<puerto>`.
   Aceptar también el esquema antiguo solo durante una transición explícita, y no por defecto.
5. **Apertura del navegador.** `run_gui` debe abrir la URL con el esquema que realmente sirve.
6. **Puerto HTTP.** Decidir si el puerto antiguo rechaza las conexiones o redirige. Una redirección
   desde HTTP no debe ser el único mecanismo de protección.
7. **Pruebas.** Cubrir: cookie con `Secure`, HSTS solo en HTTPS, origen y host aceptados con el nuevo
   esquema, rechazo del esquema antiguo, y arranque con certificado ausente o caducado (debe fallar
   con un mensaje claro y sin arrancar en claro).

## 5. Gestión de la clave y del certificado

- La clave privada se guarda en la carpeta de datos, con permisos restringidos al usuario de la
  instalación. En Windows, eso significa ACL, no solo permisos POSIX.
- La clave nunca entra en copias de seguridad de la base de datos, ni en informes, ni en la
  auditoría.
- Caducidad: la hoja tendría una vida corta (por ejemplo, un año) y la instalación avisaría antes de
  que caduque, mediante el diagnóstico de mantenimiento.
- Rotación: generar una hoja nueva con la misma CA sin cambiar la confianza del navegador.
- Retirada: si la clave se expusiera, la CA se regenera y se retira la confianza anterior.

## 6. Orden propuesto

1. Aprobar la opción de certificado (sección 3) o confirmar que se mantiene HTTP en loopback.
2. Si se aprueba TLS: diseñar la generación de la CA y la hoja en la instalación, con pruebas en
   carpeta temporal y sin tocar la base real.
3. Implementar el servidor TLS y los cambios de cookie, cabeceras, host, origen y apertura del
   navegador (sección 4) en un único cambio, para no dejar la cookie sin `Secure` ni el origen sin
   coincidencia.
4. Probar en Windows: arranque, advertencia del navegador (debe ser nula con la CA confiada), inicio
   de sesión, caducidad de la cookie y rechazo de HTTP. **Las pruebas de Windows solo cuentan si se
   ejecutan en Windows.**
5. Actualizar `docs/INTERFAZ_GRAFICA.md`, `docs/INSTALACION_WINDOWS.md` y la matriz AUT.

## 7. Riesgos

- Una instalación que cambia de esquema sin actualizar host y origen dejaría la interfaz inutilizable.
  Por eso los pasos 3 y 4 van juntos.
- Una CA local mal protegida permitiría suplantar el origen en ese equipo. Requiere permisos
  restrictivos y no debe exportarse.
- La advertencia del navegador, si no se resuelve bien, acostumbra al usuario a ignorarla.

## 8. Decisiones que necesitan aprobación

1. Opción de certificado: A (mantener HTTP en loopback), B o C (sección 3).
2. Si se elige B o C: si la generación se hace en la instalación o con una orden explícita del
   administrador.
3. Política de caducidad y de aviso de la hoja (propuesta: un año, aviso con treinta días de
   antelación).
4. Comportamiento del puerto HTTP antiguo: rechazo o redirección.
