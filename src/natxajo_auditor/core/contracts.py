"""Contratos públicos entre subsistemas.

Los subsistemas de módulos y plugins dependen de estos tipos y no de las implementaciones de
security/. Así no importan la seguridad concreta y pueden probarse con un guardián sustituto.

Las constantes de este módulo son valores que varios subsistemas comparten. Se definen aquí
una sola vez y cada subsistema las importa.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol, TypeVar

from natxajo_auditor.core.credenciales import Autoridad, CredencialTrabajo
from natxajo_auditor.core.exceptions import ValidationError

PLATFORM_COMPANY = "plataforma"
SCOPE_DENIED = "la operación pertenece a otra empresa"
# Respuesta única para decidir sobre una solicitud que no existe o que queda fuera del ámbito de la
# cuenta. Así una sesión válida no distingue entre ambos casos ni ve el estado de una solicitud ajena.
GRANT_NOT_AVAILABLE = "la solicitud no existe o no está disponible para esta cuenta"
APPROVE_PERMISSION = "seguridad:nucleo:permiso:aprobar"
REVOKE_PERMISSION = "seguridad:nucleo:permiso:revocar"

# Permisos de la etapa 4. La terminal y los servicios los comparten: se definen una sola vez.
AUDIT_READ_PERMISSION = "auditoria:nucleo:evaluacion:leer"
AUDIT_RUN_PERMISSION = "auditoria:nucleo:evaluacion:ejecutar"
REPORT_READ_PERMISSION = "informes:nucleo:exportacion:leer"
REPORT_EXPORT_PERMISSION = "informes:nucleo:exportacion:escribir"
DIAGNOSTIC_PERMISSION = "mantenimiento:nucleo:diagnostico:leer"
CLEANUP_PERMISSION = "mantenimiento:nucleo:limpieza:ejecutar"
# Reencola un evento fallido. Solo administradores por defecto: un evento que vuelve a entregarse
# puede disparar efectos en los consumidores que aún no lo recibieron.
EVENT_REQUEUE_PERMISSION = "mantenimiento:nucleo:eventos:ejecutar"
# Restaura una copia de la configuración: sustituye ajustes que afectan a todo el sistema.
CONFIGURATION_RESTORE_PERMISSION = "configuracion:nucleo:restauracion:ejecutar"
# Copias de seguridad: listar y verificar (lectura) y restaurar la base (crítica: exige confirmación
# escrita, reautenticación reciente y sesión de plataforma).
BACKUP_READ_PERMISSION = "almacenamiento:nucleo:copia:leer"
BACKUP_RESTORE_PERMISSION = "almacenamiento:nucleo:copia:restaurar"
# Palabra que hay que escribir para confirmar una restauración. La comparten el servicio y la terminal.
BACKUP_RESTORE_CONFIRMATION = "RESTAURAR"

# Plugins: estado (lectura), cuarentena (escribir, no crítica: es una medida defensiva), liberar
# la cuarentena y cambiar de versión (ambas críticas: cambian qué código puede habilitarse).
PLUGIN_READ_PERMISSION = "plugins:nucleo:estado:leer"
PLUGIN_QUARANTINE_PERMISSION = "plugins:nucleo:cuarentena:escribir"
PLUGIN_QUARANTINE_RELEASE_PERMISSION = "plugins:nucleo:cuarentena:administrar"
PLUGIN_VERSION_PERMISSION = "plugins:nucleo:version:administrar"

# Lectura de pantallas de la interfaz gráfica. Cada consulta pasa por el guardián.
EVENT_READ_PERMISSION = "auditoria:nucleo:evento:leer"
ACCOUNT_READ_PERMISSION = "seguridad:nucleo:cuenta:leer"
# Cambio de roles de una cuenta. Solo la plataforma (ver SecurityService.change_roles).
ACCOUNT_ADMIN_PERMISSION = "seguridad:nucleo:cuenta:administrar"
SESSION_READ_PERMISSION = "seguridad:nucleo:sesion:leer"
COMPANY_READ_PERMISSION = "seguridad:nucleo:empresa:leer"
MODULE_READ_PERMISSION = "modulos:nucleo:modulo:leer"
MODULE_EXECUTE_PERMISSION = "modulos:nucleo:modulo:ejecutar"
# Pruebas HTTP de autenticación. Registrar un objetivo y ejecutar pruebas activas son críticos:
# exigen confirmación y reautenticación. Leer resultados y exportar informes no lo son.
HTTP_TARGET_PERMISSION = "pruebas:nucleo:objetivo:administrar"
# Crear o editar formularios de prueba: cambia la configuración que el motor envía. Crítico.
HTTP_FORM_PERMISSION = "pruebas:nucleo:formulario:administrar"
HTTP_RUN_PERMISSION = "pruebas:nucleo:ejecucion:ejecutar"
HTTP_READ_PERMISSION = "pruebas:nucleo:resultado:leer"
HTTP_EXPORT_PERMISSION = "pruebas:nucleo:informe:escribir"
# Motivo de los casos que no se evaluaron porque la página exige verificación humana. El motor
# lo escribe y la CLI lo lee para no informar éxito: por eso vive aquí y no en pruebas/.
MOTIVO_DETENCION_POR_DESAFIO = (
    "verificación humana detectada en el objetivo: la ejecución se detiene sin intentar resolverla"
)
# Permisos que un trabajo de pruebas necesita durante toda su ejecución. Su credencial solo los lleva a
# ellos: no puede ejecutar nada más aunque la cuenta tenga otros permisos.
PERMISOS_DEL_TRABAJO: frozenset[str] = frozenset({HTTP_RUN_PERMISSION})

T = TypeVar("T")


class OperationGate(Protocol):
    """Puerta de operaciones: identifica al actor y ejecuta una operación con autorización.

    La implementación de producción es security.guard.OperationGuard. Sin empresa indicada, la
    operación es de plataforma.
    """

    def username_for(self, token: Autoridad) -> str:
        """Cuenta de una sesión válida o de una credencial de trabajo vigente. Lanza si no lo es."""
        ...

    def check(
        self,
        token: Autoridad,
        permission: str,
        *,
        confirmed: bool = False,
        company_id: str | None = None,
    ) -> None:
        """Comprueba la autorización de una operación sin ejecutarla. Lanza si no está permitida."""
        ...

    def run(
        self,
        token: Autoridad,
        permission: str,
        operation: Callable[[], T],
        *,
        confirmed: bool = False,
        company_id: str | None = None,
    ) -> T:
        """Ejecuta operation solo si la autoridad tiene el permiso y se cumple el ámbito."""
        ...

    def revalidar(self, credencial: CredencialTrabajo, permission: str) -> None:
        """Revalida antes de cada petición una credencial de trabajo. Lanza si ya no vale."""
        ...


# Métodos de verificación técnica. Los usan el servicio, la CLI, la terminal y la GUI; la terminal no
# puede importar pruebas/, así que los valores viven aquí.
METODO_VERIFICACION_DNS: Final = "dns_txt"
METODO_VERIFICACION_HTTP: Final = "http_token"
METODOS_VERIFICACION: Final = (METODO_VERIFICACION_DNS, METODO_VERIFICACION_HTTP)


@dataclass(frozen=True)
class DeclaracionAutorizacion:
    """Declaración de autorización de un objetivo público, tal como la introduce quien la hace.

    Los valores aún no están validados. Es una afirmación del administrador: registrarla no prueba
    que la autorización sea cierta ni que el control del objetivo sea del declarante."""

    referencia: str
    motivo: str
    dias: int | None = None
    evidencia_sha256: str | None = None


# Un entero escrito con dígitos ASCII y signo opcional. Un valor negativo o demasiado grande llega al
# servicio, que lo rechaza con el mismo mensaje de rango en todas las interfaces.
_ENTERO_DE_CADUCIDAD: Final = re.compile(r"-?[0-9]+")


def _dias_de_texto(texto: str) -> int:
    """Días de un texto ya comprobado con _ENTERO_DE_CADUCIDAD. Más de nueve cifras significativas se
    sustituyen por ±10^9: quedan fuera de rango, el servicio las rechaza y no se convierte un número tan
    largo. Los ceros a la izquierda no cuentan."""
    if len(texto.lstrip("-").lstrip("0")) > 9:
        return -(10**9) if texto.startswith("-") else 10**9
    return int(texto)


def declaracion_desde_campos(
    referencia: str, motivo: str, dias: str, evidencia: str
) -> DeclaracionAutorizacion:
    """Convierte los campos de texto de un formulario o de la CLI en una declaración. Los campos vacíos
    llegan como cadenas vacías; la validación de contenido (longitudes, referencia, caducidad) la hace
    el servicio."""
    # str.isdecimal() acepta otros dígitos Unicode que int() también convierte: por eso el patrón.
    if dias and _ENTERO_DE_CADUCIDAD.fullmatch(dias) is None:
        raise ValidationError("los días de caducidad deben ser un número entero")
    return DeclaracionAutorizacion(
        referencia=referencia,
        motivo=motivo,
        dias=_dias_de_texto(dias) if dias else None,
        evidencia_sha256=evidencia or None,
    )
