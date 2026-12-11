"""Núcleo permanente: arranque, parada y acceso tipado a servicios.

El núcleo no depende de una versión concreta de la plataforma. Las versiones son un
servicio más, que se consulta y se carga a petición.

El núcleo no importa subsistemas concretos en tiempo de ejecución. Los construye
`kernel.composition.compose`, y sus accesores leen los servicios con claves tipadas. Las clases
concretas solo se nombran en las anotaciones, bajo TYPE_CHECKING.

Al arrancar, si la base de datos ya existía y tiene migraciones pendientes, se guarda una copia
consistente antes de migrar. Después se entregan los eventos pendientes del outbox, antes de
atender cualquier otra operación. El arranque y la parada quedan en la auditoría.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from natxajo_auditor import KERNEL_VERSION
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import Clock, utc_now
from natxajo_auditor.kernel.composition import (
    AUDIT,
    AUDITING,
    BACKUPS,
    CONFIGURATION,
    CONFIGURATION_SERVICE,
    DATABASE,
    DEFAULT_PASSWORD_ITERATIONS,
    MAINTENANCE,
    MIN_PASSWORD_ITERATIONS,
    MODULES,
    OUTBOX,
    PLUGINS,
    PRUEBAS,
    REPORTS,
    RESTAURACION,
    SECURITY,
    SERVICE_AUDIT,
    SERVICE_BACKUPS,
    SERVICE_CONFIGURATION,
    SERVICE_DATABASE,
    SERVICE_MODULES,
    SERVICE_OUTBOX,
    SERVICE_PLUGINS,
    SERVICE_SECURITY,
    SERVICE_VERSIONS,
    VERSIONS,
    bloqueo_de_este_proceso,
    compose,
    crear_bloqueo,
)
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.lifecycle import Lifecycle, LifecycleState
from natxajo_auditor.kernel.service_container import ServiceContainer

if TYPE_CHECKING:
    from natxajo_auditor.auditing.service import AuditingService
    from natxajo_auditor.configuration.manager import ConfigurationManager
    from natxajo_auditor.configuration.service import ConfigurationService
    from natxajo_auditor.maintenance.service import MaintenanceService
    from natxajo_auditor.modules.manager import ModuleManager
    from natxajo_auditor.plugins.manager import PluginManager
    from natxajo_auditor.pruebas.servicio import PruebasService
    from natxajo_auditor.reporting.service import ReportService
    from natxajo_auditor.security.service import SecurityService
    from natxajo_auditor.storage.audit import AuditLog
    from natxajo_auditor.storage.backups import BackupManager
    from natxajo_auditor.storage.instancia import BloqueoInstancia
    from natxajo_auditor.storage.outbox import Consumer, EventOutbox
    from natxajo_auditor.storage.restauracion import RestauracionService
    from natxajo_auditor.versioning.manager import VersionManager

__all__ = [
    "SERVICE_AUDIT",
    "SERVICE_BACKUPS",
    "SERVICE_CONFIGURATION",
    "SERVICE_DATABASE",
    "SERVICE_MODULES",
    "SERVICE_OUTBOX",
    "SERVICE_PLUGINS",
    "SERVICE_SECURITY",
    "SERVICE_VERSIONS",
    "Kernel",
]


class Kernel:
    def __init__(
        self,
        context: RuntimeContext,
        kernel_version: str = KERNEL_VERSION,
        *,
        password_iterations: int = DEFAULT_PASSWORD_ITERATIONS,
        clock: Clock = utc_now,
        bloqueo_compartido: bool = False,
        consumidores: Sequence[Consumer] = (),
    ) -> None:
        """`bloqueo_compartido` es True solo para un núcleo interno que comparte el proceso con otro
        núcleo que ya tiene la instancia bloqueada (los trabajos de la interfaz). Ese núcleo no toma
        ni libera el bloqueo, y su arranque se rechaza si el proceso no tiene el bloqueo de esa
        carpeta. Así un núcleo ajeno al proceso no entra nunca por esta vía.

        `consumidores` son consumidores de eventos adicionales al de auditoría. Se registran antes
        de verificar el arranque, que guarda el conjunto de nombres en la base y rechaza cualquier
        diferencia con la base existente. El registro se sella en esa verificación y en el primer
        despacho: no es una vía para añadir consumidores después del arranque, porque un consumidor
        tardío se rechaza con `ConfigurationError` en lugar de perder eventos en silencio. Sin este
        parámetro, el núcleo solo tiene el consumidor de auditoría. El arranque normal de la
        aplicación no lo usa.
        """
        if password_iterations < MIN_PASSWORD_ITERATIONS:
            raise ValueError(f"password_iterations debe ser al menos {MIN_PASSWORD_ITERATIONS}")
        self.context = context
        self.kernel_version = kernel_version
        self._password_iterations = password_iterations
        self._clock = clock
        self._consumidores = tuple(consumidores)
        self.services = ServiceContainer()
        self._lifecycle = Lifecycle()
        self._bloqueo: BloqueoInstancia | None = (
            None if bloqueo_compartido else crear_bloqueo(context)
        )

    @property
    def state(self) -> LifecycleState:
        return self._lifecycle.state

    def start(self) -> None:
        """Arranca los servicios en orden. Si algo falla, el núcleo queda en estado FAILED.

        El bloqueo de instancia se toma antes de abrir la base. Si otra instancia lo tiene, el
        arranque se rechaza sin tocar la base.
        """
        self._lifecycle.transition(LifecycleState.STARTING)
        try:
            if self._bloqueo is not None:
                self._bloqueo.adquirir()
            elif not bloqueo_de_este_proceso(self.context):
                raise StorageError(
                    "Un núcleo compartido solo puede arrancar dentro del proceso que ya tiene la "
                    "instancia bloqueada. No se ha cambiado nada."
                )
            compose(
                self.services,
                self.context,
                kernel_version=self.kernel_version,
                clock=self._clock,
                password_iterations=self._password_iterations,
                consumidores=self._consumidores,
            )
            self.audit.record("kernel.started", {"version": self.kernel_version})
        except Exception:
            self._lifecycle.transition(LifecycleState.FAILED)
            self._close_services()
            raise
        self._lifecycle.transition(LifecycleState.RUNNING)

    def stop(self) -> None:
        """Detiene el núcleo. Es seguro llamarlo varias veces."""
        if self.state is LifecycleState.STOPPED:
            return
        if self.state is LifecycleState.CREATED:
            self._lifecycle.transition(LifecycleState.STOPPED)
            return
        self._lifecycle.transition(LifecycleState.STOPPING)
        try:
            # La parada se registra antes de cerrar la base de datos.
            if self.services.has(SERVICE_AUDIT):
                self.audit.record("kernel.stopped", {})
        finally:
            self._close_services()
        self._lifecycle.transition(LifecycleState.STOPPED)

    def health(self) -> dict[str, Any]:
        healthy = self.state is LifecycleState.RUNNING
        return {
            "status": "healthy" if healthy else "degraded",
            "state": self.state.value,
            "kernel_version": self.kernel_version,
            "services": self.services.names(),
        }

    @property
    def configuration(self) -> ConfigurationManager:
        return self.services.fetch(CONFIGURATION)

    @property
    def configuration_service(self) -> ConfigurationService:
        """Restauración de configuración con guardián. El gestor directo no comprueba permisos."""
        return self.services.fetch(CONFIGURATION_SERVICE)

    @property
    def outbox(self) -> EventOutbox:
        return self.services.fetch(OUTBOX)

    @property
    def audit(self) -> AuditLog:
        return self.services.fetch(AUDIT)

    @property
    def backups(self) -> BackupManager:
        return self.services.fetch(BACKUPS)

    @property
    def modules(self) -> ModuleManager:
        return self.services.fetch(MODULES)

    @property
    def versions(self) -> VersionManager:
        return self.services.fetch(VERSIONS)

    @property
    def plugins(self) -> PluginManager:
        return self.services.fetch(PLUGINS)

    @property
    def security(self) -> SecurityService:
        return self.services.fetch(SECURITY)

    @property
    def auditing(self) -> AuditingService:
        return self.services.fetch(AUDITING)

    @property
    def reports(self) -> ReportService:
        return self.services.fetch(REPORTS)

    @property
    def maintenance(self) -> MaintenanceService:
        return self.services.fetch(MAINTENANCE)

    @property
    def pruebas(self) -> PruebasService:
        return self.services.fetch(PRUEBAS)

    @property
    def restauracion(self) -> RestauracionService:
        """Restauración de la base desde una copia. Solo con la instancia parada: ver storage/."""
        return self.services.fetch(RESTAURACION)

    def _close_services(self) -> None:
        try:
            if self.services.has(SERVICE_DATABASE):
                self.services.fetch(DATABASE).close()
            self.services.clear()
        finally:
            # El bloqueo se libera al final: mientras la base esté abierta, otra instancia no puede
            # tomarlo.
            if self._bloqueo is not None:
                self._bloqueo.liberar()
