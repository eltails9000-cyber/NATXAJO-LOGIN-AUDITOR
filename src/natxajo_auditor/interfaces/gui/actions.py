"""Acciones de la interfaz: solo llaman a operaciones que ya existen y que ya están protegidas.

Ninguna acción decide por sí misma si el usuario puede hacerla. Los servicios aplican el guardián,
el ámbito de empresa, la confirmación y la reautenticación. Lo que la interfaz añade es la
confirmación visual, que se envía como `confirmed`; el servicio la exige igualmente.

No se exponen habilitar ni deshabilitar plugins: esas operaciones no pasan por el guardián en el
gestor de plugins y se quedan en la API interna hasta la etapa de terminal de plugins.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

from natxajo_auditor.core.contracts import MODULE_EXECUTE_PERMISSION, PLATFORM_COMPANY
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.interfaces.gui.trabajos import GestorTrabajos
from natxajo_auditor.kernel.kernel import Kernel


class Actions:
    def __init__(self, kernel: Kernel) -> None:
        self._kernel = kernel

    def quarantine_plugin(self, token: str, plugin_id: str, reason: str) -> dict[str, object]:
        disabled = self._kernel.plugins.quarantine(token, plugin_id, reason)
        return {"plugin": plugin_id, "deshabilitados": list(disabled)}

    def release_plugin(self, token: str, plugin_id: str, *, confirmed: bool) -> dict[str, object]:
        self._kernel.plugins.release_quarantine(token, plugin_id, confirmed=confirmed)
        return {"plugin": plugin_id, "liberado": True}

    def update_plugin(self, token: str, folder: Path, *, confirmed: bool) -> dict[str, object]:
        record = self._kernel.plugins.update_package(token, folder, confirmed=confirmed)
        return {"plugin": record.plugin_id, "version": record.version, "habilitado": record.enabled}

    def rollback_plugin(self, token: str, plugin_id: str, *, confirmed: bool) -> dict[str, object]:
        record = self._kernel.plugins.rollback(token, plugin_id, confirmed=confirmed)
        return {"plugin": record.plugin_id, "version": record.version, "habilitado": record.enabled}

    def enable_module(self, token: str, module_id: str, *, confirmed: bool) -> dict[str, object]:
        modules = self._kernel.modules
        changed = self._kernel.security.guard.run(
            token,
            MODULE_EXECUTE_PERMISSION,
            lambda: modules.enable(module_id),
            confirmed=confirmed,
            company_id=PLATFORM_COMPANY,
        )
        return {"modulo": module_id, "habilitados": list(changed)}

    def disable_module(self, token: str, module_id: str, *, confirmed: bool) -> dict[str, object]:
        modules = self._kernel.modules
        self._kernel.security.guard.run(
            token,
            MODULE_EXECUTE_PERMISSION,
            lambda: modules.disable(module_id),
            confirmed=confirmed,
            company_id=PLATFORM_COMPANY,
        )
        return {"modulo": module_id, "deshabilitado": True}

    def export_report(
        self, token: str, company_id: str, run_id: str, fmt: str
    ) -> dict[str, object]:
        return {"informe": self._kernel.reports.export(token, company_id, run_id, fmt)}

    def verify_reports(self, token: str, company_id: str) -> dict[str, object]:
        return {"verificacion": self._kernel.reports.verify(token, company_id)}

    def apply_cleanup(self, token: str, hours: int, *, confirmed: bool) -> dict[str, object]:
        return self._kernel.maintenance.apply_cleanup(
            token, older_than_hours=hours, confirmed=confirmed
        )

    # ----- Pruebas HTTP y formularios -------------------------------------------------------

    def registrar_objetivo(self, token: str, origen: str, *, confirmed: bool) -> dict[str, object]:
        pruebas = self._kernel.pruebas
        pruebas.comprobar_objetivo(token, confirmed=confirmed)
        return pruebas.registrar_objetivo(token, origen, confirmed=confirmed)

    def iniciar_ejecucion(
        self,
        token: str,
        trabajos: GestorTrabajos,
        *,
        tipo: str,
        nombre: str,
        objetivo: str,
        formulario: str,
        cuentas: list[str],
        confirmed: bool,
    ) -> dict[str, object]:
        """Valida el plan contra el servicio, comprueba la autorización y lanza la ejecución en segundo
        plano. La ejecución real aplica otra vez el guardián dentro de su hilo."""
        pruebas = self._kernel.pruebas
        catalogo = pruebas.catalogo(token)
        suites = _claves(catalogo.get("suites"))
        procedimientos = _claves(catalogo.get("procedimientos"))
        if tipo == "suite" and nombre not in suites:
            raise ValidationError(f"suite no conocida: {nombre}")
        if tipo == "procedimiento" and nombre not in procedimientos:
            raise ValidationError(f"procedimiento no conocido: {nombre}")
        if formulario not in {str(f["id"]) for f in pruebas.formularios(token)}:
            raise ValidationError(f"formulario no encontrado: {formulario}")
        if not cuentas:
            raise ValidationError("indique al menos una cuenta sintética")
        if tipo == "procedimiento" and len(cuentas) != 1:
            raise ValidationError("este procedimiento usa una sola cuenta")
        pruebas.comprobar_ejecucion(token, confirmed=confirmed)
        usuario = self._kernel.security.guard.username_for(token)

        def ejecutar(
            kernel: Kernel, al_abrir: Callable[[str], None], cancelacion: threading.Event
        ) -> dict[str, object]:
            if tipo == "procedimiento":
                return kernel.pruebas.ejecutar_procedimiento(
                    token,
                    nombre=nombre,
                    objetivo=objetivo,
                    formulario_id=formulario,
                    cuenta=cuentas[0],
                    confirmed=True,
                    cancelacion=cancelacion,
                    al_abrir=al_abrir,
                )
            return kernel.pruebas.ejecutar_suite(
                token,
                suite=nombre,
                objetivo=objetivo,
                formulario_id=formulario,
                cuentas=cuentas,
                confirmed=True,
                cancelacion=cancelacion,
                al_abrir=al_abrir,
            )

        return {"trabajo": trabajos.iniciar(usuario, ejecutar)}

    def exportar_pruebas(self, token: str, run_id: str, formato: str) -> dict[str, object]:
        return {"informe": self._kernel.pruebas.exportar(token, run_id, formato)}

    def verificar_pruebas(self, token: str) -> dict[str, object]:
        return {"verificacion": self._kernel.pruebas.verificar_informes(token)}

    def recuperar_pruebas(self, token: str, *, confirmed: bool) -> dict[str, object]:
        recuperadas = self._kernel.pruebas.recuperar_interrumpidas(token, confirmed=confirmed)
        return {"recuperadas": recuperadas}


def _claves(valor: object) -> set[str]:
    return set(valor.keys()) if isinstance(valor, dict) else set()
