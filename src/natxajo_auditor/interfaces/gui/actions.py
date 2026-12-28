"""Acciones de la interfaz: solo llaman a operaciones que ya existen y que ya están protegidas.

Ninguna acción decide por sí misma si el usuario puede hacerla. Los servicios aplican el guardián,
el ámbito de empresa, la confirmación y la reautenticación. Lo que la interfaz añade es la
confirmación visual, que se envía como `confirmed`; el servicio la exige igualmente.

No se exponen habilitar ni deshabilitar plugins: esas operaciones no pasan por el guardián en el
gestor de plugins y se quedan en la API interna hasta la etapa de terminal de plugins.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Final

from natxajo_auditor.core.contracts import (
    MODULE_EXECUTE_PERMISSION,
    PERMISOS_DEL_TRABAJO,
    PLATFORM_COMPANY,
    DeclaracionAutorizacion,
)
from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.interfaces.gui.trabajos import (
    FASE_CONFIRMACION,
    ControlInteractivo,
    GestorTrabajos,
)
from natxajo_auditor.kernel.kernel import Kernel

# Plazo para confirmar o cancelar una petición que ya tiene su comprobación. Después se cancela sin enviar.
PLAZO_DECISION_S: Final = 600.0


class Actions:
    def __init__(self, kernel: Kernel, navegador: Callable[[str], bool] | None = None) -> None:
        self._kernel = kernel
        # El navegador se inyecta para poder probarlo; en la aplicación es webbrowser.open.
        self._navegador: Callable[[str], bool] = navegador or _abrir_navegador_predeterminado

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

    def approve_recovery(
        self, token: str, solicitud: str, minutos: int, *, confirmed: bool
    ) -> dict[str, object]:
        """Aprueba una recuperación y devuelve el código para entregarlo una sola vez. El código no se
        vuelve a mostrar ni se guarda en claro: si se pierde, hay que rechazar la solicitud y pedir otra."""
        emitido = self._kernel.security.approve_recovery(
            token, solicitud, minutos=minutos, confirmed=confirmed
        )
        return {
            "solicitud": emitido.solicitud,
            "usuario": emitido.username,
            "codigo": emitido.codigo,
            "caduca": to_iso(emitido.vence_en),
        }

    def reject_recovery(self, token: str, solicitud: str, *, confirmed: bool) -> dict[str, object]:
        self._kernel.security.reject_recovery(token, solicitud, confirmed=confirmed)
        return {"solicitud": solicitud, "rechazada": True}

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

    def registrar_objetivo(
        self,
        token: str,
        origen: str,
        *,
        autorizacion: str | None,
        confirmed: bool,
        declaracion: DeclaracionAutorizacion | None = None,
    ) -> dict[str, object]:
        """Acepta una URL completa: el origen se registra y la ruta se devuelve aparte, porque la ruta
        pertenece al endpoint del procedimiento y no al objetivo."""
        pruebas = self._kernel.pruebas
        pruebas.comprobar_objetivo(token, confirmed=confirmed)
        destino = pruebas.separar_destino(token, origen)
        resultado = pruebas.registrar_objetivo(
            token,
            str(destino["origen"]),
            confirmed=confirmed,
            autorizacion=autorizacion,
            declaracion=declaracion,
        )
        return {**resultado, "ruta": destino["ruta"]}

    def declarar_autorizacion(
        self,
        token: str,
        origen: str,
        declaracion: DeclaracionAutorizacion,
        *,
        confirmed: bool,
    ) -> dict[str, object]:
        return self._kernel.pruebas.declarar_autorizacion(
            token, origen, declaracion, confirmed=confirmed
        )

    def revocar_autorizacion(
        self, token: str, origen: str, motivo: str, *, confirmed: bool
    ) -> dict[str, object]:
        return self._kernel.pruebas.revocar_autorizacion(token, origen, motivo, confirmed=confirmed)

    def iniciar_verificacion(
        self, token: str, origen: str, metodo: str, *, confirmed: bool
    ) -> dict[str, object]:
        return self._kernel.pruebas.iniciar_verificacion(token, origen, metodo, confirmed=confirmed)

    def completar_verificacion(
        self,
        token: str,
        origen: str,
        desafio_id: str,
        *,
        confirmed: bool,
        contacto_confirmado: bool,
    ) -> dict[str, object]:
        return self._kernel.pruebas.completar_verificacion(
            token,
            origen,
            desafio_id,
            confirmed=confirmed,
            contacto_confirmado=contacto_confirmado,
        )

    def descubrir_formulario(self, token: str, url: str, *, confirmed: bool) -> dict[str, object]:
        return self._kernel.pruebas.descubrir_formulario(token, url, confirmed=confirmed)

    def previsualizar_formulario(self, token: str, datos: dict[str, object]) -> dict[str, object]:
        return self._kernel.pruebas.previsualizar_formulario(token, datos)

    def guardar_formulario(
        self, token: str, datos: dict[str, object], *, modo: str, confirmed: bool
    ) -> dict[str, object]:
        return self._kernel.pruebas.guardar_formulario(token, datos, modo=modo, confirmed=confirmed)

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
        """Valida el plan con el servicio antes de crear el trabajo: si el plan no es válido, no hay
        trabajo ni respuesta de éxito. La sesión autoriza el trabajo una sola vez, aquí, con una credencial
        propia. Desde entonces el trabajo no usa la sesión (ver `core/credenciales.py`)."""
        pruebas = self._kernel.pruebas
        pruebas.validar_plan(
            token,
            tipo=tipo,
            nombre=nombre,
            objetivo=objetivo,
            formulario_id=formulario,
            cuentas=cuentas,
            confirmed=confirmed,
        )
        trabajo_id = str(uuid.uuid4())
        credencial = self._kernel.security.guard.emitir_credencial(
            token, trabajo_id=trabajo_id, permisos=PERMISOS_DEL_TRABAJO, confirmed=confirmed
        )

        def ejecutar(
            kernel: Kernel, al_abrir: Callable[[str], None], cancelacion: threading.Event
        ) -> dict[str, object]:
            if tipo == "procedimiento":
                return kernel.pruebas.ejecutar_procedimiento(
                    credencial,
                    nombre=nombre,
                    objetivo=objetivo,
                    formulario_id=formulario,
                    cuenta=cuentas[0],
                    confirmed=True,
                    cancelacion=cancelacion,
                    al_abrir=al_abrir,
                )
            return kernel.pruebas.ejecutar_suite(
                credencial,
                suite=nombre,
                objetivo=objetivo,
                formulario_id=formulario,
                cuentas=cuentas,
                confirmed=True,
                cancelacion=cancelacion,
                al_abrir=al_abrir,
            )

        return {
            "trabajo": trabajos.iniciar(
                credencial.cuenta, ejecutar, trabajo_id=trabajo_id, credencial=credencial
            )
        }

    def iniciar_interactiva(
        self,
        token: str,
        trabajos: GestorTrabajos,
        *,
        objetivo: str,
        ruta: str,
        tipo_cuerpo: str,
        campos: list[dict[str, object]],
        intentos: int,
        intervalo_s: float,
        tiempo_s: float,
        confirmed: bool,
    ) -> dict[str, object]:
        """Valida la petición y lanza el trabajo. Sin trabajo si la petición no es válida.

        En el trabajo: se abre el navegador, se comprueba el servidor, se espera la decisión manual y solo
        con «confirmar» se envía el POST. Cancelar, vencer el plazo o no estar disponible no envía nada.
        """
        self._kernel.pruebas.validar_interactiva(
            token,
            objetivo=objetivo,
            ruta=ruta,
            tipo_cuerpo=tipo_cuerpo,
            campos=campos,
            intentos=intentos,
            intervalo_s=intervalo_s,
            tiempo_s=tiempo_s,
            confirmed=confirmed,
        )
        navegador = self._navegador
        trabajo_id = str(uuid.uuid4())
        credencial = self._kernel.security.guard.emitir_credencial(
            token, trabajo_id=trabajo_id, permisos=PERMISOS_DEL_TRABAJO, confirmed=confirmed
        )

        def ejecutar(kernel: Kernel, control: ControlInteractivo) -> dict[str, object]:
            # La sesión se crea aquí: sus conexiones SQLite pertenecen a este hilo.
            sesion = kernel.pruebas.interactiva(
                credencial,
                objetivo=objetivo,
                ruta=ruta,
                tipo_cuerpo=tipo_cuerpo,
                campos=campos,
                intentos=intentos,
                intervalo_s=intervalo_s,
                tiempo_s=tiempo_s,
                confirmed=True,
            )
            # Los valores ya están en la sesión: esta copia de la petición no debe conservarlos.
            for crudo in campos:
                crudo["valor"] = ""
            campos.clear()
            url = objetivo.rstrip("/") + ruta
            abierto = _abrir(navegador, url)
            control.fase(
                "navegador_solicitado",
                {"url": url, "abierto": abierto, "campos": sesion.campos_para_mostrar()},
            )
            disponible = sesion.comprobar(
                lambda segundos: control.cancelacion.wait(segundos),
                lambda comprobacion: control.fase("comprobando", comprobacion.como_dato()),
            )
            comprobaciones = [c.como_dato() for c in sesion.comprobaciones]
            if not disponible:
                cancelada = sesion.estado == "cancelada"
                return {
                    "estado": "cancelada" if cancelada else "no_disponible",
                    "sesion": sesion.id,
                    "disponible": False,
                    "comprobaciones": comprobaciones,
                }
            control.fase(FASE_CONFIRMACION, {"url": url, "metodo": "POST", "ruta": ruta})
            accion = control.esperar_decision(PLAZO_DECISION_S)
            if accion != "confirmar":
                if accion == "cancelar":
                    motivo = "cancelada_por_usuario"
                elif control.cancelacion.is_set():
                    motivo = "cancelacion_del_trabajo"
                else:
                    motivo = "plazo_vencido"
                sesion.cancelar(motivo)
                return {
                    "estado": "cancelada",
                    "sesion": sesion.id,
                    "motivo": motivo,
                    "disponible": True,
                    "comprobaciones": comprobaciones,
                }
            control.fase("enviando")
            respuesta = sesion.enviar()
            control.publicar_cuerpo(sesion.cuerpo_completo())
            return {
                "estado": "completada",
                "sesion": sesion.id,
                "disponible": True,
                "comprobaciones": comprobaciones,
                "respuesta": respuesta.como_dato(),
            }

        return {
            "trabajo": trabajos.iniciar_interactiva(
                credencial.cuenta, ejecutar, trabajo_id=trabajo_id, credencial=credencial
            )
        }

    def exportar_pruebas(self, token: str, run_id: str, formato: str) -> dict[str, object]:
        return {"informe": self._kernel.pruebas.exportar(token, run_id, formato)}

    def verificar_pruebas(self, token: str) -> dict[str, object]:
        return {"verificacion": self._kernel.pruebas.verificar_informes(token)}

    def recuperar_pruebas(self, token: str, *, confirmed: bool) -> dict[str, object]:
        recuperadas = self._kernel.pruebas.recuperar_interrumpidas(token, confirmed=confirmed)
        return {"recuperadas": recuperadas}


def _abrir(navegador: Callable[[str], bool], url: str) -> bool:
    """Abre la dirección en el navegador. Un fallo no detiene el trabajo: la dirección queda visible para abrirla a mano."""
    try:
        return bool(navegador(url))
    except (OSError, RuntimeError):
        return False


def _abrir_navegador_predeterminado(url: str) -> bool:
    import webbrowser

    return bool(webbrowser.open(url, new=2))
