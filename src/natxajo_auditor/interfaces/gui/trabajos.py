"""Ejecuciones de pruebas en segundo plano para la interfaz gráfica.

El servidor de la interfaz atiende una petición cada vez y su conexión a la base solo puede usarse en
el hilo que la creó. Una ejecución de pruebas puede tardar varios minutos, así que corre en un hilo
propio con su propia plataforma (su propia conexión). Cada resultado se guarda en cuanto se produce,
en una transacción corta: la interfaz muestra el progreso leyendo esa misma base de datos.

Un trabajo pertenece a la cuenta que lo inició. Cancelar y consultar comprueban esa cuenta.

Cada trabajo se ejecuta con su propia credencial, emitida al iniciarlo. No usa la sesión de quien lo inició,
así que sigue aunque la sesión caduque. La credencial se revoca al terminar el trabajo.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from natxajo_auditor.core.credenciales import CredencialTrabajo
from natxajo_auditor.core.exceptions import NatxajoError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel

_LOG = logging.getLogger(__name__)
EN_CURSO: Final = "en_curso"
COMPLETADO: Final = "completado"
CANCELADO: Final = "cancelado"
FALLIDO: Final = "fallido"
FASE_CONFIRMACION: Final = "esperando_confirmacion"

Ejecucion = Callable[[Kernel, Callable[[str], None], threading.Event], dict[str, object]]


@dataclass
class Trabajo:
    id: str
    usuario: str
    estado: str = EN_CURSO
    run_id: str | None = None
    resultado: dict[str, object] | None = None
    error: str | None = None
    cancelacion: threading.Event = field(default_factory=threading.Event)
    hilo: threading.Thread | None = None
    # Solo para trabajos interactivos: fase visible, progreso, decisión manual y cuerpo completo bajo petición.
    interactivo: bool = False
    fase: str | None = None
    progreso: list[dict[str, object]] = field(default_factory=list)
    decision: threading.Event = field(default_factory=threading.Event)
    accion: str | None = None
    cuerpo_completo: str | None = None
    # Autoridad propia del trabajo. Nunca sale en estado ni en respuestas: solo la usa el hilo del trabajo.
    credencial: CredencialTrabajo | None = None


class GestorTrabajos:
    """Lanza ejecuciones en hilos propios y expone su estado a la interfaz."""

    def __init__(self, raiz: Path) -> None:
        self._raiz = raiz
        self._cerrojo = threading.Lock()
        self._trabajos: dict[str, Trabajo] = {}

    def iniciar(
        self,
        usuario: str,
        ejecutar: Ejecucion,
        *,
        trabajo_id: str,
        credencial: CredencialTrabajo,
    ) -> str:
        trabajo = Trabajo(id=trabajo_id, usuario=usuario, credencial=credencial)
        hilo = threading.Thread(
            target=self._correr,
            args=(trabajo, ejecutar),
            name=f"prueba-{trabajo.id[:8]}",
            daemon=True,
        )
        trabajo.hilo = hilo
        with self._cerrojo:
            self._trabajos[trabajo.id] = trabajo
        hilo.start()
        return trabajo.id

    def estado(
        self, trabajo_id: str, usuario: str, *, completo: bool = False
    ) -> dict[str, object] | None:
        """Estado de un trabajo de la cuenta indicada. None si no existe o es de otra cuenta."""
        with self._cerrojo:
            trabajo = self._trabajos.get(trabajo_id)
            if trabajo is None or trabajo.usuario != usuario:
                return None
            return {
                "id": trabajo.id,
                "estado": trabajo.estado,
                "run_id": trabajo.run_id,
                "resultado": trabajo.resultado,
                "error": trabajo.error,
                "fase": trabajo.fase,
                "progreso": list(trabajo.progreso),
                "puede_decidir": trabajo.interactivo and trabajo.fase == FASE_CONFIRMACION,
                "cuerpo_completo": trabajo.cuerpo_completo if completo else None,
            }

    def activos(self, usuario: str) -> list[dict[str, object]]:
        """Trabajos en curso de la cuenta indicada, del más antiguo al más reciente.

        Solo cuenta trabajos de esa cuenta. Caducar la sesión no los cancela: siguen en el proceso
        hasta terminar, y se listan de nuevo al volver a iniciar sesión.
        """
        with self._cerrojo:
            return [
                {
                    "id": trabajo.id,
                    "tipo": "interactiva" if trabajo.interactivo else "ejecucion",
                    "estado": trabajo.estado,
                    "fase": trabajo.fase,
                    "run_id": trabajo.run_id,
                }
                for trabajo in self._trabajos.values()
                if trabajo.usuario == usuario and trabajo.estado == EN_CURSO
            ]

    def cancelar(self, trabajo_id: str, usuario: str) -> bool:
        with self._cerrojo:
            trabajo = self._trabajos.get(trabajo_id)
            if trabajo is None or trabajo.usuario != usuario or trabajo.estado != EN_CURSO:
                return False
            trabajo.cancelacion.set()
            return True

    def iniciar_interactiva(
        self,
        usuario: str,
        ejecutar: Callable[[Kernel, ControlInteractivo], dict[str, object]],
        *,
        trabajo_id: str,
        credencial: CredencialTrabajo,
    ) -> str:
        """Trabajo de una petición interactiva. Tiene fases, progreso y una decisión manual antes del envío."""
        trabajo = Trabajo(id=trabajo_id, usuario=usuario, interactivo=True, credencial=credencial)
        control = ControlInteractivo(self, trabajo)

        def correr(
            kernel: Kernel, _al_abrir: Callable[[str], None], _cancelacion: threading.Event
        ) -> dict[str, object]:
            return ejecutar(kernel, control)

        hilo = threading.Thread(
            target=self._correr,
            args=(trabajo, correr),
            name=f"interactiva-{trabajo.id[:8]}",
            daemon=True,
        )
        trabajo.hilo = hilo
        with self._cerrojo:
            self._trabajos[trabajo.id] = trabajo
        hilo.start()
        return trabajo.id

    def decidir(self, trabajo_id: str, usuario: str, accion: str) -> bool:
        """Confirma o cancela una petición que espera decisión. Solo el propietario, y solo en esa fase."""
        if accion not in ("confirmar", "cancelar"):
            return False
        with self._cerrojo:
            trabajo = self._trabajos.get(trabajo_id)
            if trabajo is None or trabajo.usuario != usuario or not trabajo.interactivo:
                return False
            if trabajo.estado != EN_CURSO or trabajo.fase != FASE_CONFIRMACION:
                return False
            trabajo.accion = accion
            trabajo.decision.set()
            return True

    def _fijar_fase(self, trabajo: Trabajo, fase: str, datos: dict[str, object] | None) -> None:
        with self._cerrojo:
            trabajo.fase = fase
            if datos is not None:
                trabajo.progreso.append(datos)

    def _fijar_cuerpo(self, trabajo: Trabajo, cuerpo: str | None) -> None:
        with self._cerrojo:
            trabajo.cuerpo_completo = cuerpo

    def _esperar_decision(self, trabajo: Trabajo, espera_s: float) -> str | None:
        limite = time.monotonic() + espera_s
        while time.monotonic() < limite:
            if trabajo.decision.wait(0.1):
                return trabajo.accion
            if trabajo.cancelacion.is_set():
                return None
        return None

    def cerrar(self, espera_s: float = 30.0) -> None:
        """Pide la cancelación de los trabajos en curso y espera a que terminen."""
        with self._cerrojo:
            vivos = [t for t in self._trabajos.values() if t.estado == EN_CURSO]
        for trabajo in vivos:
            trabajo.cancelacion.set()
        for trabajo in vivos:
            if trabajo.hilo is not None:
                trabajo.hilo.join(espera_s)

    def _correr(self, trabajo: Trabajo, ejecutar: Ejecucion) -> None:
        kernel: Kernel | None = None
        try:
            # El proceso de la interfaz ya tiene la instancia bloqueada: el trabajo no la vuelve a tomar.
            kernel = Kernel(RuntimeContext(project_root=self._raiz), bloqueo_compartido=True)
            kernel.start()
            resultado = ejecutar(
                kernel, lambda run_id: self._abierta(trabajo, run_id), trabajo.cancelacion
            )
        except NatxajoError as exc:
            self._terminar(trabajo, FALLIDO, error=str(exc))
        except Exception as exc:  # noqa: BLE001 - el hilo no debe morir en silencio: se registra y se guarda.
            _LOG.exception("Fallo inesperado en la ejecución de pruebas %s", trabajo.id)
            self._terminar(trabajo, FALLIDO, error=f"error interno ({type(exc).__name__})")
        else:
            estado = resultado.get("estado")
            if estado == "no_disponible":
                self._terminar(
                    trabajo, FALLIDO, error="el servidor no está disponible", resultado=resultado
                )
            else:
                cancelado = estado == "cancelada"
                self._terminar(trabajo, CANCELADO if cancelado else COMPLETADO, resultado=resultado)
        finally:
            # Un trabajo terminado no vuelve a usar su autoridad: se revoca antes de cerrar la plataforma.
            if trabajo.credencial is not None:
                trabajo.credencial.revocar()
            if kernel is not None:
                try:
                    kernel.stop()
                except (NatxajoError, OSError):
                    _LOG.exception("No se pudo cerrar la plataforma del trabajo %s", trabajo.id)

    def _abierta(self, trabajo: Trabajo, run_id: str) -> None:
        with self._cerrojo:
            trabajo.run_id = run_id

    def _terminar(
        self,
        trabajo: Trabajo,
        estado: str,
        *,
        resultado: dict[str, object] | None = None,
        error: str | None = None,
    ) -> None:
        with self._cerrojo:
            trabajo.estado = estado
            trabajo.resultado = resultado
            trabajo.error = error


class ControlInteractivo:
    """Canal entre el hilo de una petición interactiva y la interfaz. No conoce los valores de los campos."""

    def __init__(self, gestor: GestorTrabajos, trabajo: Trabajo) -> None:
        self._gestor = gestor
        self._trabajo = trabajo

    @property
    def cancelacion(self) -> threading.Event:
        return self._trabajo.cancelacion

    def fase(self, nombre: str, datos: dict[str, object] | None = None) -> None:
        self._gestor._fijar_fase(self._trabajo, nombre, datos)

    def esperar_decision(self, espera_s: float) -> str | None:
        """Espera la decisión del usuario. None si vence el plazo o si se pide la cancelación del trabajo."""
        return self._gestor._esperar_decision(self._trabajo, espera_s)

    def publicar_cuerpo(self, cuerpo: str | None) -> None:
        self._gestor._fijar_cuerpo(self._trabajo, cuerpo)
