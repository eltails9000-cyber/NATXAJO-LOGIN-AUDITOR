"""Ejecuciones de pruebas en segundo plano para la interfaz gráfica.

El servidor de la interfaz atiende una petición cada vez y su conexión a la base solo puede usarse en
el hilo que la creó. Una ejecución de pruebas puede tardar varios minutos, así que corre en un hilo
propio con su propia plataforma (su propia conexión). Cada resultado se guarda en cuanto se produce,
en una transacción corta: la interfaz muestra el progreso leyendo esa misma base de datos.

Un trabajo pertenece a la cuenta que lo inició. Cancelar y consultar comprueban esa cuenta.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from natxajo_auditor.core.exceptions import NatxajoError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel

_LOG = logging.getLogger(__name__)
EN_CURSO: Final = "en_curso"
COMPLETADO: Final = "completado"
CANCELADO: Final = "cancelado"
FALLIDO: Final = "fallido"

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


class GestorTrabajos:
    """Lanza ejecuciones en hilos propios y expone su estado a la interfaz."""

    def __init__(self, raiz: Path) -> None:
        self._raiz = raiz
        self._cerrojo = threading.Lock()
        self._trabajos: dict[str, Trabajo] = {}

    def iniciar(self, usuario: str, ejecutar: Ejecucion) -> str:
        trabajo = Trabajo(id=str(uuid.uuid4()), usuario=usuario)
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

    def estado(self, trabajo_id: str, usuario: str) -> dict[str, object] | None:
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
            }

    def cancelar(self, trabajo_id: str, usuario: str) -> bool:
        with self._cerrojo:
            trabajo = self._trabajos.get(trabajo_id)
            if trabajo is None or trabajo.usuario != usuario or trabajo.estado != EN_CURSO:
                return False
            trabajo.cancelacion.set()
            return True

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
            kernel = Kernel(RuntimeContext(project_root=self._raiz))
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
            cancelado = resultado.get("estado") == "cancelada"
            self._terminar(trabajo, CANCELADO if cancelado else COMPLETADO, resultado=resultado)
        finally:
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
