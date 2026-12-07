"""Credencial de un trabajo de pruebas: autorización propia que sigue vigente sin sesión.

Un trabajo se autoriza una sola vez, al iniciarse, con la sesión de quien lo inicia. Esa comprobación
incluye la confirmación y, si el permiso es crítico, la reautenticación reciente. Después el trabajo no
usa la sesión: cada petición que envía revalida la credencial. Así un trabajo sigue tras cerrar sesión o
tras un periodo de inactividad, sin renovar la sesión, y se detiene si la cuenta se deshabilita, pierde el
permiso, la credencial se revoca o vence.

La credencial vive solo en memoria y no tiene forma serializable: no hay ningún secreto que pueda salir en
respuestas, registros o archivos. La conocen el gestor de trabajos y el hilo del trabajo. Vive en `core`
porque la comparten la seguridad (quien la emite y la revalida) y las pruebas (quien la usa).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

# Un trabajo sin sesión no puede durar indefinidamente: pasado este plazo se detiene aunque la cuenta siga
# autorizada. Se mide en segundos desde la emisión de la credencial.
DURACION_CREDENCIAL_TRABAJO_S = 120 * 60


@dataclass(frozen=True, eq=False)
class CredencialTrabajo:
    """Autoridad de un trabajo. Los permisos se fijan al emitirla y no se amplían."""

    cuenta: str
    empresa: str
    trabajo_id: str
    permisos: frozenset[str]
    # Instante del reloj monotónico a partir del cual la credencial ya no vale.
    vence_en: float = field(repr=False)
    revocada: threading.Event = field(default_factory=threading.Event, repr=False)

    def revocar(self) -> None:
        self.revocada.set()

    def motivo_de_invalidez(self) -> str | None:
        """Motivo por el que la credencial ya no sirve, o None si sigue vigente."""
        if self.revocada.is_set():
            return "la credencial del trabajo ya no es válida"
        if time.monotonic() >= self.vence_en:
            return "la credencial del trabajo ha vencido"
        return None

    def __repr__(self) -> str:
        return f"CredencialTrabajo(trabajo={self.trabajo_id!r})"


# Lo que el guardián acepta para autorizar una operación: la sesión de un usuario o la credencial de un trabajo.
Autoridad = str | CredencialTrabajo
