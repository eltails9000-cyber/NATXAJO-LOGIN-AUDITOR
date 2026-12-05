"""Actividad automática de la interfaz: lecturas que no renuevan la sesión.

Un refresco automático de la página, o un sondeo de solo lectura, no es una acción del usuario. Por
eso la interfaz marca esas peticiones con una cabecera, y el servidor las trata así: valida la
sesión, pero no renueva su última actividad. Las acciones reales del usuario sí la renuevan.

La marca vive en una variable de contexto: cada petición HTTP se atiende en su propio hilo y solo
ve su propio valor. Está en core/ porque la interfaz y la seguridad la necesitan, y la interfaz no
puede importar security/.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Final

CABECERA_ACTIVIDAD: Final = "X-Natxajo-Actividad"
VALOR_AUTOMATICA: Final = "automatica"

_AUTOMATICA: ContextVar[bool] = ContextVar("actividad_automatica", default=False)


def automatica_activa() -> bool:
    """True mientras se atiende una petición marcada como actividad automática."""
    return _AUTOMATICA.get()


@contextmanager
def actividad_automatica() -> Iterator[None]:
    testigo = _AUTOMATICA.set(True)
    try:
        yield
    finally:
        _AUTOMATICA.reset(testigo)
