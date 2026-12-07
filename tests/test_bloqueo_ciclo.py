"""Ciclo de vida del bloqueo del núcleo principal: arranque fallido y parada normal.

Un núcleo principal libera el bloqueo cuando su arranque falla o cuando se para, y solo entonces otra
instancia puede tomarlo. Las pruebas usan carpetas temporales. Ninguna abre la base real.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel import kernel as kernel_modulo
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.kernel.lifecycle import LifecycleState
from natxajo_auditor.storage.instancia import NOMBRE_BLOQUEO, BloqueoInstancia


def _ajeno(context: RuntimeContext) -> BloqueoInstancia:
    return BloqueoInstancia(context.storage_dir / NOMBRE_BLOQUEO)


def test_un_arranque_fallido_del_principal_libera_el_bloqueo(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fallo_al_componer(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("fallo simulado al componer los servicios")

    monkeypatch.setattr(kernel_modulo, "compose", fallo_al_componer)
    principal = Kernel(context, password_iterations=1_000)
    with pytest.raises(RuntimeError, match="fallo simulado"):
        principal.start()
    assert principal.state is LifecycleState.FAILED

    # El bloqueo se devolvió: otra instancia puede tomarlo.
    libre = _ajeno(context)
    libre.adquirir()
    assert libre.adquirido
    libre.liberar()


def test_la_parada_normal_del_principal_libera_el_bloqueo(context: RuntimeContext) -> None:
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    with pytest.raises(StorageError, match="Otra instancia"):
        _ajeno(context).adquirir()

    principal.stop()
    libre = _ajeno(context)
    libre.adquirir()
    assert libre.adquirido
    libre.liberar()
