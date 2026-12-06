"""Núcleo compartido (bloqueo_compartido=True): solo dentro del proceso que ya tiene la instancia.

Las pruebas usan carpetas temporales. Ninguna abre la base real.
"""

from __future__ import annotations

import threading

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel import kernel as kernel_modulo
from natxajo_auditor.kernel.composition import SERVICE_DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.kernel.lifecycle import LifecycleState
from natxajo_auditor.storage.instancia import NOMBRE_BLOQUEO, BloqueoInstancia


def _ajeno(context: RuntimeContext) -> BloqueoInstancia:
    return BloqueoInstancia(context.storage_dir / NOMBRE_BLOQUEO)


def test_un_nucleo_compartido_no_arranca_sin_el_bloqueo_del_proceso(
    context: RuntimeContext,
) -> None:
    compartido = Kernel(context, password_iterations=1_000, bloqueo_compartido=True)
    with pytest.raises(StorageError, match="proceso que ya tiene la instancia bloqueada"):
        compartido.start()
    assert compartido.state is LifecycleState.FAILED
    # No llegó a abrir la base ni a crear la carpeta de datos.
    assert not compartido.services.has(SERVICE_DATABASE)
    assert not (context.storage_dir / "natxajo.db").exists()
    # Y no tomó ningún bloqueo: otra instancia puede tomarlo.
    libre = _ajeno(context)
    libre.adquirir()
    assert libre.adquirido
    libre.liberar()


def test_un_nucleo_compartido_no_arranca_si_el_principal_ya_se_paro(
    context: RuntimeContext,
) -> None:
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    principal.stop()
    compartido = Kernel(context, password_iterations=1_000, bloqueo_compartido=True)
    with pytest.raises(StorageError, match="proceso que ya tiene la instancia bloqueada"):
        compartido.start()
    assert compartido.state is LifecycleState.FAILED


def test_el_inicio_fallido_de_un_nucleo_compartido_no_libera_el_bloqueo_del_principal(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    try:

        def fallo_al_componer(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("fallo simulado al componer los servicios")

        monkeypatch.setattr(kernel_modulo, "compose", fallo_al_componer)
        compartido = Kernel(context, password_iterations=1_000, bloqueo_compartido=True)
        with pytest.raises(RuntimeError, match="fallo simulado"):
            compartido.start()
        assert compartido.state is LifecycleState.FAILED
        # El bloqueo sigue siendo del principal: otra instancia sigue rechazada.
        with pytest.raises(StorageError, match="Otra instancia"):
            _ajeno(context).adquirir()
        assert principal.state is LifecycleState.RUNNING
    finally:
        principal.stop()


def test_un_trabajo_compartido_arranca_en_otro_hilo_con_el_bloqueo_del_proceso(
    context: RuntimeContext,
) -> None:
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    estados: list[LifecycleState] = []

    def trabajo() -> None:
        # Si el arranque falla, la excepción del hilo deja la lista vacía y la aserción lo muestra.
        kernel = Kernel(context, password_iterations=1_000, bloqueo_compartido=True)
        kernel.start()
        estados.append(kernel.state)
        kernel.stop()

    try:
        hilo = threading.Thread(target=trabajo)
        hilo.start()
        hilo.join(timeout=120)
        assert estados == [LifecycleState.RUNNING]
        # Al terminar el trabajo, el principal conserva el bloqueo.
        with pytest.raises(StorageError, match="Otra instancia"):
            _ajeno(context).adquirir()
    finally:
        principal.stop()


def test_una_segunda_instancia_independiente_sigue_siendo_rechazada(
    context: RuntimeContext,
) -> None:
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    try:
        independiente = Kernel(context, password_iterations=1_000)
        with pytest.raises(StorageError, match="Otra instancia"):
            independiente.start()
        assert independiente.state is LifecycleState.FAILED
        assert principal.state is LifecycleState.RUNNING
    finally:
        principal.stop()
