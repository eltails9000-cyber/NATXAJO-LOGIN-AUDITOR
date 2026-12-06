"""Bloqueo de instancia: una sola instancia tiene abierta la base de datos.

Las pruebas usan carpetas temporales. Ninguna abre la base real.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel import kernel as kernel_modulo
from natxajo_auditor.kernel.composition import SERVICE_DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.kernel.lifecycle import LifecycleState
from natxajo_auditor.storage.instancia import NOMBRE_BLOQUEO, BloqueoInstancia


def test_el_bloqueo_se_toma_una_sola_vez_y_se_libera(tmp_path) -> None:
    ruta = tmp_path / NOMBRE_BLOQUEO
    primero = BloqueoInstancia(ruta)
    segundo = BloqueoInstancia(ruta)
    primero.adquirir()
    primero.adquirir()  # tomarlo otra vez no hace nada
    assert primero.adquirido
    with pytest.raises(StorageError, match="Otra instancia"):
        segundo.adquirir()
    assert not segundo.adquirido
    primero.liberar()
    assert not primero.adquirido
    primero.liberar()  # liberar dos veces no hace nada
    segundo.adquirir()
    assert segundo.adquirido
    segundo.liberar()


@pytest.mark.skipif(sys.platform != "win32", reason="msvcrt.locking solo existe en Windows")
def test_el_bloqueo_con_msvcrt_se_toma_y_se_libera_en_windows(tmp_path) -> None:
    ruta = tmp_path / NOMBRE_BLOQUEO
    primero = BloqueoInstancia(ruta)
    segundo = BloqueoInstancia(ruta)
    primero.adquirir()
    with pytest.raises(StorageError):
        segundo.adquirir()
    primero.liberar()
    segundo.adquirir()
    segundo.liberar()


def test_una_segunda_instancia_no_arranca_ni_toca_la_base(context: RuntimeContext) -> None:
    primera = Kernel(context, password_iterations=1_000)
    primera.start()
    try:
        assert (context.storage_dir / NOMBRE_BLOQUEO).is_file()
        segunda = Kernel(context, password_iterations=1_000)
        with pytest.raises(StorageError, match="Otra instancia"):
            segunda.start()
        assert segunda.state is LifecycleState.FAILED
        # La segunda no llegó a abrir la base: no hay servicio de base de datos registrado.
        assert not segunda.services.has(SERVICE_DATABASE)
        assert primera.state is LifecycleState.RUNNING
    finally:
        primera.stop()


def test_al_parar_se_libera_el_bloqueo(context: RuntimeContext) -> None:
    instancia = Kernel(context, password_iterations=1_000)
    instancia.start()
    instancia.stop()
    libre = BloqueoInstancia(context.storage_dir / NOMBRE_BLOQUEO)
    libre.adquirir()
    assert libre.adquirido
    libre.liberar()


def test_un_arranque_fallido_libera_el_bloqueo(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fallo_al_componer(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("fallo simulado al componer los servicios")

    monkeypatch.setattr(kernel_modulo, "compose", fallo_al_componer)
    instancia = Kernel(context, password_iterations=1_000)
    with pytest.raises(RuntimeError, match="fallo simulado"):
        instancia.start()
    assert instancia.state is LifecycleState.FAILED
    libre = BloqueoInstancia(context.storage_dir / NOMBRE_BLOQUEO)
    libre.adquirir()
    assert libre.adquirido
    libre.liberar()


def test_un_nucleo_compartido_no_toma_ni_libera_el_bloqueo_del_proceso(
    context: RuntimeContext,
) -> None:
    # Los trabajos de la interfaz abren su propio núcleo dentro del proceso que ya tiene el bloqueo.
    principal = Kernel(context, password_iterations=1_000)
    principal.start()
    try:
        trabajo = Kernel(context, password_iterations=1_000, bloqueo_compartido=True)
        trabajo.start()
        assert trabajo.state is LifecycleState.RUNNING
        trabajo.stop()
        # Al parar el trabajo, el bloqueo sigue siendo del proceso principal.
        ajeno = BloqueoInstancia(context.storage_dir / NOMBRE_BLOQUEO)
        with pytest.raises(StorageError, match="Otra instancia"):
            ajeno.adquirir()
        assert principal.state is LifecycleState.RUNNING
    finally:
        principal.stop()


def test_otro_proceso_no_puede_tomar_el_bloqueo(tmp_path) -> None:
    ruta = tmp_path / NOMBRE_BLOQUEO
    propio = BloqueoInstancia(ruta)
    propio.adquirir()
    try:
        # El bloqueo protege frente a otros procesos: el hijo debe fallar al tomarlo.
        codigo = (
            "import sys\n"
            "from pathlib import Path\n"
            "from natxajo_auditor.storage.instancia import BloqueoInstancia\n"
            "BloqueoInstancia(Path(sys.argv[1])).adquirir()\n"
        )
        entorno = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        resultado = subprocess.run(
            [sys.executable, "-c", codigo, str(ruta)],
            capture_output=True,
            text=True,
            env=entorno,
            timeout=120,
            check=False,
        )
        assert resultado.returncode != 0
        assert "Otra instancia" in resultado.stderr
    finally:
        propio.liberar()
