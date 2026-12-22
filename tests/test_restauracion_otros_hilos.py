"""Restauración con una conexión abierta en otro hilo (fase 9, punto 2).

Una conexión de otro hilo que siga abierta, durante la sustitución, escribiría en el archivo desplazado (en POSIX)
o haría fallar el reemplazo (en Windows). La restauración comprueba que no haya otras conexiones antes de cerrar
la base y de sustituir el archivo. Si las hay, no sustituye nada.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.restauracion import EVENTO_FALLIDO, EVENTO_INICIO
from tests.test_restauracion import (  # noqa: F401  (fixture sesion y helpers reutilizados)
    _base,
    _copia_de_la_base,
    _diario,
    _filas_con_marca,
    _temporales,
    sesion,
)


@pytest.fixture
def conexion_de_otro_hilo() -> Iterator[Callable[[Database], None]]:
    """Abre una conexión en otro hilo y la mantiene abierta hasta el final de la prueba."""
    hilos: list[tuple[threading.Thread, threading.Event]] = []

    def abrir(base: Database) -> None:
        listo = threading.Event()
        soltar = threading.Event()

        def trabajo() -> None:
            base.fetchall("SELECT 1")
            listo.set()
            soltar.wait(10)
            base.cerrar_conexion_del_hilo()

        hilo = threading.Thread(target=trabajo)
        hilo.start()
        assert listo.wait(10), "el hilo auxiliar no abrió su conexión"
        hilos.append((hilo, soltar))

    yield abrir
    for hilo, soltar in hilos:
        soltar.set()
        hilo.join(10)


def test_cerrar_si_sin_otros_hilos_no_cambia_nada_con_una_conexion_ajena(
    tmp_path: Path, conexion_de_otro_hilo: Callable[[Database], None]
) -> None:
    base = Database(tmp_path / "prueba.db")
    base.open()
    base.execute("CREATE TABLE t (x INTEGER)")
    conexion_de_otro_hilo(base)

    assert base.cerrar_si_sin_otros_hilos() is False
    # La base sigue abierta: el hilo principal todavía puede leer.
    assert base.fetchall("SELECT COUNT(*) FROM t") == [(0,)]


def test_cerrar_si_sin_otros_hilos_cierra_cuando_no_hay_otras_conexiones(tmp_path: Path) -> None:
    base = Database(tmp_path / "prueba.db")
    base.open()
    base.execute("CREATE TABLE t (x INTEGER)")
    assert base.cerrar_si_sin_otros_hilos() is True
    assert base.conexiones_abiertas() == 0


def test_una_restauracion_no_sustituye_la_base_con_una_conexion_de_otro_hilo(
    kernel: Kernel,
    admin: tuple[str, str],
    sesion: str,  # noqa: F811  (fixture)
    conexion_de_otro_hilo: Callable[[Database], None],
) -> None:
    copia = _copia_de_la_base(kernel)
    base_activa = _base(kernel)
    # La copia se tomó antes de la marca: restaurarla la borraría. Antes de intentarlo, la marca está en la base.
    assert _filas_con_marca(base_activa) == 1
    conexion_de_otro_hilo(kernel.services.fetch(DATABASE))

    with pytest.raises(StorageError, match="otros hilos"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=BACKUP_RESTORE_CONFIRMATION)

    # La base activa no se sustituyó: la marca sigue. No queda ningún temporal junto a ella.
    assert _filas_con_marca(base_activa) == 1
    assert not _temporales(kernel)
    # El intento queda en el diario como fallido, sin sustituir nada.
    assert _diario(kernel) == [EVENTO_INICIO, EVENTO_FALLIDO]
