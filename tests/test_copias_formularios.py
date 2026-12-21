"""Copias de formularios (fase 7): integridad, recuperación ante fallos de escritura y control de acumulación.

Fija que una copia de respaldo contiene exactamente el archivo anterior, que un guardado que no llega a
cambiar el archivo no deja su copia huérfana, y que el número de copias se informa sin borrar ninguna.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import atomic_write_bytes as escritura_original
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import editor
from tests.test_campos_edicion import _campo, _formulario, _guardar, plataforma, token  # noqa: F401

ARCHIVO = editor.ARCHIVO_FORMULARIOS


def _carpeta(kernel: Kernel) -> Path:
    return kernel.context.config_dir / "pruebas"


def _altera_escrituras(
    monkeypatch: pytest.MonkeyPatch,
    *,
    falla: Callable[[Path], bool] = lambda _ruta: False,
    corrompe: Callable[[Path], bool] = lambda _ruta: False,
) -> None:
    """Intercepta las escrituras atómicas del editor: `falla` provoca un OSError de disco lleno y
    `corrompe` cambia el contenido pedido por otro, para simular una copia que no se escribió bien."""

    def escribe(ruta: Path, contenido: bytes) -> None:
        if falla(ruta):
            raise OSError(28, "disco lleno")
        if corrompe(ruta):
            contenido = b"contenido corrupto"
        escritura_original(ruta, contenido)

    monkeypatch.setattr(editor, "atomic_write_bytes", escribe)


def _respaldos(carpeta: Path) -> list[str]:
    return sorted(p.name for p in carpeta.glob(f"{ARCHIVO}.*.bak"))


def _con_dos_campos() -> dict[str, Any]:
    return _formulario([_campo("nombre", 0), _campo("correo", 1)])


def test_la_copia_contiene_exactamente_el_archivo_anterior(plataforma: Kernel, token: str) -> None:  # noqa: F811
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    carpeta = _carpeta(plataforma)
    anterior = (carpeta / ARCHIVO).read_bytes()

    _guardar(plataforma, token, _con_dos_campos(), modo="editar")

    copias = editor.copias(carpeta)
    assert len(copias) == 1
    assert copias[0].read_bytes() == anterior


def test_una_escritura_final_fallida_no_deja_copia_huerfana(
    plataforma: Kernel,  # noqa: F811
    token: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    carpeta = _carpeta(plataforma)
    antes = (carpeta / ARCHIVO).read_bytes()
    _altera_escrituras(monkeypatch, falla=lambda ruta: ruta.name == ARCHIVO)

    with pytest.raises(OSError, match="disco lleno"):
        _guardar(plataforma, token, _con_dos_campos(), modo="editar")

    assert (carpeta / ARCHIVO).read_bytes() == antes
    assert _respaldos(carpeta) == []


def test_una_copia_que_no_coincide_con_el_archivo_anterior_se_rechaza_sin_dejarla(
    plataforma: Kernel,  # noqa: F811
    token: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    carpeta = _carpeta(plataforma)
    antes = (carpeta / ARCHIVO).read_bytes()
    _altera_escrituras(monkeypatch, corrompe=lambda ruta: ".bak" in ruta.name)

    with pytest.raises(StorageError, match="no coincide"):
        _guardar(plataforma, token, _con_dos_campos(), modo="editar")

    assert (carpeta / ARCHIVO).read_bytes() == antes
    assert _respaldos(carpeta) == []


def test_las_copias_se_cuentan_sin_borrar_ninguna(plataforma: Kernel, token: str) -> None:  # noqa: F811
    carpeta = _carpeta(plataforma)
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    for indice in range(3):
        _guardar(
            plataforma,
            token,
            _formulario([_campo("nombre", 0), _campo(f"extra{indice}", 1)]),
            modo="editar",
        )

    copias = editor.copias(carpeta)
    assert len(copias) == 3
    assert all(copia.is_file() for copia in copias)


def test_el_guardado_avisa_al_superar_el_umbral_sin_borrar_nada(
    plataforma: Kernel,  # noqa: F811
    token: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(editor, "UMBRAL_COPIAS_AVISO", 2)
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    carpeta = _carpeta(plataforma)

    resultado: dict[str, Any] = {}
    for indice in range(2):
        resultado = plataforma.pruebas.guardar_formulario(
            token,
            _formulario([_campo("nombre", 0), _campo(f"extra{indice}", 1)]),
            modo="editar",
            confirmed=True,
        )

    assert resultado["copias"] == 2
    assert "aviso" in resultado
    assert len(editor.copias(carpeta)) == 2


def test_sin_llegar_al_umbral_no_hay_aviso(plataforma: Kernel, token: str) -> None:  # noqa: F811
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")

    resultado = plataforma.pruebas.guardar_formulario(
        token,
        _formulario([_campo("nombre", 0), _campo("extra", 1)]),
        modo="editar",
        confirmed=True,
    )

    assert resultado["copias"] == 1
    assert "aviso" not in resultado


def test_un_enlace_simbolico_con_nombre_de_copia_no_cuenta_como_copia(tmp_path: Path) -> None:
    fuera = tmp_path / "fuera.txt"
    fuera.write_text("x", encoding="utf-8")
    carpeta = tmp_path / "pruebas"
    carpeta.mkdir()
    enlace = carpeta / f"{ARCHIVO}.20260101T000000000000Z.{'0' * 32}.bak"
    try:
        enlace.symlink_to(fuera)
    except (OSError, NotImplementedError):
        pytest.skip("este usuario no puede crear enlaces simbólicos")

    assert editor.copias(carpeta) == []
