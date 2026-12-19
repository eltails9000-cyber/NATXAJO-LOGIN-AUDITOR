"""Guardado de formularios: si el evento de auditoría no se puede registrar, el archivo vuelve a su contenido
anterior y no queda ninguna copia. Un cambio sin rastro no debe quedar en el archivo de formularios."""

from __future__ import annotations

import pytest

from natxajo_auditor.kernel.kernel import Kernel
from tests.test_editor_formularios import _admin, _archivo, _formulario, mundo  # noqa: F401


def test_si_no_se_puede_auditar_el_archivo_vuelve_a_su_contenido_anterior(
    mundo: Kernel,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _admin(mundo)
    archivo = _archivo(mundo)
    antes = archivo.read_bytes()

    def auditoria_caida(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("auditoría no disponible")

    monkeypatch.setattr(mundo.pruebas._audit, "record", auditoria_caida)
    with pytest.raises(RuntimeError, match="auditoría no disponible"):
        mundo.pruebas.guardar_formulario(
            token, _formulario(id="nuevo"), modo="crear", confirmed=True
        )
    monkeypatch.undo()

    assert archivo.read_bytes() == antes
    assert list(archivo.parent.glob("*.bak*")) == []


def test_si_no_habia_archivo_y_falla_la_auditoria_no_queda_ninguno(
    mundo: Kernel,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _admin(mundo)
    archivo = _archivo(mundo)
    archivo.unlink()

    def auditoria_caida(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("auditoría no disponible")

    monkeypatch.setattr(mundo.pruebas._audit, "record", auditoria_caida)
    with pytest.raises(RuntimeError):
        mundo.pruebas.guardar_formulario(
            token, _formulario(id="nuevo"), modo="crear", confirmed=True
        )
    monkeypatch.undo()

    assert not archivo.exists()
    assert list(archivo.parent.glob("*.bak*")) == []


def test_un_guardado_con_auditoria_correcta_conserva_el_cambio_y_su_copia(mundo: Kernel) -> None:  # noqa: F811
    token = _admin(mundo)
    archivo = _archivo(mundo)
    antes = archivo.read_bytes()

    resultado = mundo.pruebas.guardar_formulario(
        token, _formulario(id="nuevo"), modo="crear", confirmed=True
    )

    assert archivo.read_bytes() != antes
    copias = list(archivo.parent.glob("*.bak*"))
    assert len(copias) == 1
    assert copias[0].name == resultado["respaldo"]
    assert copias[0].read_bytes() == antes
