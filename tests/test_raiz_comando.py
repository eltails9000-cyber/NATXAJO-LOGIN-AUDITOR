"""Raíz de datos del comando de consola: nunca se crean datos en un directorio cualquiera.

Antes, `natxajo` usaba el directorio actual como raíz: ejecutarlo desde otra carpeta creaba una base
vacía y parecía que los datos del usuario habían desaparecido.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import NatxajoError
from natxajo_auditor.main import VARIABLE_RAIZ, main, resolver_raiz


def _proyecto(carpeta: Path) -> Path:
    (carpeta / "src" / "natxajo_auditor").mkdir(parents=True)
    (carpeta / "main.py").write_text("# proyecto de prueba\n", encoding="utf-8")
    return carpeta


@pytest.fixture
def sin_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(VARIABLE_RAIZ, raising=False)


def test_desde_la_raiz_del_proyecto_se_usa_el_directorio_actual(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sin_variable: None
) -> None:
    proyecto = _proyecto(tmp_path / "natxajo")
    monkeypatch.chdir(proyecto)

    assert resolver_raiz(None) == proyecto.resolve()


def test_sin_instalacion_el_comando_falla_y_no_crea_datos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    sin_variable: None,
) -> None:
    carpeta = tmp_path / "otra"
    carpeta.mkdir()
    monkeypatch.chdir(carpeta)

    codigo = main(["forms", "list"])

    assert codigo == 4
    assert list(carpeta.iterdir()) == []
    assert "no se encuentra la instalación" in capsys.readouterr().err


def test_la_variable_NATXAJO_HOME_elige_la_instalacion_desde_cualquier_directorio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    instalacion = _proyecto(tmp_path / "instalacion")
    otra = tmp_path / "otra"
    otra.mkdir()
    monkeypatch.chdir(otra)
    monkeypatch.setenv(VARIABLE_RAIZ, str(instalacion))

    assert resolver_raiz(None) == instalacion.resolve()
    assert list(otra.iterdir()) == []


def test_NATXAJO_HOME_que_no_es_una_instalacion_se_rechaza(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    falsa = tmp_path / "falsa"
    falsa.mkdir()
    monkeypatch.setenv(VARIABLE_RAIZ, str(falsa))

    with pytest.raises(NatxajoError, match="no apunta a una instalación"):
        resolver_raiz(None)


def test_python_main_py_usa_su_carpeta_aunque_la_variable_apunte_a_otra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    propia = _proyecto(tmp_path / "propia")
    otra = _proyecto(tmp_path / "otra")
    monkeypatch.setenv(VARIABLE_RAIZ, str(otra))

    assert resolver_raiz(propia) == propia.resolve()
