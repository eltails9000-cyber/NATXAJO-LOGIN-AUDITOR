"""Diagnóstico de entrada: informa de longitudes y resultados, y nunca revela la contraseña."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

RUTA = Path(__file__).resolve().parents[1] / "scripts" / "diagnostico_entrada.py"
# Contraseña sintética, distintiva, de 12 caracteres: sus subcadenas no deben aparecer en la salida.
SECRETA = "Zq7#vX-mW2pL"


def _modulo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("diagnostico_entrada", RUTA)
    assert spec is not None and spec.loader is not None
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def _ejecutar(crudo: str, repetida: str | None = None) -> tuple[int, str]:
    salida: list[str] = []
    lecturas = iter([crudo, crudo if repetida is None else repetida])
    codigo = _modulo().diagnosticar(
        lambda _prompt: "usuario-de-prueba",
        lambda _prompt: next(lecturas),
        salida.append,
    )
    return codigo, "\n".join(salida)


def _sin_subcadenas(salida: str, secreta: str, longitud: int = 4) -> bool:
    return all(secreta[i : i + longitud] not in salida for i in range(len(secreta) - longitud + 1))


def test_doce_caracteres_se_aceptan_y_se_reportan() -> None:
    codigo, salida = _ejecutar(SECRETA)
    assert codigo == 0
    assert "caracteres recibidos (sin limpiar): 12" in salida
    assert "la política acepta la contraseña" in salida
    assert _sin_subcadenas(salida, SECRETA)


def test_el_fin_de_linea_crlf_se_reporta_como_retirado() -> None:
    codigo, salida = _ejecutar(SECRETA + "\r\n")
    assert codigo == 0
    assert "caracteres recibidos (sin limpiar): 14" in salida
    assert "fines de línea retirados: 2" in salida
    assert "caracteres de control dentro del texto: 0" in salida
    assert _sin_subcadenas(salida, SECRETA)


def test_once_caracteres_se_rechazan_con_la_longitud_recibida() -> None:
    codigo, salida = _ejecutar("Zq7#vX-mW2p")
    assert codigo == 1
    assert "(se recibieron 11)" in salida
    assert _sin_subcadenas(salida, SECRETA)


def test_una_confirmacion_distinta_se_detecta_sin_mostrar_valores() -> None:
    codigo, salida = _ejecutar(SECRETA, SECRETA + "x")
    assert codigo == 1
    assert "NO coincide" in salida
    assert _sin_subcadenas(salida, SECRETA)


def test_los_caracteres_no_ascii_se_indican_sin_mostrarlos() -> None:
    texto = "Ñandú-12chr!"
    codigo, salida = _ejecutar(texto)
    assert codigo == 0
    assert "caracteres no ASCII: sí" in salida
    assert "Ñ" not in salida and "ú" not in salida


def test_los_caracteres_de_control_se_cuentan_sin_mostrarlos() -> None:
    _codigo, salida = _ejecutar("Zq7#\tvX\x1b-mW2pL")
    assert "caracteres de control dentro del texto: 2" in salida
    assert "\x1b" not in salida
    assert "\t" not in salida
