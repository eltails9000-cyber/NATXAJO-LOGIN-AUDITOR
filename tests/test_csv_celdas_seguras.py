"""Celdas CSV seguras (fase 10): ninguna celda que una hoja de cálculo pueda leer como fórmula sale sin neutralizar.

La hoja ignora espacios, tabuladores y saltos de línea al principio de una celda cuando decide si es fórmula. Por
eso la comprobación salta esos caracteres antes de mirar el primer carácter de fórmula. Los valores normales no
cambian.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.utilities import csv_cell


@pytest.mark.parametrize(
    "valor",
    [
        '=HYPERLINK("http://x")',
        "+1",
        "-2",
        "@SUM(A1)",
        "\t=cmd",
        "\r=cmd",
        " =cmd",
        "  +cmd",
        "\n=cmd",
        " \t=cmd",
        "\v@x",
    ],
)
def test_una_celda_que_puede_ser_formula_se_neutraliza(valor: str) -> None:
    assert csv_cell(valor) == "'" + valor


@pytest.mark.parametrize(
    "valor",
    [
        "texto normal",
        " texto con espacio inicial",
        "a = b",
        "resultado: =ok",
        "",
    ],
)
def test_un_valor_normal_no_cambia(valor: str) -> None:
    assert csv_cell(valor) == valor


def test_un_valor_vacio_o_nulo_sale_vacio_y_los_booleanos_en_minusculas() -> None:
    assert csv_cell(None) == ""
    assert csv_cell(True) == "true"
    assert csv_cell(False) == "false"
