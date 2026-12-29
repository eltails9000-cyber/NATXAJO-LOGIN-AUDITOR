"""Presentación de la GUI: contraste de 4,5:1 (WCAG AA) en los dos temas e iconos definidos.

Son lecturas de los archivos estáticos: no necesitan navegador.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

import pytest

from natxajo_auditor.interfaces import gui

ESTATICOS: Final = Path(gui.__file__).parent / "static"
HOJA: Final = ESTATICOS / "app.css"
MINIMO: Final = 4.5
FONDOS: Final = ("--fondo", "--fondo-2", "--panel", "--panel-2", "--panel-3")
TEMAS: Final = {"oscuro": ":root {", "claro": ':root[data-tema="claro"] {'}


def _tokens(selector: str) -> dict[str, str]:
    hoja = HOJA.read_text(encoding="utf-8")
    bloque = hoja.split(selector, 1)[1].split("}", 1)[0]
    return dict(re.findall(r"(--[\w-]+): (#[0-9a-f]{6});", bloque))


def _luminancia(color: str) -> float:
    canales = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in canales)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contraste(uno: str, otro: str) -> float:
    claro, oscuro = sorted((_luminancia(uno), _luminancia(otro)), reverse=True)
    return (claro + 0.05) / (oscuro + 0.05)


@pytest.mark.parametrize("tema", TEMAS)
@pytest.mark.parametrize("texto", ["--texto", "--texto-2", "--texto-3"])
@pytest.mark.parametrize("fondo", FONDOS)
def test_el_texto_se_lee_sobre_cada_fondo_del_tema(tema: str, texto: str, fondo: str) -> None:
    tokens = _tokens(TEMAS[tema])

    assert _contraste(tokens[texto], tokens[fondo]) >= MINIMO


def test_los_botones_del_menu_lateral_no_dependen_del_tema() -> None:
    hoja = HOJA.read_text(encoding="utf-8")
    regla = hoja.split(".pie-lateral .btn-fantasma {", 1)[1].split("}", 1)[0]
    base = _tokens(TEMAS["oscuro"])

    assert "color: var(--lateral-texto);" in regla
    assert "--lateral-texto" not in _tokens(TEMAS["claro"])
    assert _contraste(base["--lateral-texto"], base["--lateral-fondo"]) >= MINIMO


def test_cada_icono_usado_esta_definido_en_la_pagina() -> None:
    guiones = "".join(p.read_text(encoding="utf-8") for p in sorted(ESTATICOS.glob("*.js")))
    pagina = (ESTATICOS / "index.html").read_text(encoding="utf-8")
    usados = set(re.findall(r'(?:icono: |N\.icono\()"([\w-]+)"', guiones))

    assert usados
    assert usados - set(re.findall(r'id="i-([\w-]+)"', pagina)) == set()
