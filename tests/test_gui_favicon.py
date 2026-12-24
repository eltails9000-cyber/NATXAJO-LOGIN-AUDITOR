"""El índice de la GUI declara un icono vacío: el navegador no pide /favicon.ico (que daba 404).

La prueba es estática. Comprueba que la declaración existe y que la política de contenido permite
imágenes data:, sin la cual el icono vacío no tendría efecto. No comprueba ningún navegador real.
"""

from __future__ import annotations

from pathlib import Path

from natxajo_auditor.interfaces.gui.http_security import CONTENT_SECURITY_POLICY

RAIZ = Path(__file__).resolve().parents[1]
INDEX = RAIZ / "src" / "natxajo_auditor" / "interfaces" / "gui" / "static" / "index.html"


def test_index_declara_icono_vacio() -> None:
    texto = INDEX.read_text(encoding="utf-8")
    assert '<link rel="icon" href="data:,">' in texto


def test_politica_de_contenido_permite_iconos_data() -> None:
    assert "img-src 'self' data:" in CONTENT_SECURITY_POLICY
