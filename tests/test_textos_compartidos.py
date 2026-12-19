"""Textos de presentación compartidos por la CLI y la terminal (core/textos.py)."""

from __future__ import annotations

from natxajo_auditor.core.textos import lista_legible, texto_estado_autorizacion


def test_una_lista_vacia_se_dice_ninguna() -> None:
    assert lista_legible([]) == "ninguna"


def test_una_lista_se_separa_con_comas() -> None:
    assert lista_legible(["8.8.8.8", "1.1.1.1"]) == "8.8.8.8, 1.1.1.1"


def test_un_valor_que_no_es_lista_se_muestra_tal_cual() -> None:
    assert lista_legible("8.8.8.8") == "8.8.8.8"


def test_el_estado_con_declaracion_y_verificacion_muestra_ambas_por_separado() -> None:
    texto = texto_estado_autorizacion(
        {
            "origen": "https://ejemplo.org",
            "estado": "vigente",
            "motivo": "",
            "autorizacion_id": "id-1",
            "referencia": "TKT-1",
            "declarada_en": "2026-01-01",
            "expira_en": "2026-01-31",
            "evidencia_sha256": "a" * 64,
            "verificacion": {"metodo": "dns_txt", "direcciones": ["8.8.8.8"]},
        }
    )
    lineas = texto.split("\n")
    assert lineas[0] == "https://ejemplo.org: vigente. "
    assert "declaración: referencia TKT-1" in lineas[1]
    assert "válida hasta 2026-01-31" in lineas[1]
    assert lineas[2] == f"  evidencia SHA-256: {'a' * 64}"
    assert lineas[3] == "  verificación técnica: dns_txt, direcciones 8.8.8.8"


def test_sin_declaracion_no_hay_lineas_de_declaracion_ni_verificacion() -> None:
    texto = texto_estado_autorizacion(
        {
            "origen": "https://ejemplo.org",
            "estado": "sin_declaracion",
            "motivo": "no hay una declaración de autorización para este objetivo",
            "autorizacion_id": None,
            "verificacion": None,
        }
    )
    assert texto.split("\n")[-1] == "  verificación técnica: no hay"
    assert "  declaración: referencia" not in texto
