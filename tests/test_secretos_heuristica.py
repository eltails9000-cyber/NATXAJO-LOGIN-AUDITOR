"""Heurística de secretos: formas etiquetadas y fragmentos sin etiqueta.

Todos los valores son sintéticos y no son credenciales reales. Los casos legítimos cubren lo que la
plataforma escribe de verdad (URLs locales, identificadores, nombres de archivo con marca de tiempo,
frases de autorización) para vigilar los falsos positivos.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.secretos import (
    ENTROPIA_MINIMA,
    MINIMO_SIN_ETIQUETA,
    entropia,
    tiene_forma_de_secreto,
    tiene_fragmento_sin_etiqueta,
)

# Credenciales sintéticas sin etiqueta: letras y dígitos sin patrón, de la longitud mínima.
SIN_ETIQUETA = "Xq7vN2pLz9RtB4mWk8Dc"
JWT_SINTETICO = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzaW50ZXRpY28ifQ.c2lnbmF0dXJhLXNpbnRldGljYQ"

SECRETOS = [
    # Formas etiquetadas (ya cubiertas antes de esta versión).
    "token=SINTETICO-no-real-1",
    "Autorizo la prueba, clave: SINTETICA-no-real",
    "https://lab.example/x?sid=SINTETICO-no-real-2",
    "Bearer SINTETICO-no-real-3",
    # Sin etiqueta: el valor no lleva palabra sensible delante.
    f"Autorizo el laboratorio local con la clave {SIN_ETIQUETA}",
    f"Laboratorio local {SIN_ETIQUETA} propietario",
    f"NATXAJO-KEY-{SIN_ETIQUETA}",
    f"/api/sesion/{SIN_ETIQUETA}",
    f"/recursos/{SIN_ETIQUETA}/detalle",
    f"Mensaje del servidor: {JWT_SINTETICO}",
]

LEGITIMOS = [
    "Laboratorio local: propietario de prueba",
    "Autorizo la prueba del laboratorio local 127.0.0.1 con datos sintéticos",
    "http://127.0.0.1:8080",
    "3f2504e0-4f89-41d3-9a73-0242ac120002",  # UUID: sus segmentos son demasiado cortos
    "20261212T232345123456Z",  # marca de tiempo de un respaldo
    "formularios.json.20261212T232345123456Z.bak",
    "/formularios/app-login-2026",
    "NATXAJO_PRUEBA_USUARIO_1234",
    "aaaaaaaaaaaaaaaaaaaaaaaaa1",  # repetitivo: entropía baja
    "Comercial2026Lima",  # 17 caracteres: bajo el mínimo
]


@pytest.mark.parametrize("texto", SECRETOS)
def test_detecta_secretos_con_y_sin_etiqueta(texto: str) -> None:
    assert tiene_forma_de_secreto(texto), texto


@pytest.mark.parametrize("texto", LEGITIMOS)
def test_no_marca_textos_legitimos(texto: str) -> None:
    assert not tiene_forma_de_secreto(texto), texto


def test_el_fragmento_sin_etiqueta_exige_la_longitud_minima() -> None:
    corto = SIN_ETIQUETA[: MINIMO_SIN_ETIQUETA - 1]
    assert not tiene_fragmento_sin_etiqueta(corto)
    assert tiene_fragmento_sin_etiqueta(SIN_ETIQUETA)


def test_un_fragmento_solo_con_letras_o_solo_con_digitos_no_cuenta() -> None:
    assert not tiene_fragmento_sin_etiqueta("abcdefghijklmnopqrstuvwxyz")
    assert not tiene_fragmento_sin_etiqueta("01234567890123456789012345")


def test_la_entropia_separa_lo_aleatorio_de_lo_repetitivo() -> None:
    assert entropia(SIN_ETIQUETA) >= ENTROPIA_MINIMA
    assert entropia("aaaaaaaaaaaaaaaaaaaaaaaaa1") < ENTROPIA_MINIMA
    assert entropia("") == 0.0


def test_un_hash_de_64_caracteres_se_marca_y_por_eso_no_se_usa_en_texto_libre() -> None:
    # Documenta el motivo de la regla por campos: un SHA-256 cumple la forma y no es un secreto.
    digest = "dcc87c19504bd0676e7f6bb75598844e301e5c9d1f8e645e5e91529bf32fe6da"
    assert tiene_fragmento_sin_etiqueta(digest)
