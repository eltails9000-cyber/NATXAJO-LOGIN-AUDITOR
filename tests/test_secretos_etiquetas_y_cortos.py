"""Detector de secretos: palabras sensibles con prefijo (access_token, client_secret...) y credenciales cortas
sin etiqueta. Los casos negativos fijan lo que no debe marcarse: identificadores, rutas, URL, correos y
fragmentos de código que la regla corta podría confundir con una contraseña.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.secretos import tiene_forma_de_secreto, tiene_forma_etiquetada


@pytest.mark.parametrize(
    "texto",
    [
        "access_token=abc12345",
        "csrf_token=abc12345",
        "client_secret: xyz9876",
        "api_key=abc12345",
        "pass=abc12345",
        "pwd: abc12345",
        "passphrase=abc12345",
        "credencial=abc12345",
        "credenciales: abc12345",
        "sessionid=abc12345",
        "session_id=abc12345",
        "private_key: abc12345",
        "Authorization: Basic dXN1YXJpbzpjbGF2ZQ==",
    ],
)
def test_una_palabra_sensible_con_prefijo_o_sinonimo_se_detecta(texto: str) -> None:
    assert tiene_forma_etiquetada(texto)
    assert tiene_forma_de_secreto(texto)


@pytest.mark.parametrize(
    "texto",
    [
        "Tr4ce!Ln92",
        "Xk9$pQ7mW2",
        "Tr4ce!Ln92.",  # punto final de frase: se quita al comparar
        "(Tr4ce!Ln92)",
        "clave Zq7#vX-mW2pL",  # la forma con guion también cuenta si mezcla minúsculas, mayúsculas y símbolo
    ],
)
def test_una_credencial_corta_sin_etiqueta_se_detecta(texto: str) -> None:
    assert tiene_forma_de_secreto(texto)


@pytest.mark.parametrize(
    "texto",
    [
        "inside=5",  # «sid» dentro de otra palabra no es una etiqueta
        "Usuario2024",  # letras y dígitos, sin símbolo
        "Usuario_2024",  # el guion bajo no es símbolo de contraseña
        "ID A1B2C3D4E5",  # solo mayúsculas y dígitos
        "Versión2.1.0",  # con punto: versión, no credencial
        "INC-2026-0001",  # referencia de ticket: sin minúsculas
        "/Api/V2/Ab3#Xy",  # ruta: lleva barra
        "Ab3dE9x@ejemplo.org",  # correo: lleva arroba
        "https://ejemplo.org/Ab3dE9",  # URL
        'id="AUT-001",',  # código: sin minúsculas y símbolo
        "Decimal(1),",  # código
        "Efecto(fallos=10**6)",  # código: el signo = no cuenta como símbolo de contraseña
        "revisión del contrato anual",  # texto libre
    ],
)
def test_textos_legitimos_no_se_marcan(texto: str) -> None:
    assert not tiene_forma_de_secreto(texto)


def test_la_regla_corta_exige_todas_las_clases_de_caracter() -> None:
    # Cada caso quita una clase: minúscula, mayúscula, dígito o símbolo. Ninguno debe marcarse.
    assert not tiene_forma_de_secreto("tr4ce!ln92")  # sin mayúsculas
    assert not tiene_forma_de_secreto("TR4CE!LN92")  # sin minúsculas
    assert not tiene_forma_de_secreto("Trace!Lnxy")  # sin dígitos
    assert not tiene_forma_de_secreto("Tr4ceQLnw9")  # sin símbolo


def test_la_regla_corta_no_se_aplica_por_debajo_de_su_longitud_minima() -> None:
    assert not tiene_forma_de_secreto("Tr4!Ln9")  # 7 caracteres
