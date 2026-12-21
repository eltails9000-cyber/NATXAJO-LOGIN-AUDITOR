"""Precisión del detector de secretos: ni fugas, ni falsos positivos en textos de la plataforma.

Todos los valores son sintéticos. No aparece ninguna credencial real.

Hay dos errores y su coste es distinto:
- Fuga: un secreto llega a un informe o a la auditoría sin ocultarse. Es el grave. Estas pruebas fijan una muestra
  de cada forma conocida: cabeceras Cookie y Authorization Basic, consultas con clave sensible o valor secreto,
  JSON y Bearer.
- Falso positivo: un texto normal se oculta, o impide registrar un identificador legítimo, como una URL con
  «?id=». Se corrige solo cuando la regla distingue el caso sin dejar pasar ningún secreto de la lista anterior.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.secretos import (
    MARCA_REDACCION,
    redactar_texto,
    tiene_forma_de_secreto,
    tiene_forma_etiquetada,
)
from natxajo_auditor.interfaces.gui.app import PASSWORD_CHANGE_REFUSED
from natxajo_auditor.pruebas.autorizaciones import validar_referencia
from natxajo_auditor.pruebas.servicio import _autorizacion, _motivo_autorizacion

# (texto con secreto, valores que no deben sobrevivir a la redacción)
FUGAS = [
    ("Authorization: Basic dXNlcjpwYXNz", ["dXNlcjpwYXNz"]),
    ("Authorization: Basic dXNlci1lamVtcGxvLXRlc3QxMjM=", ["dXNlci1lamVtcGxvLXRlc3QxMjM="]),
    ("Cookie: sessionid=abc123; csrftoken=zZ9xQ2wE7rT5yU8i", ["abc123", "zZ9xQ2wE7rT5yU8i"]),
    ("Cookie: PHPSESSID=8fq2lm0ab9; theme=dark", ["8fq2lm0ab9"]),
    ("Cookie: lang=es; laravel_session=Vq8wLm2nRt5pKs1d", ["Vq8wLm2nRt5pKs1d"]),
    ("Set-Cookie: sid=9f8e7d6c5b4a; Path=/", ["9f8e7d6c5b4a"]),
    ("GET /cb?code=4AbCdEf1234567890&estado=ok", ["4AbCdEf1234567890"]),
    ("https://app.ejemplo.test/cb?sig=Qz8pLm3nRt5KwXc2", ["Qz8pLm3nRt5KwXc2"]),
    ("GET /x?x=Xq7#mZ2!vLp9 HTTP/1.1", ["Xq7#mZ2!vLp9"]),
    ('{"password": "Xq7#mZ2!vLp9"}', ["Xq7#mZ2!vLp9"]),
    ("password=Xq7#mZ2!vLp9", ["Xq7#mZ2!vLp9"]),
    ("contraseña: Tr4$wQ9&kLm", ["Tr4$wQ9&kLm"]),
    ("api_key=AKIAFAKE12345678XYZ", ["AKIAFAKE12345678XYZ"]),
    ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abcdefABC123", ["eyJhbGciOiJIUzI1NiJ9"]),
]

# Textos normales que no deben alterarse ni rechazarse.
INOCUOS = [
    "GET /x?mode=ro&page=2",
    "https://app.ejemplo.test/lista?orden=fecha&pagina=3",
    "passenger=3 inside=1 sidebar=abierto",
    "ticket 4471 de la cola ?estado=abierto",
    "https://tickets.ejemplo.test/ver?id=44",
]


@pytest.mark.parametrize(("texto", "secretos"), FUGAS)
def test_un_secreto_con_forma_conocida_se_detecta_y_se_oculta(
    texto: str, secretos: list[str]
) -> None:
    assert tiene_forma_de_secreto(texto), texto
    salida = redactar_texto(texto)
    for secreto in secretos:
        assert secreto not in salida, f"quedó «{secreto}» en: {salida}"
    assert MARCA_REDACCION in salida


def test_la_cookie_completa_se_oculta_no_solo_su_primer_par() -> None:
    salida = redactar_texto("Cookie: a=1; b=2; c=3")
    assert salida == f"Cookie: {MARCA_REDACCION}"


def test_la_cabecera_authorization_conserva_el_esquema_y_oculta_la_credencial() -> None:
    assert redactar_texto("Authorization: Basic dXNlcjpwYXNz") == (
        f"Authorization: {MARCA_REDACCION} {MARCA_REDACCION}"
    )


@pytest.mark.parametrize("texto", INOCUOS)
def test_un_parametro_corriente_no_se_marca_ni_se_altera(texto: str) -> None:
    assert not tiene_forma_etiquetada(texto), texto
    assert redactar_texto(texto) == texto


def test_una_url_con_id_es_una_referencia_valida() -> None:
    url = "https://tickets.ejemplo.test/ver?id=44"
    assert validar_referencia(url) == url


def test_una_referencia_con_una_credencial_sigue_rechazada() -> None:
    with pytest.raises(ValidationError, match="no puede contener credenciales"):
        validar_referencia("https://tickets.ejemplo.test/ver?token=Xq7#mZ2!vLp9")


# ----- Los mensajes que el código muestra no se confunden con credenciales -----------------------


def test_los_mensajes_de_credenciales_no_son_secretos_ni_se_alteran() -> None:
    mensajes: list[str] = []
    with pytest.raises(ValidationError) as referencia:
        validar_referencia("ticket con password=Xq7#mZ2!vLp9")
    mensajes.append(str(referencia.value))
    with pytest.raises(ValidationError) as autorizacion:
        _autorizacion("Propietario con password=Xq7#mZ2!vLp9 incluida")
    mensajes.append(str(autorizacion.value))
    with pytest.raises(ValidationError) as motivo:
        _motivo_autorizacion("Motivo con password=Xq7#mZ2!vLp9 incluida")
    mensajes.append(str(motivo.value))
    mensajes.append(PASSWORD_CHANGE_REFUSED)

    for mensaje in mensajes:
        assert redactar_texto(mensaje) == mensaje, mensaje
        assert not tiene_forma_etiquetada(mensaje), mensaje
