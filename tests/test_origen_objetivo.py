"""Orígenes de los objetivos: los válidos se registran y los inválidos se rechazan con un motivo claro.

Cubre el error «el origen no admite ruta, consulta ni fragmento» al registrar un objetivo. La regla de
seguridad no cambia: un origen es esquema, host y puerto, y nada más. Estas pruebas fijan qué formas se
aceptan, cuáles se rechazan y que el registro funciona de extremo a extremo con el servicio real.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

AUTORIZACION = "Laboratorio local: propietario de prueba"

# Formas válidas: entrada tal como la escribe el usuario y su forma canónica registrada.
VALIDOS = [
    ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
    ("  http://127.0.0.1:8080  ", "http://127.0.0.1:8080"),
    ("HTTP://127.0.0.1:8080", "http://127.0.0.1:8080"),
    ("http://127.0.0.1", "http://127.0.0.1:80"),
    ("https://127.0.0.1:8443", "https://127.0.0.1:8443"),
    ("http://[::1]:8080", "http://[::1]:8080"),
]

# Formas inválidas: entrada y fragmento del motivo que debe mostrarse.
INVALIDOS = [
    ("http://127.0.0.1:8080/login", "solo admite esquema, host y puerto"),
    ("http://127.0.0.1:8080/login/", "solo admite esquema, host y puerto"),
    ("http://127.0.0.1:8080/?a=1", "solo admite esquema, host y puerto"),
    ("http://127.0.0.1:8080/#x", "solo admite esquema, host y puerto"),
    ("http://127.0.0.1:8080/?", "solo admite esquema, host y puerto"),
    ("http://127.0.0.1:8080#", "solo admite esquema, host y puerto"),
    ("http://usuario:clave@127.0.0.1:8080", "usuario ni contraseña"),
    ("ftp://127.0.0.1", "http:// o https://"),
    ("127.0.0.1:8080", "falta el esquema"),
    ("", "vacío"),
    ("https://" + "a" * 300, "supera los 300 caracteres"),
    ("http://127.0.0.1:99999", "puerto del origen no es válido"),
    ("http://", "host del origen no es válido"),
]


@pytest.fixture
def kernel_administrado(context: Any) -> Any:
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


def _sesion(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


@pytest.mark.parametrize(("entrada", "canonico"), VALIDOS)
def test_un_origen_valido_se_normaliza_a_su_forma_canonica(entrada: str, canonico: str) -> None:
    assert normalizar_origen(entrada).texto == canonico


@pytest.mark.parametrize(("entrada", "canonico"), VALIDOS)
def test_un_origen_valido_se_registra_con_el_servicio_real(
    kernel_administrado: Kernel, entrada: str, canonico: str
) -> None:
    token = _sesion(kernel_administrado)

    registro = kernel_administrado.pruebas.registrar_objetivo(
        token, entrada, confirmed=True, autorizacion=AUTORIZACION
    )

    assert registro["origen"] == canonico
    assert [o["origen"] for o in kernel_administrado.pruebas.objetivos(token)] == [canonico]


@pytest.mark.parametrize(("entrada", "motivo"), INVALIDOS)
def test_un_origen_invalido_se_rechaza_con_su_motivo(entrada: str, motivo: str) -> None:
    with pytest.raises(ValidationError, match=motivo):
        normalizar_origen(entrada)


def test_un_origen_con_ruta_no_se_registra_y_el_mensaje_indica_donde_va_la_ruta(
    kernel_administrado: Kernel,
) -> None:
    token = _sesion(kernel_administrado)

    with pytest.raises(ValidationError) as error:
        kernel_administrado.pruebas.registrar_objetivo(
            token,
            "https://example.com:8443/login",
            confirmed=True,
            autorizacion=AUTORIZACION,
        )

    mensaje = str(error.value)
    assert "https://example.com:8443" in mensaje
    assert "endpoint" in mensaje
    assert kernel_administrado.pruebas.objetivos(token) == []


def test_tras_un_origen_rechazado_un_origen_valido_se_registra(kernel_administrado: Kernel) -> None:
    token = _sesion(kernel_administrado)

    with pytest.raises(ValidationError):
        kernel_administrado.pruebas.registrar_objetivo(
            token,
            "http://127.0.0.1:8080/login",
            confirmed=True,
            autorizacion=AUTORIZACION,
        )
    kernel_administrado.pruebas.registrar_objetivo(
        token, "http://127.0.0.1:8080", confirmed=True, autorizacion=AUTORIZACION
    )

    assert [o["origen"] for o in kernel_administrado.pruebas.objetivos(token)] == [
        "http://127.0.0.1:8080"
    ]


def test_un_origen_valido_con_direccion_publica_se_rechaza_sin_declaracion_y_no_se_registra(
    kernel_administrado: Kernel,
) -> None:
    # Reproduce el segundo error de la GUI: el origen es válido, pero su host resuelve a una dirección
    # pública. Sin excepción autorizada la política lo rechaza antes de guardar nada. Se usa un
    # literal IP, así que no hay consultas DNS ni tráfico de red.
    token = _sesion(kernel_administrado)

    with pytest.raises(PoliticaDestinoError, match="destino público: 8.8.8.8") as error:
        kernel_administrado.pruebas.registrar_objetivo(
            token, "https://8.8.8.8:8443", confirmed=True, autorizacion=AUTORIZACION
        )

    assert "Declare la autorización" in str(error.value)
    assert kernel_administrado.pruebas.objetivos(token) == []


def test_el_campo_de_origen_de_la_gui_explica_el_formato() -> None:
    # Comprobación estática del texto de ayuda del formulario de alta de objetivos.
    ruta = Path(__file__).resolve().parents[1] / "src" / "natxajo_auditor" / "interfaces"
    texto = (ruta / "gui" / "static" / "pages.js").read_text(encoding="utf-8")
    alta = texto[texto.index('for: "objetivo-origen"') :]
    bloque = alta[
        : alta.index('N.el("div", { class: "campo" }, N.el("label", { for: "objetivo-autorizacion"')
    ]
    # Acepta una URL completa: el origen (esquema, host y puerto) se registra y la ruta se indica aparte.
    assert "URL completa" in bloque
    assert "esquema, host y puerto" in bloque
    assert "endpoint" in bloque
