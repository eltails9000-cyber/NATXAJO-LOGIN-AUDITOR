"""Comandos de autorización de la CLI: alta con URL, estado, revocación y verificación técnica.

Cada comando llama al mismo servicio que la GUI, así que los permisos, la confirmación y la reautenticación
son los existentes. Ningún host público se contacta: la verificación DNS usa un TXT inyectado, y la verificación
HTTP se rechaza antes de cualquier conexión porque ClienteHttp está sustituido por una función que falla.
"""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from tests.test_politica_destinos import (
    ORIGEN_PUBLICO,
    REFERENCIA,
    _admin,
    _cli,
    _declaracion,
    _fijo,
)

AUTORIZACION = "Laboratorio local: propietario de prueba"
REVOCACION = "Revocada por el responsable durante la prueba"
ORIGEN_CANONICO = "https://app.ejemplo.test:443"
ORIGEN_LOCAL = "https://127.0.0.1:8443"
CODIGO_OK = 0
CODIGO_USO = 2
DESAFIO = re.compile(r"Desafío ([0-9a-f-]{36})")
VALOR_PUBLICADO = re.compile(r"^  valor: (.+)$", re.MULTILINE)


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def _prohibido(*args: object, **kwargs: object) -> None:
    raise AssertionError("se intentó contactar el objetivo, y este comando no debe hacerlo")


def _publico_declarado(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    """Objetivo público con declaración vigente y sin verificación. No hace ninguna conexión."""
    monkeypatch.setattr(kernel.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion=AUTORIZACION,
        declaracion=_declaracion(),
    )


def _iniciar_dns(kernel: Kernel) -> tuple[str, str]:
    """Crea el desafío DNS por la CLI. Devuelve el identificador del desafío y el valor TXT publicado."""
    codigo, salida, errores = _cli(
        kernel,
        "targets",
        "verificar",
        "iniciar",
        ORIGEN_PUBLICO,
        "--metodo",
        "dns_txt",
        "--confirmar",
    )
    assert codigo == CODIGO_OK, errores
    assert "El token solo se muestra ahora" in salida
    assert "No se ha contactado el objetivo" in salida
    desafio = DESAFIO.search(salida)
    valor = VALOR_PUBLICADO.search(salida)
    assert desafio is not None and valor is not None, salida
    return desafio.group(1), valor.group(1)


def test_targets_add_separa_la_ruta_de_una_url_completa(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))

    codigo, salida, errores = _cli(
        plataforma,
        "targets",
        "add",
        f"{ORIGEN_LOCAL}/login",
        "--confirmar",
        "--autorizacion",
        AUTORIZACION,
    )

    assert codigo == CODIGO_OK, errores
    assert f"Objetivo registrado: {ORIGEN_LOCAL}" in salida
    assert "la ruta /login se indica aparte, en el endpoint" in salida
    origenes = [fila["origen"] for fila in plataforma.pruebas.objetivos(_admin(plataforma))]
    assert origenes == [ORIGEN_LOCAL]


def test_targets_estado_muestra_declaracion_y_verificacion_por_separado(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    _publico_declarado(plataforma, monkeypatch)

    codigo, salida, errores = _cli(plataforma, "targets", "estado", ORIGEN_PUBLICO)

    assert codigo == CODIGO_OK, errores
    assert f"{ORIGEN_CANONICO}: sin_verificacion." in salida
    assert f"declaración: referencia {REFERENCIA}" in salida
    assert "verificación técnica: no hay" in salida


def test_targets_revocar_exige_motivo_y_confirmacion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    _publico_declarado(plataforma, monkeypatch)

    codigo, _, errores = _cli(plataforma, "targets", "revocar", ORIGEN_PUBLICO, "--confirmar")
    assert codigo == CODIGO_USO
    assert "--motivo" in errores

    codigo, _, errores = _cli(
        plataforma, "targets", "revocar", ORIGEN_PUBLICO, "--motivo", REVOCACION
    )
    assert codigo == CODIGO_USO
    assert "añada --confirmar" in errores
    assert plataforma.pruebas.estado_autorizacion(_admin(plataforma), ORIGEN_PUBLICO)["estado"] == (
        "sin_verificacion"
    )

    codigo, salida, errores = _cli(
        plataforma,
        "targets",
        "revocar",
        ORIGEN_PUBLICO,
        "--motivo",
        REVOCACION,
        "--confirmar",
    )
    assert codigo == CODIGO_OK, errores
    assert "Las peticiones siguientes se detienen" in salida
    assert plataforma.pruebas.estado_autorizacion(_admin(plataforma), ORIGEN_PUBLICO)["estado"] == (
        "revocada"
    )


def test_verificacion_dns_por_la_cli_no_contacta_el_objetivo(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    _publico_declarado(plataforma, monkeypatch)
    desafio, valor = _iniciar_dns(plataforma)
    monkeypatch.setattr(plataforma.pruebas, "_consultar_txt", lambda nombre: [valor])

    codigo, salida, errores = _cli(
        plataforma,
        "targets",
        "verificar",
        "completar",
        ORIGEN_PUBLICO,
        "--desafio",
        desafio,
        "--confirmar",
    )

    assert codigo == CODIGO_OK, errores
    assert f"Control técnico verificado para {ORIGEN_CANONICO} (dns_txt): 8.8.8.8" in salida
    assert "no el permiso para auditarlo" in salida
    assert plataforma.pruebas.estado_autorizacion(_admin(plataforma), ORIGEN_PUBLICO)["estado"] == (
        "vigente"
    )


def test_verificacion_http_sin_contacto_confirmado_no_contacta(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    _publico_declarado(plataforma, monkeypatch)
    codigo, salida, errores = _cli(
        plataforma,
        "targets",
        "verificar",
        "iniciar",
        ORIGEN_PUBLICO,
        "--metodo",
        "http_token",
        "--confirmar",
    )
    assert codigo == CODIGO_OK, errores
    desafio = DESAFIO.search(salida)
    assert desafio is not None, salida

    codigo, _, errores = _cli(
        plataforma,
        "targets",
        "verificar",
        "completar",
        ORIGEN_PUBLICO,
        "--desafio",
        desafio.group(1),
        "--confirmar",
    )

    assert codigo == CODIGO_USO, errores
    assert "confirme el contacto" in errores


def test_verificar_iniciar_exige_confirmacion_y_un_metodo_conocido(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    _publico_declarado(plataforma, monkeypatch)

    codigo, _, errores = _cli(
        plataforma, "targets", "verificar", "iniciar", ORIGEN_PUBLICO, "--metodo", "dns_txt"
    )
    assert codigo == CODIGO_USO
    assert "añada --confirmar" in errores

    codigo, _, errores = _cli(
        plataforma,
        "targets",
        "verificar",
        "iniciar",
        ORIGEN_PUBLICO,
        "--metodo",
        "ftp",
        "--confirmar",
    )
    assert codigo == CODIGO_USO
    assert "invalid choice" in errores
