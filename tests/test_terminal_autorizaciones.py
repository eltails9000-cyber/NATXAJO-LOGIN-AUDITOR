"""Autorización de objetivos en la terminal: menú por permisos, validación antes de confirmar, reautenticación,
ayuda y texto del registro. La equivalencia con la CLI y la GUI está en test_equivalencia_autorizaciones.py.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.test_equivalencia_interfaces import _terminal
from tests.test_pruebas_http import CLAVE_OPERADOR, OPERADOR, _admin

AUTORIZACION = "Laboratorio local: propietario de prueba"
REFERENCIA = "Ticket LAB-1234"
MOTIVO = "Laboratorio aprobado por el responsable de seguridad"
ORIGEN_PRIVADO = "https://127.0.0.1:8443"
FIN = "0"
ETIQUETAS_CRITICAS = (
    "Declarar la autorización de un objetivo",
    "Iniciar la verificación técnica",
    "Completar la verificación técnica",
    "Revocar la autorización de un objetivo",
)
ETIQUETA_ESTADO = "Estado de la autorización de los objetivos"


def _registrar_privado(kernel: Kernel) -> None:
    """Objetivo privado registrado sin declaración. Un IP literal no necesita resolución ni contacto."""
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(
        token, ORIGEN_PRIVADO, confirmed=True, autorizacion=AUTORIZACION
    )


def test_el_menu_muestra_las_acciones_de_autorizacion_al_administrador(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    texto = _terminal(kernel, [ADMIN_USER, "34", FIN], [ADMIN_PASSWORD]).texto

    assert ETIQUETA_ESTADO in texto
    for etiqueta in ETIQUETAS_CRITICAS:
        assert etiqueta in texto


def test_el_operador_ve_el_estado_pero_no_las_acciones_criticas(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    kernel.security.accounts.create(OPERADOR, CLAVE_OPERADOR, roles=["operador"])
    texto = _terminal(kernel, [OPERADOR, "34", FIN], [CLAVE_OPERADOR]).texto

    assert ETIQUETA_ESTADO in texto
    for etiqueta in ETIQUETAS_CRITICAS:
        assert etiqueta not in texto


def test_la_ayuda_explica_que_la_verificacion_http_pide_un_permiso_de_contacto(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    texto = _terminal(kernel, [ADMIN_USER, "34", "?15", "?16", FIN], [ADMIN_PASSWORD]).texto

    assert "No contacta el objetivo" in texto
    assert "permiso de contacto aparte" in texto


def test_un_metodo_desconocido_se_rechaza_antes_de_pedir_confirmacion(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    lineas = _terminal(
        kernel,
        [ADMIN_USER, "34", "15", ORIGEN_PRIVADO, "ftp", FIN],
        [ADMIN_PASSWORD],
    ).lineas

    assert "Error: método de verificación no admitido: use dns_txt o http_token" in lineas
    assert not any("Se creará un desafío" in linea for linea in lineas)


def test_los_dias_no_numericos_se_rechazan_antes_de_pedir_confirmacion(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    _registrar_privado(kernel)
    lineas = _terminal(
        kernel,
        [ADMIN_USER, "34", "14", ORIGEN_PRIVADO, REFERENCIA, MOTIVO, "treinta", "", FIN],
        [ADMIN_PASSWORD],
    ).lineas

    assert "Error: los días de caducidad deben ser un número entero" in lineas
    assert not any("Se declarará la autorización" in linea for linea in lineas)


def test_la_reautenticacion_se_pide_antes_de_una_accion_critica(
    arrancar: Callable[..., Kernel], monkeypatch: pytest.MonkeyPatch
) -> None:
    kernel = arrancar()
    _registrar_privado(kernel)
    # La sesión caduca: no está reciente hasta que se reautentica. El guardián comprueba lo mismo que la
    # terminal, así que la reautenticación debe renovarla y la operación debe completarse.
    reautenticada = {"hecha": False}
    reautenticar = kernel.security.reauthenticate

    def reautenticar_y_marcar(token: str, contrasena: str) -> None:
        reautenticar(token, contrasena)
        reautenticada["hecha"] = True

    monkeypatch.setattr(kernel.security, "reauthenticate", reautenticar_y_marcar)
    monkeypatch.setattr(
        kernel.security.sessions,
        "recently_reauthenticated",
        lambda _sesion: reautenticada["hecha"],
    )

    lineas = _terminal(
        kernel,
        [ADMIN_USER, "34", "14", ORIGEN_PRIVADO, REFERENCIA, MOTIVO, "", "", "sí", FIN],
        [ADMIN_PASSWORD, ADMIN_PASSWORD],
    ).lineas

    assert "Sesión reautenticada" in lineas
    assert any(linea.startswith("Autorización declarada para ") for linea in lineas)


def test_registrar_una_url_con_ruta_indica_la_ruta_aparte(arrancar: Callable[..., Kernel]) -> None:
    kernel = arrancar()
    lineas = _terminal(
        kernel,
        [ADMIN_USER, "34", "5", f"{ORIGEN_PRIVADO}/login", AUTORIZACION, "", "sí", FIN],
        [ADMIN_PASSWORD, ADMIN_PASSWORD],
    ).lineas

    assert (
        f"Objetivo registrado: {ORIGEN_PRIVADO}; la ruta /login se indica aparte, en el endpoint"
        in lineas
    )


def test_registrar_con_declaracion_lo_indica_y_falta_la_verificacion(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar()
    lineas = _terminal(
        kernel,
        [
            ADMIN_USER,
            "34",
            "5",
            ORIGEN_PRIVADO,
            AUTORIZACION,
            REFERENCIA,
            MOTIVO,
            "",
            "",
            "sí",
            FIN,
        ],
        [ADMIN_PASSWORD, ADMIN_PASSWORD],
    ).lineas

    assert (
        f"Objetivo registrado: {ORIGEN_PRIVADO} "
        "(autorización declarada: falta su verificación técnica)"
    ) in lineas


def test_el_estado_sin_objetivos_lo_dice(arrancar: Callable[..., Kernel]) -> None:
    kernel = arrancar()
    # La opción 13 pide un origen opcional: vacío, lista todos.
    texto = _terminal(kernel, [ADMIN_USER, "34", "13", "", FIN], [ADMIN_PASSWORD]).texto

    assert "No hay objetivos registrados." in texto
