"""Endurecimiento de M4 y M5: secretos sin etiqueta en rutas, autorización, auditoría y editor.

Todos los valores son sintéticos. El marcador `SIN_ETIQUETA` es una cadena aleatoria sin palabra
sensible delante, así que solo la heurística por fragmento puede detectarlo. Cada prueba de rechazo
comprueba también que el mensaje no repite el valor y que nada del valor llega a disco ni a registros.
"""

from __future__ import annotations

import copy
import logging
from datetime import UTC, datetime
from typing import Any

import pytest

from natxajo_auditor.core.events import build_event
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import sha256_bytes
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.descubrimiento import separar_url
from natxajo_auditor.pruebas.esquema import formularios_desde_datos
from natxajo_auditor.pruebas.interactivo import TIPO_FORMULARIO, validar_peticion
from natxajo_auditor.pruebas.modelo import ruta_admisible
from natxajo_auditor.pruebas.servicio import _motivo_autorizacion
from tests.laboratorio_http import FORMULARIOS_PRUEBA, LaboratorioHttp
from tests.test_editor_formularios import (
    _admin,
    _bytes,
    _copias,
    _formulario,
    mundo,  # noqa: F401  (fixture)
)
from tests.test_filtraciones import _filtraciones, _todo_el_contenido
from tests.test_secretos_en_auditoria import AUTORIZACION, _token, plataforma  # noqa: F401

SIN_ETIQUETA = "Xq7vN2pLz9RtB4mWk8Dc"
MARCA_TIEMPO = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
DIGEST_A = "dcc87c19504bd0676e7f6bb75598844e301e5c9d1f8e645e5e91529bf32fe6da"
DIGEST_B = sha256_bytes(b"contenido sintetico")


def _evento(nombre: str, payload: dict[str, Any]) -> None:
    build_event(nombre, payload, event_id="evento-sintetico", occurred_at=MARCA_TIEMPO)


# ----- Auditoría: solo los campos de texto libre endurecidos -----------------------------------


@pytest.mark.parametrize(
    ("nombre", "payload"),
    [
        (
            "pruebas.objetivo_registrado",
            {"origen": "http://127.0.0.1:8080", "autorizacion": f"Autorizo {SIN_ETIQUETA}"},
        ),
        (
            "pruebas.excepcion_publica_autorizada",
            {"origen": "http://127.0.0.1:8080", "motivo": f"Motivo con {SIN_ETIQUETA} dentro"},
        ),
        (
            "pruebas.formulario_descubierto",
            {
                "origen": "http://127.0.0.1:8080",
                "codigo": 200,
                "formularios": 1,
                "desafios": [],
                "error": f"fallo de red {SIN_ETIQUETA}",
            },
        ),
        (
            "pruebas.interactiva_cancelada",
            {"sesion": "sesion-sintetica", "motivo": f"cancelada {SIN_ETIQUETA}"},
        ),
    ],
)
def test_un_secreto_sin_etiqueta_en_un_campo_de_texto_libre_no_se_audita(
    nombre: str, payload: dict[str, Any]
) -> None:
    with pytest.raises(ValidationError) as info:
        _evento(nombre, payload)
    assert SIN_ETIQUETA not in str(info.value)
    assert "contener un secreto" in str(info.value)


def test_los_hashes_y_los_identificadores_siguen_siendo_admisibles() -> None:
    # Control: un SHA-256 cumple la forma de credencial. Como no es un campo de texto libre, se audita.
    _evento(
        "pruebas.formulario_guardado",
        {
            "formulario": "login",
            "accion": "editar",
            "respaldo": "formularios.json.20261213T090000000000Z.bak",
            "huella_anterior": DIGEST_A,
            "huella_nueva": DIGEST_B,
        },
    )
    _evento(
        "audit.run_recorded",
        {
            "run_id": DIGEST_A,
            "profile": "basico",
            "passed": 1,
            "failed": 0,
            "not_evaluable": 0,
            "risk": "bajo",
        },
    )


def test_el_endurecimiento_no_bloquea_los_eventos_de_otros_modulos() -> None:
    # Regresión: un rechazo de plugin con texto de error largo no debe impedir la auditoría.
    _evento("plugin.rejected", {"source": "paquete-sintetico", "reason": f"firma {SIN_ETIQUETA}"})


def test_una_autorizacion_legitima_sigue_registrandose_en_la_auditoria() -> None:
    _evento(
        "pruebas.objetivo_registrado",
        {"origen": "http://127.0.0.1:8080", "autorizacion": AUTORIZACION},
    )


# ----- Rutas de formularios (M5) ---------------------------------------------------------------


def _con_cambio(cambio: Any) -> dict[str, Any]:
    datos = copy.deepcopy(FORMULARIOS_PRUEBA)
    cambio(datos)
    return datos


def _por_id(datos: dict[str, Any], identificador: str) -> dict[str, Any]:
    return next(f for f in datos["formularios"] if f["id"] == identificador)


CAMPOS_DE_RUTA = {
    "ruta": lambda d: _por_id(d, "acceso").__setitem__("ruta", f"/sesion/{SIN_ETIQUETA}"),
    "ruta_login": lambda d: _por_id(d, "acceso")["respuesta"].__setitem__(
        "ruta_login", f"/acceso/{SIN_ETIQUETA}"
    ),
    "pagina": lambda d: _por_id(d, "login")["csrf"].__setitem__("pagina", f"/login/{SIN_ETIQUETA}"),
    "mfa.ruta": lambda d: _por_id(d, "mfa")["mfa"].__setitem__(
        "ruta", f"/verificar/{SIN_ETIQUETA}"
    ),
}


@pytest.mark.parametrize("campo", sorted(CAMPOS_DE_RUTA))
def test_ningun_campo_de_ruta_admite_un_segmento_con_forma_de_secreto(campo: str) -> None:
    datos = _con_cambio(CAMPOS_DE_RUTA[campo])
    with pytest.raises(ValidationError) as info:
        formularios_desde_datos(datos)
    assert "forma de secreto" in str(info.value)
    assert SIN_ETIQUETA not in str(info.value)


def test_las_rutas_normales_de_los_formularios_siguen_siendo_admisibles() -> None:
    datos = _con_cambio(
        lambda d: _por_id(d, "acceso").__setitem__("ruta", "/formularios/app-login-2026/acceso")
    )
    assert "acceso" in formularios_desde_datos(datos)


def test_una_ruta_con_consulta_sigue_rechazandose_por_el_patron() -> None:
    datos = _con_cambio(lambda d: _por_id(d, "acceso").__setitem__("ruta", "/acceso?x=1"))
    with pytest.raises(ValidationError, match="valor no válido"):
        formularios_desde_datos(datos)


def test_el_editor_no_guarda_una_ruta_con_secreto_ni_crea_copia(mundo: Kernel) -> None:  # noqa: F811
    token = _admin(mundo)
    valido = _formulario(
        id="valido",
        ruta="/valido",
        respuesta={
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/valido",
        },
    )
    mundo.pruebas.guardar_formulario(token, valido, modo="crear", confirmed=True)
    copias_antes = _copias(mundo)
    bytes_antes = _bytes(mundo)
    assert (
        len(copias_antes) == 1
    )  # la política de conservación: la copia de este guardado se mantiene

    malo = _formulario(
        id="malo",
        ruta=f"/malo/{SIN_ETIQUETA}",
        respuesta={
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/malo",
        },
    )
    with pytest.raises(ValidationError) as info:
        mundo.pruebas.guardar_formulario(token, malo, modo="crear", confirmed=True)

    assert SIN_ETIQUETA not in str(info.value)
    assert _bytes(mundo) == bytes_antes
    assert _copias(mundo) == copias_antes  # ni se crea copia nueva ni se borra la anterior


# ----- Descubrimiento y peticiones: la ruta se rechaza antes de enviar nada -------------------


def test_separar_url_rechaza_un_segmento_con_forma_de_secreto() -> None:
    with pytest.raises(ValidationError) as info:
        separar_url(f"https://lab.example/recuperar/{SIN_ETIQUETA}")
    assert SIN_ETIQUETA not in str(info.value)


def test_separar_url_acepta_la_ruta_de_siempre() -> None:
    origen, ruta = separar_url("https://lab.example/recuperar/clave-de-prueba")
    assert ruta == "/recuperar/clave-de-prueba"
    assert origen.texto == "https://lab.example:443"  # el origen normalizado lleva el puerto


def test_ruta_admisible_rechaza_la_forma_y_acepta_lo_normal() -> None:
    assert ruta_admisible("/formularios/app-login-2026")
    assert not ruta_admisible(f"/a/{SIN_ETIQUETA}")
    assert not ruta_admisible("/a?b=c")


def test_un_descubrimiento_con_secreto_en_la_ruta_no_envia_ninguna_peticion(
    plataforma: Kernel,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION
        )
        peticiones_antes = lab.peticiones
        with pytest.raises(ValidationError) as info:
            plataforma.pruebas.descubrir_formulario(
                token, f"{lab.origen}/recuperar/{SIN_ETIQUETA}", confirmed=True
            )
        assert lab.peticiones == peticiones_antes  # ninguna petición llegó al objetivo

    assert SIN_ETIQUETA not in str(info.value)
    assert _filtraciones(_todo_el_contenido(plataforma, caplog.text), [SIN_ETIQUETA]) == []


# ----- Autorización del propietario -------------------------------------------------------------


def test_una_autorizacion_con_secreto_sin_etiqueta_no_registra_el_objetivo(
    plataforma: Kernel,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        with pytest.raises(ValidationError) as info:
            plataforma.pruebas.registrar_objetivo(
                token,
                lab.origen,
                confirmed=True,
                autorizacion=f"Autorizo la prueba del laboratorio con {SIN_ETIQUETA}",
            )
        # Control: el mensaje es el de credenciales, así que el valor sí llegó a la comprobación.
        assert "credenciales" in str(info.value)
        assert SIN_ETIQUETA not in str(info.value)
        assert plataforma.pruebas.objetivos(token) == []

    assert _filtraciones(_todo_el_contenido(plataforma, caplog.text), [SIN_ETIQUETA]) == []


def test_el_motivo_de_una_excepcion_publica_no_admite_credenciales() -> None:
    with pytest.raises(ValidationError) as info:
        _motivo_autorizacion(f"Excepción aprobada con la credencial {SIN_ETIQUETA}")
    assert SIN_ETIQUETA not in str(info.value)
    assert _motivo_autorizacion("Excepción aprobada por el responsable de red") == (
        "Excepción aprobada por el responsable de red"
    )


def test_una_peticion_interactiva_con_secreto_en_la_ruta_se_rechaza() -> None:
    origen, _ = separar_url("https://lab.example/")
    with pytest.raises(ValidationError) as info:
        validar_peticion(
            origen,
            ruta=f"/envio/{SIN_ETIQUETA}",
            tipo_cuerpo=TIPO_FORMULARIO,
            campos=[],
            intentos=1,
            intervalo_s=1.0,
            tiempo_s=1.0,
        )
    assert "forma de secreto" in str(info.value)
    assert SIN_ETIQUETA not in str(info.value)
