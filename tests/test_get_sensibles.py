"""Credenciales y método GET: nunca se envían en la URL. Y las redirecciones relativas se clasifican bien.

La protección tiene tres puntos: el cargador rechaza la configuración, el editor no la guarda y el motor
se niega a enviar aunque un formulario llegue sin pasar por el cargador. Los motivos no contienen valores.
"""

from __future__ import annotations

import dataclasses
import threading
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas import editor
from natxajo_auditor.pruebas.clasificacion import clasificar
from natxajo_auditor.pruebas.cliente import Respuesta, _ruta_de_ubicacion
from natxajo_auditor.pruebas.esquema import formularios_desde_datos
from natxajo_auditor.pruebas.modelo import (
    Caso,
    Limites,
    Observado,
    ReglasRespuesta,
    Resultado,
    campos_sensibles,
)
from natxajo_auditor.pruebas.motor import Contexto, Presupuesto, _caso

CLAVE = "clave-sintetica-a-0001"
CODIGO_MFA = "424242"


def _entrada(metodo: str | None = None, *, mfa: bool = False) -> dict[str, Any]:
    entrada: dict[str, Any] = {
        "id": "registro",
        "tipo": "usuario_contrasena_mfa" if mfa else "usuario_contrasena",
        "ruta": "/login",
        "campos": {"identidad": "usuario", "contrasena": "clave"},
        "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
        "extra": {},
        "respuesta": {
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/login",
        },
    }
    if mfa:
        entrada["mfa"] = {"campo": "codigo", "ruta": "/verificar", "marcador": "Introduzca"}
    if metodo is not None:
        entrada["metodo"] = metodo
    return entrada


def _documento(version: int, metodo: str | None = None, *, mfa: bool = False) -> dict[str, Any]:
    return {"version": version, "formularios": [_entrada(metodo, mfa=mfa)]}


class ClienteFalso:
    """Registra cada envío. No abre conexiones."""

    def __init__(self) -> None:
        self.enviados: list[tuple[str, str, dict[str, str]]] = []

    def enviar(
        self, metodo: str, ruta: str, campos: dict[str, str] | None, sesion: Any
    ) -> Respuesta:
        self.enviados.append((metodo, ruta, dict(campos or {})))
        return Respuesta(
            codigo=200,
            ubicacion=None,
            cuerpo="Credenciales incorrectas",
            duracion_ms=1,
            cookies=(),
            error=None,
        )


def _contexto(cliente: ClienteFalso) -> Contexto:
    return Contexto(
        cliente=cliente,  # type: ignore[arg-type]
        limites=Limites(),
        presupuesto=Presupuesto(10),
        cancelacion=threading.Event(),
    )


# ----- Campos sensibles ---------------------------------------------------------------------------


def test_los_campos_sensibles_son_la_contrasena_y_el_codigo_mfa() -> None:
    simple = formularios_desde_datos(_documento(1))["registro"]
    con_mfa = formularios_desde_datos(_documento(2, mfa=True))["registro"]

    assert campos_sensibles(simple) == ("clave",)
    assert campos_sensibles(con_mfa) == ("clave", "codigo")


def test_un_formulario_post_no_cambia_y_sigue_siendo_valido() -> None:
    formulario = formularios_desde_datos(_documento(1))["registro"]

    assert formulario.metodo == "POST"


# ----- Cargador y editor --------------------------------------------------------------------------


@pytest.mark.parametrize("version", [1, 2])
def test_el_cargador_rechaza_get_con_credenciales_y_no_muestra_valores(version: int) -> None:
    with pytest.raises(ValidationError, match="GET enviaría la contraseña") as info:
        formularios_desde_datos(_documento(version, "GET"))

    assert CLAVE not in str(info.value)


def test_el_editor_no_guarda_un_formulario_get_y_no_crea_el_archivo(tmp_path: Path) -> None:
    carpeta = tmp_path / "pruebas"
    carpeta.mkdir()

    with pytest.raises(ValidationError, match="GET enviaría la contraseña"):
        editor.guardar(carpeta, _entrada("GET"), "crear")

    assert not (carpeta / "formularios.json").exists()


# ----- Motor ----------------------------------------------------------------------------------------


def test_el_motor_no_envia_credenciales_si_el_formulario_llega_como_get() -> None:
    base = formularios_desde_datos(_documento(1))["registro"]
    formulario = dataclasses.replace(base, metodo="GET")
    cliente = ClienteFalso()
    caso = Caso("get-1", formulario, Observado.ACEPTADA, "prueba-a", "prueba-a", CLAVE)

    resultado = _caso(caso, _contexto(cliente))

    assert cliente.enviados == []
    assert resultado.resultado is Resultado.ERROR
    assert "no pueden enviarse en la URL" in resultado.motivo
    assert CLAVE not in resultado.motivo


def test_control_un_formulario_post_si_envia_la_contrasena_en_el_cuerpo() -> None:
    # Control: sin el bloqueo, el envío sí ocurre. Así la prueba anterior no es vacua.
    formulario = formularios_desde_datos(_documento(1))["registro"]
    cliente = ClienteFalso()
    caso = Caso("post-1", formulario, Observado.RECHAZADA, "prueba-a", "prueba-a", CLAVE)

    _caso(caso, _contexto(cliente))

    assert len(cliente.enviados) == 1
    metodo, _, campos = cliente.enviados[0]
    assert metodo == "POST"
    assert campos["clave"] == CLAVE


# ----- Redirecciones --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ruta", "ubicacion", "esperada"),
    [
        ("/login", "?clave=x", "/login"),
        ("/login", "/login?error=1", "/login"),
        ("/a/login", "../b", "/b"),
        ("/login", "http://objetivo.test/login?clave=x", "/login"),
        ("/login", "//evil.example?clave=x", "/"),
        ("/login", "", "/login"),
        ("/login", None, None),
    ],
)
def test_la_ubicacion_se_resuelve_frente_a_la_ruta_y_pierde_la_consulta(
    ruta: str, ubicacion: str | None, esperada: str | None
) -> None:
    assert _ruta_de_ubicacion(ruta, ubicacion) == esperada


def test_una_redireccion_relativa_al_mismo_formulario_es_un_rechazo() -> None:
    # Antes, «?error=1» quedaba con ruta vacía y se tomaba como «fuera del login»: ACEPTADA, un falso PASS.
    reglas = ReglasRespuesta(
        exito=("Bienvenido",), fallo=("Credenciales incorrectas",), bloqueo=(), ruta_login="/login"
    )
    ubicacion = _ruta_de_ubicacion("/login", "?error=1")
    respuesta = Respuesta(
        codigo=302, ubicacion=ubicacion, cuerpo="", duracion_ms=1, cookies=(), error=None
    )

    observado, _ = clasificar(respuesta, reglas)

    assert observado is Observado.RECHAZADA


def test_una_redireccion_que_sale_del_formulario_sigue_siendo_aceptada() -> None:
    reglas = ReglasRespuesta(
        exito=("Bienvenido",), fallo=("Credenciales incorrectas",), bloqueo=(), ruta_login="/login"
    )
    respuesta = Respuesta(
        codigo=302,
        ubicacion=_ruta_de_ubicacion("/login", "/inicio?bienvenida=1"),
        cuerpo="",
        duracion_ms=1,
        cookies=(),
        error=None,
    )

    observado, _ = clasificar(respuesta, reglas)

    assert observado is Observado.ACEPTADA
