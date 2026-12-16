"""Autorización de objetivos desde la GUI: declaración, verificación, revocación y vista.

Las pruebas llaman a GuiApp.handle con ClienteGui, sin navegador ni sockets. Cada acción pasa por el
mismo servicio que la CLI, así que los permisos, la confirmación y la reautenticación son los existentes.

Ningún host público se contacta: el destino público se resuelve con un resolutor de prueba y su
verificación DNS usa un TXT inyectado. La verificación HTTP usa el laboratorio HTTPS local.
"""

from __future__ import annotations

import ssl
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.gui_cliente import PORT, ClienteGui, Respuesta
from tests.laboratorio_http import (
    Escenario,
    LaboratorioHttp,
    OpensslNoDisponible,
    generar_certificado,
)

AUTORIZACION = "Laboratorio local: propietario de prueba"
REFERENCIA = "Ticket LAB-1234"
MOTIVO = "Laboratorio aprobado por el responsable de seguridad"
REVOCACION = "Revocada por el responsable durante la prueba"
CLAVE_OPERADOR = "contraseña-de-operador-9"
ORIGEN_PUBLICO = "https://app.ejemplo.test"
# El origen canónico lleva el puerto explícito; así se devuelve en la vista y en las respuestas.
ORIGEN_CANONICO = "https://app.ejemplo.test:443"
RUTA_LAB = "/.well-known/natxajo-verificacion.txt"


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


@pytest.fixture
def app(plataforma: Kernel) -> Iterator[GuiApp]:
    gui = GuiApp(plataforma, PORT)
    yield gui
    gui.cerrar()


@pytest.fixture(scope="module")
def certificado(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    try:
        return generar_certificado(tmp_path_factory.mktemp("tls-gui-autorizacion"))
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


def _entrar(app: GuiApp, usuario: str, contrasena: str) -> ClienteGui:
    cliente = ClienteGui(app)
    respuesta = cliente.entrar(usuario, contrasena)
    assert respuesta.estado == 200, respuesta.cuerpo
    return cliente


@pytest.fixture
def admin(app: GuiApp) -> ClienteGui:
    cliente = _entrar(app, ADMIN_USER, ADMIN_PASSWORD)
    respuesta = cliente.pedir(
        "POST", "/api/sesion/reautenticar", datos={"contrasena": ADMIN_PASSWORD}
    )
    assert respuesta.estado == 200, respuesta.cuerpo
    return cliente


def _fijo(*direcciones: str) -> Callable[[str, int], frozenset[str]]:
    conjunto = frozenset(direcciones)
    return lambda host, puerto: conjunto


def _prohibido(*args: object, **kwargs: object) -> None:
    raise AssertionError("la verificación DNS no debe contactar el objetivo")


def _registrar(
    cliente: ClienteGui, origen: str, *, declaracion: bool = True, confirmado: bool = True
) -> Respuesta:
    datos: dict[str, object] = {
        "origen": origen,
        "autorizacion": AUTORIZACION,
        "confirmado": confirmado,
    }
    if declaracion:
        datos.update({"referencia": REFERENCIA, "motivo": MOTIVO})
    return cliente.pedir("POST", "/api/acciones/pruebas/objetivo", datos=datos)


def _declarar(cliente: ClienteGui, origen: str, *, confirmado: bool = True) -> Respuesta:
    return cliente.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/declarar",
        datos={
            "origen": origen,
            "referencia": REFERENCIA,
            "motivo": MOTIVO,
            "confirmado": confirmado,
        },
    )


def _autorizaciones(cliente: ClienteGui) -> dict[str, dict[str, object]]:
    respuesta = cliente.pedir("GET", "/api/pruebas")
    assert respuesta.estado == 200, respuesta.cuerpo
    filas = respuesta.datos["autorizaciones"]
    return {str(fila["origen"]): fila for fila in filas}


# ----- Registro con URL y declaración -----------------------------------------------------------


def test_la_gui_registra_un_destino_publico_con_su_declaracion(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    respuesta = _registrar(admin, ORIGEN_PUBLICO)
    assert respuesta.estado == 200, respuesta.cuerpo
    assert respuesta.datos["autorizacion_declarada"] is True


def test_la_gui_rechaza_un_destino_publico_sin_declaracion(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    respuesta = _registrar(admin, ORIGEN_PUBLICO, declaracion=False)
    assert respuesta.estado == 422, respuesta.cuerpo
    assert respuesta.codigo == "validacion"
    assert "Declare la autorización" in respuesta.mensaje


def test_la_gui_separa_la_ruta_de_una_url_completa(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    respuesta = _registrar(admin, "https://127.0.0.1:8443/login", declaracion=False)
    assert respuesta.estado == 200, respuesta.cuerpo
    assert respuesta.datos["origen"] == "https://127.0.0.1:8443"
    assert respuesta.datos["ruta"] == "/login"


def test_la_gui_rechaza_un_campo_no_previsto_en_la_declaracion(
    app: GuiApp, admin: ClienteGui
) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/declarar",
        datos={
            "origen": ORIGEN_PUBLICO,
            "referencia": REFERENCIA,
            "motivo": MOTIVO,
            "dias_vigencia": 90,
            "confirmado": True,
        },
    )
    assert respuesta.estado == 422, respuesta.cuerpo
    assert respuesta.codigo == "validacion"
    assert "dias_vigencia" in respuesta.mensaje


def test_la_gui_exige_confirmacion_para_declarar(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    assert _registrar(admin, ORIGEN_PUBLICO, declaracion=False).estado == 200
    respuesta = _declarar(admin, ORIGEN_PUBLICO, confirmado=False)
    assert respuesta.estado == 403, respuesta.cuerpo
    assert "confirmación" in respuesta.mensaje


def test_un_operador_no_declara_ni_revoca_desde_la_gui(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    assert _registrar(admin, ORIGEN_PUBLICO).estado == 200
    plataforma.security.create_account("operador-prueba", CLAVE_OPERADOR, ["operador"])
    operador = _entrar(app, "operador-prueba", CLAVE_OPERADOR)
    respuesta = operador.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/revocar",
        datos={"origen": ORIGEN_PUBLICO, "motivo": REVOCACION, "confirmado": True},
    )
    assert respuesta.estado == 403, respuesta.cuerpo


# ----- Verificación y vista ----------------------------------------------------------------------


def test_el_flujo_dns_se_completa_desde_la_gui_sin_contactar_el_objetivo(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    assert _registrar(admin, ORIGEN_PUBLICO).estado == 200
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)

    inicio = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/verificacion/iniciar",
        datos={"origen": ORIGEN_PUBLICO, "metodo": "dns_txt", "confirmado": True},
    )
    assert inicio.estado == 200, inicio.cuerpo
    instrucciones = inicio.datos["instrucciones"]
    assert instrucciones["nombre"] == "_natxajo-verificacion.app.ejemplo.test"
    monkeypatch.setattr(
        plataforma.pruebas, "_consultar_txt", lambda nombre: [instrucciones["valor"]]
    )

    completar = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/verificacion/completar",
        datos={
            "origen": ORIGEN_PUBLICO,
            "desafio": inicio.datos["desafio_id"],
            "confirmado": True,
        },
    )
    assert completar.estado == 200, completar.cuerpo
    assert completar.datos["direcciones"] == ["8.8.8.8"]

    fila = _autorizaciones(admin)[ORIGEN_CANONICO]
    assert fila["estado"] == "vigente"
    verificacion = fila["verificacion"]
    assert isinstance(verificacion, dict)
    assert verificacion["metodo"] == "dns_txt"


def test_la_vista_separa_declaracion_y_verificacion_y_muestra_la_revocacion(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    assert _registrar(admin, ORIGEN_PUBLICO).estado == 200
    fila = _autorizaciones(admin)[ORIGEN_CANONICO]
    assert fila["estado"] == "sin_verificacion"
    assert fila["verificacion"] is None

    revocar = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/revocar",
        datos={"origen": ORIGEN_PUBLICO, "motivo": REVOCACION, "confirmado": True},
    )
    assert revocar.estado == 200, revocar.cuerpo
    assert _autorizaciones(admin)[ORIGEN_CANONICO]["estado"] == "revocada"


def test_un_metodo_de_verificacion_desconocido_se_rechaza(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    assert _registrar(admin, ORIGEN_PUBLICO).estado == 200
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo/verificacion/iniciar",
        datos={"origen": ORIGEN_PUBLICO, "metodo": "ftp", "confirmado": True},
    )
    assert respuesta.estado == 422, respuesta.cuerpo


def test_la_gui_no_contacta_por_http_sin_contacto_confirmado(
    app: GuiApp,
    admin: ClienteGui,
    plataforma: Kernel,
    monkeypatch: pytest.MonkeyPatch,
    certificado: tuple[Path, Path],
) -> None:
    contexto = ssl.create_default_context(cafile=str(certificado[0]))
    monkeypatch.setattr(plataforma.pruebas, "_contexto_tls", contexto)
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        assert _registrar(admin, lab.origen, declaracion=True).estado == 200
        inicio = admin.pedir(
            "POST",
            "/api/acciones/pruebas/objetivo/verificacion/iniciar",
            datos={"origen": lab.origen, "metodo": "http_token", "confirmado": True},
        )
        assert inicio.estado == 200, inicio.cuerpo
        assert inicio.datos["instrucciones"]["url"] == lab.origen + RUTA_LAB
        lab.escenario.verificacion = inicio.datos["instrucciones"]["cuerpo"]

        sin_contacto = admin.pedir(
            "POST",
            "/api/acciones/pruebas/objetivo/verificacion/completar",
            datos={"origen": lab.origen, "desafio": inicio.datos["desafio_id"], "confirmado": True},
        )
        assert sin_contacto.estado == 422, sin_contacto.cuerpo
        assert "confirme el contacto" in sin_contacto.mensaje
        assert lab.peticiones == 0


def test_el_alta_acepta_los_campos_de_declaracion_vacios_que_envia_la_interfaz(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    # La vista de objetivos envía siempre los cuatro campos de declaración, aunque estén vacíos.
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo",
        datos={
            "origen": "http://127.0.0.1:9",
            "autorizacion": AUTORIZACION,
            "referencia": "",
            "motivo": "",
            "dias": "",
            "evidencia": "",
            "confirmado": True,
        },
    )
    assert respuesta.estado == 200, respuesta.cuerpo
    assert respuesta.datos["autorizacion_declarada"] is False
