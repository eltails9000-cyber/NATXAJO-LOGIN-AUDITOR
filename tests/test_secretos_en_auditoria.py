"""Secretos fuera de la auditoría: rutas con tokens, autorización y motivos escritos por el operador.

Cada prueba usa un marcador sintético único y comprueba que no aparece en nada que la plataforma
escribe: archivos del proyecto, filas de la base, registros de logging, informes y el resultado
devuelto. Antes de la comprobación negativa, cada prueba verifica que el marcador sí llegó a usarse,
porque una ausencia sin ese control podría ser un falso negativo.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from natxajo_auditor.core.events import build_event
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.cliente import TIPO_JSON
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    LIMITES_PRUEBA,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)
from tests.test_filtraciones import _filtraciones, _todo_el_contenido

AUTORIZACION = "Laboratorio local: propietario de prueba"


@pytest.fixture
def plataforma(context: RuntimeContext, monkeypatch: pytest.MonkeyPatch) -> Iterator[Kernel]:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


def _token(kernel: Kernel) -> str:
    sesion = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(sesion, ADMIN_PASSWORD)
    return sesion


# ----- La ruta no llega a la auditoría ---------------------------------------------------------


def test_la_ruta_del_descubrimiento_no_llega_a_ningun_registro(
    plataforma: Kernel, caplog: pytest.LogCaptureFixture
) -> None:
    marcador = "RUTA-DESCUBRIMIENTO-9d2b7e4f-SINTETICA"
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION
        )
        resultado = plataforma.pruebas.descubrir_formulario(
            token, f"{lab.origen}/recuperar/{marcador}", confirmed=True
        )

    # Control: la ruta sí se usó en la petición, así que su ausencia en los registros significa algo.
    assert marcador in str(resultado["url"])
    eventos = plataforma.audit.events_of_type("pruebas.formulario_descubierto")
    assert len(eventos) == 1
    assert set(eventos[0]["payload"]) == {"origen", "codigo", "formularios", "desafios", "error"}

    contenido = _todo_el_contenido(plataforma, caplog.text)
    assert _filtraciones(contenido, [marcador]) == []


def test_la_ruta_de_una_peticion_interactiva_no_llega_a_ningun_registro(
    plataforma: Kernel, caplog: pytest.LogCaptureFixture
) -> None:
    marcador = "RUTA-INTERACTIVA-4a8c1d2e-SINTETICA"
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION
        )
        sesion = plataforma.pruebas.interactiva(
            token,
            objetivo=lab.origen,
            ruta=f"/eco/{marcador}",
            tipo_cuerpo=TIPO_JSON,
            campos=[{"nombre": "usuario", "valor": "dato-visible", "sensible": False}],
            intentos=1,
            intervalo_s=0.5,
            tiempo_s=5.0,
            confirmed=True,
        )
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.enviar()

    # Control: la sesión sí envió la petición, y el evento de envío existe.
    assert plataforma.audit.events_of_type("pruebas.interactiva_enviada")
    contenido = _todo_el_contenido(plataforma, caplog.text)
    assert _filtraciones(contenido, [marcador]) == []


# ----- La autorización y los motivos con forma de secreto se rechazan --------------------------


@pytest.mark.parametrize(
    "plantilla",
    [
        "token={}",
        "Acceso concedido en https://laboratorio.test/?sid={}",
        "Bearer {}",
        "password: {}",
    ],
)
def test_una_autorizacion_con_forma_de_secreto_no_se_registra(
    plataforma: Kernel, caplog: pytest.LogCaptureFixture, plantilla: str
) -> None:
    marcador = "AUTORIZACION-SECRETA-5e9f0a7b"
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        with pytest.raises(ValidationError) as error:
            plataforma.pruebas.registrar_objetivo(
                token,
                lab.origen,
                confirmed=True,
                autorizacion=plantilla.format(marcador),
            )
        assert marcador not in str(error.value)
        # Nada quedó registrado: el objetivo no se puede descubrir aunque el operador lo intente.
        with pytest.raises(AuthorizationError, match="no está registrado"):
            plataforma.pruebas.descubrir_formulario(token, f"{lab.origen}/login", confirmed=True)
        assert lab.peticiones == 0

    contenido = _todo_el_contenido(plataforma, caplog.text)
    assert _filtraciones(contenido, [marcador]) == []


def test_la_autorizacion_legitima_se_registra_y_queda_en_la_auditoria(
    plataforma: Kernel,
) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION
        )
    (evento,) = plataforma.audit.events_of_type("pruebas.objetivo_registrado")
    assert evento["payload"]["autorizacion"] == AUTORIZACION


# ----- El guardián de eventos, probado directamente --------------------------------------------


@pytest.mark.parametrize(
    "valor",
    [
        "token=ABC123xyz",
        "https://laboratorio.test/inicio?clave=1",
        "Authorization: Bearer abc.def",
        "password: marcador",
        "API_KEY = k1",
        "Contraseña: marcador",
    ],
)
def test_el_guardian_de_eventos_rechaza_valores_con_forma_de_secreto(valor: str) -> None:
    with pytest.raises(ValidationError) as error:
        build_event(
            "pruebas.objetivo_registrado",
            {"origen": "http://127.0.0.1:8080", "autorizacion": valor},
            event_id="evento-1",
            occurred_at=datetime.now(UTC),
        )
    assert valor not in str(error.value), "el mensaje de error no repite el valor"


def test_el_guardian_de_eventos_rechaza_un_secreto_dentro_de_una_lista() -> None:
    with pytest.raises(ValidationError, match="parece sensible"):
        build_event(
            "pruebas.formulario_descubierto",
            {
                "origen": "http://127.0.0.1:8080",
                "codigo": 200,
                "formularios": 0,
                "desafios": ["reCAPTCHA", "token=ABC123xyz"],
            },
            event_id="evento-2",
            occurred_at=datetime.now(UTC),
        )


@pytest.mark.parametrize(
    "valor",
    [
        "Laboratorio local: propietario de prueba",
        "Laboratorio local, propietario: equipo de QA",
        "Autorizado por el propietario el 12/12/2026",
        "http://127.0.0.1:8080",
        "/login",
        "sesion-1",
    ],
)
def test_el_guardian_de_eventos_acepta_los_textos_legitimos(valor: str) -> None:
    evento = build_event(
        "pruebas.objetivo_registrado",
        {"origen": "http://127.0.0.1:8080", "autorizacion": valor},
        event_id="evento-3",
        occurred_at=datetime.now(UTC),
    )
    assert evento.payload["autorizacion"] == valor
