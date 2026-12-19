"""Ciclo de vida de las autorizaciones.

- La caducidad de una declaración se registra una sola vez, aunque se intente ejecutar muchas veces.
- Una autorización caducada o revocada no abre ejecuciones nuevas: ni al empezar, ni por una revocación que
  llegue entre la resolución del objetivo y la apertura, ni a mitad de una ejecución.
- La caducidad se anota en la misma transacción que la operación que la observa; la tabla es de solo añadir.

Ninguna de estas pruebas contacta un destino real: los casos que llegarían a contactarlo se rechazan antes.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from tests.conftest import ADMIN_USER
from tests.test_politica_destinos import (
    ORIGEN_PUBLICO,
    _admin,
    _declaracion,
    _fijo,
    _verificar_en_pruebas,
)

AUTORIZACION = "Laboratorio local: propietario de prueba"
REVOCACION = "Revocada por el responsable durante la prueba"
MAS_DE_LA_VIGENCIA = timedelta(days=31)  # la declaración por defecto dura 30 días


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def _declarado_y_verificado(plataforma: Kernel, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion=AUTORIZACION,
        declaracion=_declaracion(),
    )
    _verificar_en_pruebas(plataforma, token, ORIGEN_PUBLICO, {"8.8.8.8"})
    return token


def _avanzar(plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, delta: timedelta) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_clock", lambda: datetime.now(UTC) + delta)


def _ejecutar_publico(plataforma: Kernel, token: str) -> None:
    plataforma.pruebas.ejecutar_suite(
        token,
        suite="validation",
        objetivo=ORIGEN_PUBLICO,
        formulario_id="login",
        cuentas=["a"],
        confirmed=True,
    )


def test_una_caducidad_se_registra_una_sola_vez_aunque_se_intente_varias_veces(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    _avanzar(plataforma, monkeypatch, MAS_DE_LA_VIGENCIA)

    for _ in range(3):
        with pytest.raises(PoliticaDestinoError, match="caducó"):
            _ejecutar_publico(plataforma, token)

    eventos = plataforma.audit.events_of_type("pruebas.autorizacion_caducada")
    assert len(eventos) == 1
    base = plataforma.services.fetch(DATABASE)
    filas = base.fetchall(
        "SELECT authorization_id, observed_by FROM http_authorization_expirations"
    )
    assert len(filas) == 1
    assert eventos[0]["payload"]["autorizacion_id"] == filas[0][0]
    assert eventos[0]["payload"]["origen"] == normalizar_origen(ORIGEN_PUBLICO).texto
    assert eventos[0]["actor"] == ADMIN_USER
    # Ninguna de las tres ejecuciones llegó a abrirse.
    assert plataforma.pruebas.historial(token) == []


def test_una_revocacion_entre_la_resolucion_y_la_apertura_impide_la_ejecucion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    original = plataforma.pruebas._estado_autorizacion_de
    lecturas: list[str] = []

    def revocar_tras_la_primera_lectura(origen: str) -> object:
        lecturas.append(origen)
        estado = original(origen)
        if len(lecturas) == 1:
            # Ocurre entre la resolución del objetivo y la apertura: la primera lectura aún ve la vigencia.
            plataforma.pruebas.revocar_autorizacion(
                token, ORIGEN_PUBLICO, REVOCACION, confirmed=True
            )
        return estado

    monkeypatch.setattr(
        plataforma.pruebas, "_estado_autorizacion_de", revocar_tras_la_primera_lectura
    )
    with pytest.raises(PoliticaDestinoError, match="revocada"):
        _ejecutar_publico(plataforma, token)

    assert len(lecturas) >= 2
    assert plataforma.pruebas.historial(token) == []
    assert plataforma.audit.events_of_type("pruebas.ejecucion_iniciada") == []
    assert plataforma.audit.events_of_type("pruebas.ejecucion_con_destino_publico") == []


def test_una_caducidad_durante_la_ejecucion_detiene_las_peticiones_siguientes(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    politica = plataforma.pruebas._politica_de(normalizar_origen(ORIGEN_PUBLICO), ADMIN_USER)
    politica(frozenset({"8.8.8.8"}))  # con la declaración vigente, la petición pasa

    _avanzar(plataforma, monkeypatch, MAS_DE_LA_VIGENCIA)
    for _ in range(3):
        with pytest.raises(PoliticaDestinoError, match="caducó"):
            politica(frozenset({"8.8.8.8"}))

    assert len(plataforma.audit.events_of_type("pruebas.autorizacion_caducada")) == 1
    assert plataforma.pruebas.historial(token) == []


def test_revocar_una_declaracion_caducada_anota_la_caducidad_antes_que_la_revocacion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    _avanzar(plataforma, monkeypatch, MAS_DE_LA_VIGENCIA)

    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)
    with pytest.raises(ValidationError, match="ya está revocada"):
        plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)

    assert len(plataforma.audit.events_of_type("pruebas.autorizacion_caducada")) == 1
    assert len(plataforma.audit.events_of_type("pruebas.autorizacion_revocada")) == 1


def test_una_revocacion_sin_caducidad_no_anota_caducidad(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)

    with pytest.raises(PoliticaDestinoError, match="revocada"):
        _ejecutar_publico(plataforma, token)

    assert plataforma.audit.events_of_type("pruebas.autorizacion_caducada") == []


def test_la_caducidad_registrada_no_se_modifica_ni_se_borra(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _declarado_y_verificado(plataforma, monkeypatch)
    _avanzar(plataforma, monkeypatch, MAS_DE_LA_VIGENCIA)
    with pytest.raises(PoliticaDestinoError):
        _ejecutar_publico(plataforma, token)

    base = plataforma.services.fetch(DATABASE)
    with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
        conexion.execute("UPDATE http_authorization_expirations SET observed_by = 'otro'")
    with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
        conexion.execute("DELETE FROM http_authorization_expirations")
