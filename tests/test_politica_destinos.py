"""Política de destinos: direcciones admitidas, excepciones autorizadas y comprobación en cada ejecución.

El motor solo debe contactar laboratorios. Un destino público se rechaza por defecto; una excepción
requiere autorización explícita, queda registrada y no relaja las direcciones no admitidas. Una
resolución DNS posterior no puede saltarse la política aunque comparta una dirección con la fijada.
"""

from __future__ import annotations

import io
import socket
import sqlite3
from collections.abc import Callable

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.cliente import CambioDnsError
from natxajo_auditor.pruebas.politica import (
    ClaseDireccion,
    PoliticaDestinoError,
    clasificar,
    evaluar,
)
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import LaboratorioHttp

CLAVE_OPERADOR = "contraseña-de-operador-2"
MOTIVO = "Laboratorio aprobado por el responsable de seguridad"
ORIGEN_PUBLICO = "https://app.ejemplo.test"


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _fijo(*direcciones: str) -> Callable[[str, int], frozenset[str]]:
    conjunto = frozenset(direcciones)
    return lambda host, puerto: conjunto


# ----- Clasificación ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("direccion", "clase"),
    [
        ("127.0.0.1", ClaseDireccion.BUCLE_LOCAL),
        ("::1", ClaseDireccion.BUCLE_LOCAL),
        ("::ffff:127.0.0.1", ClaseDireccion.BUCLE_LOCAL),
        ("10.1.2.3", ClaseDireccion.PRIVADA),
        ("172.16.0.5", ClaseDireccion.PRIVADA),
        ("192.168.1.1", ClaseDireccion.PRIVADA),
        ("fd00::1", ClaseDireccion.PRIVADA),
        ("8.8.8.8", ClaseDireccion.PUBLICA),
        ("2001:4860:4860::8888", ClaseDireccion.PUBLICA),
        ("::ffff:8.8.8.8", ClaseDireccion.PUBLICA),
        # Espacio compartido (CGNAT): no es privado, así que se trata como público.
        ("100.64.0.1", ClaseDireccion.PUBLICA),
        ("0.0.0.0", ClaseDireccion.NO_ADMITIDA),
        ("::", ClaseDireccion.NO_ADMITIDA),
        ("224.0.0.1", ClaseDireccion.NO_ADMITIDA),
        ("169.254.1.1", ClaseDireccion.NO_ADMITIDA),
        ("fe80::1", ClaseDireccion.NO_ADMITIDA),
        ("255.255.255.255", ClaseDireccion.NO_ADMITIDA),
        ("no-es-una-direccion", ClaseDireccion.NO_ADMITIDA),
        ("", ClaseDireccion.NO_ADMITIDA),
    ],
)
def test_cada_direccion_recibe_su_clase(direccion: str, clase: ClaseDireccion) -> None:
    assert clasificar(direccion) is clase


def test_los_destinos_de_laboratorio_se_aceptan_sin_excepcion() -> None:
    evaluar({"127.0.0.1", "10.0.0.7"}, excepcion_publica=False)


def test_un_destino_publico_se_rechaza_sin_excepcion_y_nombra_la_direccion() -> None:
    with pytest.raises(PoliticaDestinoError, match="8.8.8.8"):
        evaluar({"8.8.8.8"}, excepcion_publica=False)


def test_una_mezcla_de_laboratorio_y_publica_se_rechaza_sin_excepcion() -> None:
    with pytest.raises(PoliticaDestinoError, match="destino público"):
        evaluar({"127.0.0.1", "8.8.8.8"}, excepcion_publica=False)


def test_una_excepcion_admite_las_direcciones_publicas() -> None:
    evaluar({"8.8.8.8", "127.0.0.1"}, excepcion_publica=True)


@pytest.mark.parametrize("direccion", ["0.0.0.0", "224.0.0.1", "169.254.1.1"])
def test_una_excepcion_nunca_admite_direcciones_no_admitidas(direccion: str) -> None:
    with pytest.raises(PoliticaDestinoError, match="no admitida"):
        evaluar({direccion, "8.8.8.8"}, excepcion_publica=True)


def test_un_nombre_sin_direcciones_se_rechaza() -> None:
    with pytest.raises(PoliticaDestinoError, match="no resuelve"):
        evaluar(set(), excepcion_publica=True)


def test_la_politica_es_un_error_de_validacion() -> None:
    assert issubclass(PoliticaDestinoError, ValidationError)


# ----- Registro de objetivos -------------------------------------------------------------------


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def test_un_destino_publico_no_se_registra_sin_excepcion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)

    with pytest.raises(PoliticaDestinoError, match="destino público"):
        plataforma.pruebas.registrar_objetivo(
            token,
            ORIGEN_PUBLICO,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )

    assert plataforma.pruebas.objetivos(token) == []


def test_un_destino_publico_se_registra_con_excepcion_y_queda_auditado(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)

    registro = plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
        excepcion_publica=MOTIVO,
    )

    assert registro["excepcion_publica"] is True
    eventos = plataforma.audit.events_of_type("pruebas.excepcion_publica_autorizada")
    assert eventos[0]["payload"] == {"origen": "https://app.ejemplo.test:443", "motivo": MOTIVO}
    assert eventos[0]["actor"] == ADMIN_USER


def test_un_motivo_corto_no_registra_nada(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)

    with pytest.raises(ValidationError, match="entre 10 y 300"):
        plataforma.pruebas.registrar_objetivo(
            token,
            ORIGEN_PUBLICO,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
            excepcion_publica="corto",
        )
    assert plataforma.pruebas.objetivos(token) == []


def test_un_nombre_que_no_resuelve_se_registra_y_la_ejecucion_lo_rechaza(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def sin_resolucion(host: str, puerto: int) -> frozenset[str]:
        raise socket.gaierror("sin resolución")

    monkeypatch.setattr(plataforma.pruebas, "_resolver", sin_resolucion)
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
    )

    with pytest.raises(ValidationError, match="no se puede resolver"):
        plataforma.pruebas.ejecutar_suite(
            token,
            suite="validation",
            objetivo=ORIGEN_PUBLICO,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
    assert plataforma.pruebas.historial(token) == []


# ----- Excepciones para objetivos ya registrados -------------------------------------------------


def test_una_excepcion_se_autoriza_una_sola_vez_y_solo_para_un_objetivo_registrado(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)

    with pytest.raises(ValidationError, match="no está registrado"):
        plataforma.pruebas.autorizar_excepcion_publica(
            token, ORIGEN_PUBLICO, MOTIVO, confirmed=True
        )

    plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
    )
    autorizada = plataforma.pruebas.autorizar_excepcion_publica(
        token, ORIGEN_PUBLICO, MOTIVO, confirmed=True
    )
    assert autorizada["motivo"] == MOTIVO
    with pytest.raises(ValidationError, match="ya tiene una excepción"):
        plataforma.pruebas.autorizar_excepcion_publica(
            token, ORIGEN_PUBLICO, MOTIVO, confirmed=True
        )


def test_autorizar_una_excepcion_exige_confirmacion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
    )

    with pytest.raises(AuthorizationError, match="confirmación"):
        plataforma.pruebas.autorizar_excepcion_publica(
            token, ORIGEN_PUBLICO, MOTIVO, confirmed=False
        )


def test_un_operador_no_autoriza_excepciones(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    plataforma.security.accounts.create("operador-prueba", CLAVE_OPERADOR, roles=["operador"])
    token_admin = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token_admin,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
    )
    token = plataforma.security.login("operador-prueba", CLAVE_OPERADOR)
    plataforma.security.reauthenticate(token, CLAVE_OPERADOR)

    with pytest.raises(AuthorizationError):
        plataforma.pruebas.autorizar_excepcion_publica(
            token, ORIGEN_PUBLICO, MOTIVO, confirmed=True
        )


def test_las_excepciones_no_se_modifican_ni_se_borran(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
        excepcion_publica=MOTIVO,
    )
    base = plataforma.services.fetch(DATABASE)

    with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
        conexion.execute("UPDATE http_public_exceptions SET reason = 'otro motivo de prueba'")
    with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
        conexion.execute("DELETE FROM http_public_exceptions")


# ----- Comprobación durante la ejecución --------------------------------------------------------


def test_un_destino_publico_sin_excepcion_no_empieza_la_ejecucion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        # El nombre cambia a una dirección pública antes de empezar la ejecución.
        monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
        with pytest.raises(PoliticaDestinoError, match="destino público"):
            plataforma.pruebas.ejecutar_suite(
                token,
                suite="validation",
                objetivo=lab.origen,
                formulario_id="login",
                cuentas=["a"],
                confirmed=True,
            )
        assert plataforma.pruebas.historial(token) == []


def test_una_resolucion_posterior_que_anade_una_direccion_publica_detiene_la_ejecucion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:

        def resolver(host: str, puerto: int) -> frozenset[str]:
            # Tras la primera petición completa del laboratorio, el nombre sigue incluyendo la dirección
            # fijada, pero también una pública que la política no admite.
            if lab.peticiones < 2:
                return frozenset({"127.0.0.1"})
            return frozenset({"127.0.0.1", "8.8.8.8"})

        monkeypatch.setattr(plataforma.pruebas, "_resolver", resolver)
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        with pytest.raises(CambioDnsError, match="política de destinos"):
            plataforma.pruebas.ejecutar_suite(
                token,
                suite="validation",
                objetivo=lab.origen,
                formulario_id="login",
                cuentas=["a"],
                confirmed=True,
            )

    ejecucion = plataforma.pruebas.inspeccionar(token, plataforma.pruebas.historial(token)[0]["id"])
    assert ejecucion["estado"] == "cancelada"
    assert ejecucion["motivo_cierre"] == "cambio_dns"
    estados = [r["resultado"] for r in ejecucion["resultados"]]
    assert estados[0] == "PASS"
    assert estados[1:] == ["SKIPPED"] * (len(estados) - 1)


def test_con_excepcion_autorizada_la_ejecucion_se_completa(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:
        monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1", "8.8.8.8"))
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
            excepcion_publica=MOTIVO,
        )
        ejecucion = plataforma.pruebas.ejecutar_suite(
            token,
            suite="validation",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )

    assert ejecucion["estado"] == "completada"
    assert {r["resultado"] for r in ejecucion["resultados"]} == {"PASS"}


# ----- Interfaz de línea de comandos -----------------------------------------------------------


def _cli(kernel: Kernel, *argv: str) -> tuple[int, str, str]:
    salida = io.StringIO()
    errores = io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        [*argv, "--usuario", ADMIN_USER],
        salida=salida,
        errores=errores,
        entrada=io.StringIO(""),
        leer_contrasena=lambda _pregunta: ADMIN_PASSWORD,
    )
    return codigo, salida.getvalue(), errores.getvalue()


def test_la_cli_rechaza_un_destino_publico_y_explica_la_excepcion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))

    codigo, _, errores = _cli(
        plataforma,
        "targets",
        "add",
        ORIGEN_PUBLICO,
        "--confirmar",
        "--autorizacion",
        "Laboratorio local: propietario de prueba",
    )

    assert codigo == 2
    assert "destino público" in errores
    assert "excepción" in errores


def test_la_cli_registra_con_excepcion_y_la_autoriza_despues(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))

    codigo, salida, _ = _cli(
        plataforma,
        "targets",
        "add",
        ORIGEN_PUBLICO,
        "--confirmar",
        "--autorizacion",
        "Laboratorio local: propietario de prueba",
        "--excepcion-publica",
        MOTIVO,
    )
    assert codigo == 0
    assert "excepción autorizada" in salida

    # Un objetivo público sin excepción sigue rechazado aunque otro ya tenga la suya.
    codigo, _, _ = _cli(
        plataforma,
        "targets",
        "add",
        "https://otro.ejemplo.test",
        "--confirmar",
        "--autorizacion",
        "Laboratorio local: propietario de prueba",
    )
    assert codigo == 2


def test_allow_public_exige_motivo_y_confirmacion(plataforma: Kernel) -> None:
    codigo, _, errores = _cli(plataforma, "targets", "allow-public", ORIGEN_PUBLICO, "--confirmar")
    assert codigo == 2
    assert "--motivo" in errores

    codigo, _, errores = _cli(
        plataforma, "targets", "allow-public", ORIGEN_PUBLICO, "--motivo", MOTIVO
    )
    assert codigo == 2
    assert "--confirmar" in errores
