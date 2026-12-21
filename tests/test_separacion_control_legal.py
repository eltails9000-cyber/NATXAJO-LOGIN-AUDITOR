"""Separación entre control técnico y autorización legal: pruebas negativas.

Demostrar que se controla un nombre (verificación) no es permiso para probar una aplicación. El permiso lo da
solo una declaración vigente, y una verificación cuenta únicamente si pertenece a esa misma declaración. Estas
pruebas intentan, de todas las formas que el código permite, que una verificación habilite por sí sola un
contacto con un destino público, y comprueban que las tres interfaces lo digan con las mismas palabras.

Ninguna prueba contacta un host público: ClienteHttp se sustituye por una función que falla, y la verificación
DNS usa un resolutor inyectado.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import cliente, servicio
from natxajo_auditor.pruebas.autorizaciones import Declaracion, Verificacion, evaluar_estado
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from natxajo_auditor.pruebas.verificacion import METODO_DNS
from tests.test_politica_destinos import ORIGEN_PUBLICO, _admin, _fijo
from tests.test_verificacion_autorizaciones import (
    AUTORIZACION,
    REVOCACION,
    _eventos,
    _objetivo_publico_declarado,
    _verificar_dns,
)

RAIZ = Path(__file__).resolve().parent.parent
ORIGEN_SIN_DECLARAR = "https://laboratorio.ejemplo.test"
FRASE_DE_ALCANCE = "no el permiso para auditarlo"

AHORA = to_iso(datetime(2026, 6, 1, 12, tzinfo=UTC))
ANTES = to_iso(datetime(2026, 5, 1, 12, tzinfo=UTC))
MAS_TARDE = to_iso(datetime(2026, 7, 1, 12, tzinfo=UTC))


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def _declaracion(expira_en: str = MAS_TARDE) -> Declaracion:
    return Declaracion(
        id="declaracion-1",
        origen=ORIGEN_PUBLICO,
        referencia="REF-PRUEBA-1",
        motivo="Auditoría autorizada por escrito",
        declarada_por="admin",
        declarada_en=ANTES,
        expira_en=expira_en,
        evidencia_sha256=None,
    )


def _prohibido_conectar(*args: object, **kwargs: object) -> None:
    # Bloquea la primitiva de red del cliente. Construir el cliente o resolver el nombre no es contacto: el
    # cliente se crea y resuelve antes de comprobar la autorización, así que ahí no se puede bloquear.
    raise AssertionError("se intentó abrir una conexión al destino público")


def _verificacion() -> Verificacion:
    return Verificacion(
        id="verificacion-1",
        metodo=METODO_DNS,
        direcciones=frozenset({"8.8.8.8"}),
        verificada_por="admin",
        verificada_en=ANTES,
    )


# ----- Estado puro: una verificación nunca concede direcciones por sí sola -----------------------


def test_sin_declaracion_una_verificacion_no_concede_direcciones() -> None:
    estado = evaluar_estado(None, False, _verificacion(), AHORA)
    assert estado.estado == "sin_declaracion"
    assert estado.direcciones == frozenset()


def test_declarada_sin_verificacion_no_concede_direcciones() -> None:
    estado = evaluar_estado(_declaracion(), False, None, AHORA)
    assert estado.estado == "sin_verificacion"
    assert estado.direcciones == frozenset()


def test_una_verificacion_de_declaracion_revocada_no_concede_direcciones() -> None:
    estado = evaluar_estado(_declaracion(), True, _verificacion(), AHORA)
    assert estado.estado == "revocada"
    assert estado.direcciones == frozenset()


def test_una_verificacion_de_declaracion_caducada_no_concede_direcciones() -> None:
    estado = evaluar_estado(_declaracion(expira_en=AHORA), False, _verificacion(), AHORA)
    assert estado.estado == "caducada"
    assert estado.direcciones == frozenset()


def test_solo_declaracion_vigente_con_su_verificacion_concede_direcciones() -> None:
    # Control positivo: sin esto, las pruebas anteriores podrían pasar por un estado que nunca concede nada.
    estado = evaluar_estado(_declaracion(), False, _verificacion(), AHORA)
    assert estado.estado == "vigente"
    assert estado.direcciones == frozenset({"8.8.8.8"})


# ----- Servicio: la verificación no crea ni sustituye la declaración ------------------------------


def test_iniciar_una_verificacion_sin_declaracion_se_rechaza_y_no_deja_rastro(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Un nombre registrado que resuelve a loopback no exige declaración para registrarse, pero una
    # verificación técnica siempre va ligada a una declaración.
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_SIN_DECLARAR, confirmed=True, autorizacion=AUTORIZACION
    )

    with pytest.raises(ValidationError, match="no se puede verificar"):
        plataforma.pruebas.iniciar_verificacion(
            token, ORIGEN_SIN_DECLARAR, METODO_DNS, confirmed=True
        )

    assert plataforma.pruebas.estado_autorizacion(token, ORIGEN_SIN_DECLARAR)["estado"] == (
        "sin_declaracion"
    )
    assert _eventos(plataforma, "pruebas.verificacion_iniciada") == []
    assert _eventos(plataforma, "pruebas.autorizacion_verificada") == []
    assert _eventos(plataforma, "pruebas.autorizacion_declarada") == []


def test_una_verificacion_completada_no_habilita_la_ejecucion_tras_revocar(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    cliente_real = servicio.ClienteHttp
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    # La verificación DNS sustituye ClienteHttp para su propia comprobación. Se restaura el cliente real
    # antes de ejecutar, para que la ejecución sea la de producción.
    _verificar_dns(plataforma, monkeypatch, token)
    monkeypatch.setattr(servicio, "ClienteHttp", cliente_real)
    assert plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)["estado"] == "vigente"

    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)

    # La verificación sigue en la base de datos, pero ya no concede nada: la ejecución se rechaza antes de
    # abrir ninguna conexión al destino público.
    monkeypatch.setattr(cliente.socket, "create_connection", _prohibido_conectar)
    with pytest.raises(PoliticaDestinoError, match="revocad"):
        plataforma.pruebas.ejecutar_suite(
            token,
            suite="validation",
            objetivo=ORIGEN_PUBLICO,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
    assert plataforma.pruebas.historial(token) == []


# ----- Consistencia de la redacción en las tres interfaces ---------------------------------------


@pytest.mark.parametrize(
    "ruta",
    [
        "src/natxajo_auditor/interfaces/cli/comandos.py",
        "src/natxajo_auditor/interfaces/terminal/pruebas.py",
        "src/natxajo_auditor/interfaces/gui/static/pages.js",
    ],
)
def test_cada_interfaz_aclara_que_el_control_tecnico_no_es_permiso(ruta: str) -> None:
    # Las cadenas largas van partidas en literales contiguos: se unen antes de buscar la frase.
    texto = re.sub(r'"\s*\n\s*f?"', "", (RAIZ / ruta).read_text(encoding="utf-8"))
    assert FRASE_DE_ALCANCE in texto, ruta


def test_la_gui_no_presenta_la_verificacion_como_autorizacion() -> None:
    texto = (RAIZ / "src/natxajo_auditor/interfaces/gui/static/pages.js").read_text(
        encoding="utf-8"
    )
    assert "Declarada y con control técnico verificado" in texto
    assert "Declarada y verificada técnicamente" not in texto
