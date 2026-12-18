"""Autorización de objetivos públicos: declaración, caducidad, revocación y alcance.

Declarar no es verificar, y verificar no es tener permiso legal: estas pruebas fijan que el sistema trata
los dos registros por separado. Una declaración vigente sin verificación técnica no ejecuta nada contra
direcciones públicas. Una revocación detiene las peticiones siguientes de una ejecución en curso. Ninguna
verificación se extiende a otro origen, ni a otro puerto, aunque resuelva a la misma dirección.

Las direcciones públicas se usan como literales (8.8.8.8) o con un resolutor de prueba. Nunca se contacta
un host público: el laboratorio es un servidor local y el objetivo que se ejecuta resuelve a él.
"""

from __future__ import annotations

import dataclasses
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from natxajo_auditor.configuration import schema
from natxajo_auditor.core.contracts import declaracion_desde_campos
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.kernel.composition import CONFIGURATION, DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.autorizaciones import (
    CADUCIDAD_MAXIMA_DIAS,
    CADUCIDAD_MINIMA_DIAS,
    CADUCIDAD_POR_DEFECTO_DIAS,
    Declaracion,
    Verificacion,
    evaluar_estado,
    validar_caducidad,
    validar_evidencia,
    validar_referencia,
)
from natxajo_auditor.pruebas.cliente import CambioDnsError
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from tests.conftest import ADMIN_USER
from tests.laboratorio_http import LaboratorioHttp
from tests.test_politica_destinos import (
    CLAVE_OPERADOR,
    MOTIVO,
    ORIGEN_PUBLICO,
    REFERENCIA,
    _admin,
    _declaracion,
    _fijo,
    _verificar_en_pruebas,
)

AUTORIZACION = "Laboratorio local: propietario de prueba"
REVOCACION = "Revocada por el responsable durante la prueba"
HUELLA = "a" * 64


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def _ejecutar(plataforma: Kernel, token: str, origen: str) -> dict[str, object]:
    return plataforma.pruebas.ejecutar_suite(
        token,
        suite="validation",
        objetivo=origen,
        formulario_id="login",
        cuentas=["a"],
        confirmed=True,
    )


# ----- Reglas puras ----------------------------------------------------------------------------


@pytest.mark.parametrize("referencia", ["ab", "x" * 121, "ticket\nnuevo"])
def test_una_referencia_fuera_de_limites_no_se_acepta(referencia: str) -> None:
    with pytest.raises(ValidationError, match="referencia"):
        validar_referencia(referencia)


def test_una_referencia_valida_se_devuelve_sin_espacios() -> None:
    assert validar_referencia("  LAB-1234  ") == "LAB-1234"


def test_una_referencia_con_forma_de_secreto_se_rechaza_sin_repetirla() -> None:
    secreto = "token=abc123def456ghi789"
    with pytest.raises(ValidationError, match="credenciales") as error:
        validar_referencia(secreto)
    assert secreto not in str(error.value)


@pytest.mark.parametrize("dias", [0, -1, CADUCIDAD_MAXIMA_DIAS + 1, True, "30"])
def test_una_caducidad_fuera_de_limites_o_no_entera_se_rechaza(dias: object) -> None:
    with pytest.raises(ValidationError):
        validar_caducidad(dias, por_defecto=CADUCIDAD_POR_DEFECTO_DIAS)  # type: ignore[arg-type]


@pytest.mark.parametrize("dias", [CADUCIDAD_MINIMA_DIAS, CADUCIDAD_MAXIMA_DIAS])
def test_los_limites_de_caducidad_son_admitidos(dias: int) -> None:
    assert validar_caducidad(dias, por_defecto=CADUCIDAD_POR_DEFECTO_DIAS) == dias


def test_sin_caducidad_se_usa_la_de_configuracion() -> None:
    assert validar_caducidad(None, por_defecto=7) == 7


@pytest.mark.parametrize("por_defecto", [0, 91, True, "30"])
def test_la_caducidad_por_defecto_tambien_se_valida(por_defecto: object) -> None:
    # La configuración ya lo limita; la función no debe depender de ello para aceptar un valor.
    with pytest.raises(ValidationError):
        validar_caducidad(None, por_defecto=por_defecto)  # type: ignore[arg-type]


def test_los_dias_solo_admiten_digitos_ascii() -> None:
    # str.isdecimal() acepta otros dígitos Unicode que int() también convierte: no deben pasar.
    with pytest.raises(ValidationError):
        declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "٣", "")
    assert declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "7", "").dias == 7


def test_los_limites_de_caducidad_coinciden_con_la_configuracion() -> None:
    assert schema.VALIDITY_DAYS_MIN == CADUCIDAD_MINIMA_DIAS
    assert schema.VALIDITY_DAYS_MAX == CADUCIDAD_MAXIMA_DIAS
    assert schema.defaults()["authorizations"]["validity_days"] == CADUCIDAD_POR_DEFECTO_DIAS


def test_la_evidencia_es_una_huella_sha256() -> None:
    assert validar_evidencia(None) is None
    assert validar_evidencia(HUELLA.upper()) == HUELLA
    with pytest.raises(ValidationError, match="SHA-256"):
        validar_evidencia("no-es-una-huella")


def test_el_estado_distingue_cada_situacion() -> None:
    ahora = to_iso(datetime.now(UTC))
    futuro = to_iso(datetime.now(UTC) + timedelta(days=1))
    pasado = to_iso(datetime.now(UTC) - timedelta(days=1))
    declaracion = Declaracion(
        id="d1",
        origen=ORIGEN_PUBLICO,
        referencia=REFERENCIA,
        motivo=MOTIVO,
        declarada_por=ADMIN_USER,
        declarada_en=ahora,
        expira_en=futuro,
        evidencia_sha256=None,
    )
    verificacion = Verificacion(
        id="v1",
        metodo="dns_txt",
        direcciones=frozenset({"8.8.8.8"}),
        verificada_por=ADMIN_USER,
        verificada_en=ahora,
    )

    assert evaluar_estado(None, False, None, ahora).estado == "sin_declaracion"
    assert evaluar_estado(declaracion, True, verificacion, ahora).estado == "revocada"
    caducada = dataclasses.replace(declaracion, expira_en=pasado)
    assert evaluar_estado(caducada, False, verificacion, ahora).estado == "caducada"
    sin_verificar = evaluar_estado(declaracion, False, None, ahora)
    assert sin_verificar.estado == "sin_verificacion"
    assert sin_verificar.direcciones == frozenset()
    vigente = evaluar_estado(declaracion, False, verificacion, ahora)
    assert vigente.estado == "vigente"
    assert vigente.direcciones == frozenset({"8.8.8.8"})


# ----- Declaración, configuración y caducidad --------------------------------------------------


def test_la_configuracion_fija_la_caducidad_de_las_declaraciones(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.services.fetch(CONFIGURATION).set("authorizations", "validity_days", 7)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )

    declarada = plataforma.pruebas.declarar_autorizacion(
        token, ORIGEN_PUBLICO, _declaracion(), confirmed=True
    )

    inicio = datetime.fromisoformat(str(declarada["declarada_en"]))
    fin = datetime.fromisoformat(str(declarada["expira_en"]))
    assert fin - inicio == timedelta(days=7)


def test_una_caducidad_fuera_de_limites_no_guarda_nada(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )

    with pytest.raises(ValidationError, match="caducidad"):
        plataforma.pruebas.declarar_autorizacion(
            token,
            ORIGEN_PUBLICO,
            _declaracion(dias=CADUCIDAD_MAXIMA_DIAS + 1),
            confirmed=True,
        )
    base = plataforma.services.fetch(DATABASE)
    assert base.fetchall("SELECT COUNT(*) FROM http_authorizations") == [(0,)]


def test_una_declaracion_caducada_detiene_la_ejecucion_contra_destinos_publicos(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:
        monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1", "8.8.8.8"))
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
        )
        _verificar_en_pruebas(plataforma, token, lab.origen, {"127.0.0.1", "8.8.8.8"})
        monkeypatch.setattr(
            plataforma.pruebas, "_clock", lambda: datetime.now(UTC) + timedelta(days=31)
        )

        with pytest.raises(PoliticaDestinoError, match="caducó"):
            _ejecutar(plataforma, token, lab.origen)
        assert plataforma.pruebas.historial(token) == []


# ----- Revocación -----------------------------------------------------------------------------


def test_revocar_detiene_las_siguientes_peticiones_de_una_ejecucion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:
        token = _admin(plataforma)
        revocado: list[bool] = []

        def resolver(host: str, puerto: int) -> frozenset[str]:
            # Tras la primera petición, la autorización se revoca antes de la siguiente.
            if lab.peticiones >= 1 and not revocado:
                revocado.append(True)
                plataforma.pruebas.revocar_autorizacion(
                    token, lab.origen, REVOCACION, confirmed=True
                )
            return frozenset({"127.0.0.1", "8.8.8.8"})

        monkeypatch.setattr(plataforma.pruebas, "_resolver", resolver)
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
        )
        _verificar_en_pruebas(plataforma, token, lab.origen, {"127.0.0.1", "8.8.8.8"})

        with pytest.raises(CambioDnsError, match="revocada"):
            _ejecutar(plataforma, token, lab.origen)

    ejecucion = plataforma.pruebas.inspeccionar(token, plataforma.pruebas.historial(token)[0]["id"])
    assert ejecucion["estado"] == "cancelada"
    assert lab.peticiones == 1


def test_una_declaracion_nueva_necesita_su_propia_verificacion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:
        monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1", "8.8.8.8"))
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
        )
        _verificar_en_pruebas(plataforma, token, lab.origen, {"127.0.0.1", "8.8.8.8"})
        plataforma.pruebas.revocar_autorizacion(token, lab.origen, REVOCACION, confirmed=True)
        assert plataforma.pruebas.estado_autorizacion(token, lab.origen)["estado"] == "revocada"

        nueva = plataforma.pruebas.declarar_autorizacion(
            token, lab.origen, _declaracion(), confirmed=True
        )
        # La verificación anterior existe, pero pertenece a la declaración revocada: no vuelve a valer.
        estado = plataforma.pruebas.estado_autorizacion(token, lab.origen)
        assert estado["autorizacion_id"] == nueva["autorizacion_id"]
        assert estado["estado"] == "sin_verificacion"
        with pytest.raises(PoliticaDestinoError, match="verificación técnica"):
            _ejecutar(plataforma, token, lab.origen)

        _verificar_en_pruebas(plataforma, token, lab.origen, {"127.0.0.1", "8.8.8.8"})
        assert plataforma.pruebas.estado_autorizacion(token, lab.origen)["estado"] == "vigente"


def test_revocar_exige_una_autorizacion_que_revocar_y_no_se_repite(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )

    with pytest.raises(ValidationError, match="no tiene autorización"):
        plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)

    plataforma.pruebas.declarar_autorizacion(token, ORIGEN_PUBLICO, _declaracion(), confirmed=True)
    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)
    with pytest.raises(ValidationError, match="ya está revocada"):
        plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)


def test_revocar_exige_confirmacion(plataforma: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )
    plataforma.pruebas.declarar_autorizacion(token, ORIGEN_PUBLICO, _declaracion(), confirmed=True)

    with pytest.raises(AuthorizationError, match="confirmación"):
        plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=False)


def test_un_operador_no_revoca_autorizaciones(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    plataforma.security.accounts.create("operador-revocacion", CLAVE_OPERADOR, roles=["operador"])
    token_admin = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token_admin, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )
    plataforma.pruebas.declarar_autorizacion(
        token_admin, ORIGEN_PUBLICO, _declaracion(), confirmed=True
    )
    token = plataforma.security.login("operador-revocacion", CLAVE_OPERADOR)
    plataforma.security.reauthenticate(token, CLAVE_OPERADOR)

    with pytest.raises(AuthorizationError):
        plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)


# ----- Alcance: una verificación no se extiende -----------------------------------------------


@pytest.mark.parametrize(
    "otro_origen",
    ["https://otro.ejemplo.test", "https://app.ejemplo.test:8443", "http://app.ejemplo.test"],
)
def test_una_verificacion_no_se_extiende_a_otro_origen_con_la_misma_direccion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, otro_origen: str
) -> None:
    # Todos los nombres resuelven a la misma dirección pública, que sí está verificada para ORIGEN_PUBLICO.
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
    )
    _verificar_en_pruebas(plataforma, token, ORIGEN_PUBLICO, {"8.8.8.8"})
    plataforma.pruebas.registrar_objetivo(
        token, otro_origen, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
    )

    assert (
        plataforma.pruebas.estado_autorizacion(token, otro_origen)["estado"] == "sin_verificacion"
    )
    with pytest.raises(PoliticaDestinoError, match="verificación técnica"):
        _ejecutar(plataforma, token, otro_origen)


# ----- Auditoría e inmutabilidad --------------------------------------------------------------


def test_la_auditoria_registra_declaracion_revocacion_y_uso_del_destino_publico(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LaboratorioHttp() as lab:
        monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1", "8.8.8.8"))
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
        )
        id_verificacion = _verificar_en_pruebas(
            plataforma, token, lab.origen, {"127.0.0.1", "8.8.8.8"}
        )
        id_autorizacion = plataforma.pruebas.estado_autorizacion(token, lab.origen)[
            "autorizacion_id"
        ]

        _ejecutar(plataforma, token, lab.origen)
        plataforma.pruebas.revocar_autorizacion(token, lab.origen, REVOCACION, confirmed=True)

    declaradas = plataforma.audit.events_of_type("pruebas.autorizacion_declarada")
    assert declaradas[0]["payload"]["autorizacion_id"] == id_autorizacion
    assert declaradas[0]["payload"]["referencia"] == REFERENCIA
    assert declaradas[0]["actor"] == ADMIN_USER

    uso = plataforma.audit.events_of_type("pruebas.ejecucion_con_destino_publico")
    assert len(uso) == 1
    assert uso[0]["payload"]["autorizacion_id"] == id_autorizacion
    # Solo se audita la parte pública: las de laboratorio no necesitan autorización.
    assert uso[0]["payload"]["direcciones"] == "8.8.8.8"
    # La ejecución queda ligada a la verificación y a la caducidad de la declaración que usó.
    assert uso[0]["payload"]["verificacion_id"] == id_verificacion
    assert uso[0]["payload"]["expira_en"] == declaradas[0]["payload"]["expira_en"]

    revocadas = plataforma.audit.events_of_type("pruebas.autorizacion_revocada")
    assert revocadas[0]["payload"]["autorizacion_id"] == id_autorizacion
    assert revocadas[0]["payload"]["motivo"] == REVOCACION


def test_declaraciones_revocaciones_y_verificaciones_solo_se_anaden(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
    )
    _verificar_en_pruebas(plataforma, token, ORIGEN_PUBLICO, {"8.8.8.8"})
    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)
    base = plataforma.services.fetch(DATABASE)

    columnas = {
        "http_authorizations": "reason",
        "http_authorization_revocations": "reason",
        "http_verifications": "method",
    }
    for tabla, columna in columnas.items():
        with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
            conexion.execute(f"UPDATE {tabla} SET {columna} = {columna}")
        with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
            conexion.execute(f"DELETE FROM {tabla}")


def test_la_migracion_de_autorizaciones_esta_aplicada(plataforma: Kernel) -> None:
    base = plataforma.services.fetch(DATABASE)
    assert base.fetchall("SELECT version FROM schema_migrations WHERE version = 18") == [(18,)]


def test_el_estado_de_un_objetivo_no_registrado_se_rechaza(plataforma: Kernel) -> None:
    token = _admin(plataforma)
    with pytest.raises(ValidationError, match="no está registrado"):
        plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)


# ----- Servicio: separación de la URL y estado de todos los objetivos -----------------------------


def test_separar_destino_separa_origen_y_ruta_sin_resolver_el_nombre(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def prohibido(host: str, puerto: int) -> frozenset[str]:
        raise AssertionError("separar_destino solo analiza el texto: no debe resolver el nombre")

    monkeypatch.setattr(plataforma.pruebas, "_resolver", prohibido)
    token = _admin(plataforma)

    assert plataforma.pruebas.separar_destino(token, "https://127.0.0.1:8443/login") == {
        "origen": "https://127.0.0.1:8443",
        "ruta": "/login",
    }
    with pytest.raises(ValidationError, match="sin consulta ni fragmento"):
        plataforma.pruebas.separar_destino(token, "https://127.0.0.1:8443/login?x=1")


def test_estados_autorizacion_lista_cada_objetivo_con_su_estado(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def segun_host(host: str, puerto: int) -> frozenset[str]:
        return frozenset({"8.8.8.8"}) if host == "app.ejemplo.test" else frozenset({"127.0.0.1"})

    monkeypatch.setattr(plataforma.pruebas, "_resolver", segun_host)
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
    )
    plataforma.pruebas.registrar_objetivo(
        token, "https://127.0.0.1:8443", confirmed=True, autorizacion=AUTORIZACION
    )

    estados = {str(fila["origen"]): fila for fila in plataforma.pruebas.estados_autorizacion(token)}

    assert set(estados) == {"https://app.ejemplo.test:443", "https://127.0.0.1:8443"}
    assert estados["https://app.ejemplo.test:443"]["estado"] == "sin_verificacion"
    assert estados["https://127.0.0.1:8443"]["estado"] == "sin_declaracion"
    assert estados["https://127.0.0.1:8443"]["autorizacion_id"] is None


@pytest.mark.parametrize("texto", ["+5", "-", "1e2", " 5", "30.5", "٣"])
def test_declaracion_desde_campos_rechaza_lo_que_no_es_un_entero_ascii(texto: str) -> None:
    with pytest.raises(ValidationError, match="número entero"):
        declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", texto, "")


def test_un_negativo_o_un_numero_enorme_llega_al_servicio_fuera_de_rango() -> None:
    # El servicio los rechaza con el mensaje de rango. Un número de más de nueve cifras no se convierte:
    # se sustituye por ±10^9, que queda fuera de rango, así que nunca falla la conversión.
    negativo = declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "-1", "")
    enorme = declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "9" * 40, "")
    assert negativo.dias == -1
    assert enorme.dias == 10**9


def test_los_ceros_a_la_izquierda_no_cuentan_como_cifras_del_numero() -> None:
    # Más de nueve caracteres, pero solo 30 días: no debe tratarse como número enorme.
    assert (
        declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "0000000030", "").dias
        == 30
    )
    assert (
        declaracion_desde_campos("REF-1234", "Motivo de prueba suficiente", "-0000000030", "").dias
        == -30
    )
