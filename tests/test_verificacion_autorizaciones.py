"""Verificación técnica de objetivos: desafío, contacto confirmado, consumo, alcance y secretos.

Verificar demuestra control técnico del nombre o de la dirección. No demuestra permiso legal para auditar la
aplicación: estas pruebas no tocan la declaración de autorización, que sigue siendo un registro aparte.

Ninguna prueba contacta un host público. La verificación HTTP se prueba contra el laboratorio local por HTTPS
(127.0.0.1). La verificación DNS usa un resolutor TXT inyectado y sustituye ClienteHttp por una función que
falla: si el objetivo se contactara, la prueba fallaría.
"""

from __future__ import annotations

import sqlite3
import ssl
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NoReturn

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from natxajo_auditor.pruebas.repositorio import RepositorioPruebas
from natxajo_auditor.pruebas.verificacion import (
    CLAVE_TXT,
    METODO_DNS,
    METODO_HTTP,
    RUTA_VERIFICACION,
    VerificacionFallida,
    coincide_cuerpo,
    coincide_txt,
    consultar_txt_del_sistema,
    huella,
    nombre_dns,
    validar_metodo,
)
from tests.conftest import ADMIN_USER
from tests.laboratorio_http import (
    Escenario,
    LaboratorioHttp,
    OpensslNoDisponible,
    generar_certificado,
)
from tests.test_politica_destinos import (
    CLAVE_OPERADOR,
    ORIGEN_PUBLICO,
    _admin,
    _declaracion,
    _fijo,
)

AUTORIZACION = "Laboratorio local: propietario de prueba"
REVOCACION = "Revocada por el responsable durante la prueba"
TOKEN_NOMBRE = "_natxajo-verificacion.app.ejemplo.test"


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


@pytest.fixture(scope="module")
def certificado(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    try:
        return generar_certificado(tmp_path_factory.mktemp("tls-verificacion"))
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


def _confiar_en(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    """Confía solo en el certificado del laboratorio, nunca en el almacén del sistema."""
    contexto = ssl.create_default_context(cafile=str(certificado[0]))
    monkeypatch.setattr(kernel.pruebas, "_contexto_tls", contexto)


def _prohibido(*args: object, **kwargs: object) -> NoReturn:
    raise AssertionError("se intentó contactar el objetivo, y la verificación DNS no debe hacerlo")


def _iniciar(kernel: Kernel, token: str, origen: str, metodo: str) -> dict[str, object]:
    return kernel.pruebas.iniciar_verificacion(token, origen, metodo, confirmed=True)


def _instrucciones(inicio: dict[str, object]) -> dict[str, str]:
    valor = inicio["instrucciones"]
    assert isinstance(valor, dict)
    return {str(clave): str(dato) for clave, dato in valor.items()}


def _completar(
    kernel: Kernel, token: str, origen: str, desafio_id: object, *, contacto: bool = True
) -> dict[str, object]:
    return kernel.pruebas.completar_verificacion(
        token, origen, str(desafio_id), confirmed=True, contacto_confirmado=contacto
    )


def _objetivo_publico_declarado(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> str:
    """Objetivo público con declaración, sin verificación. No hace ninguna conexión."""
    monkeypatch.setattr(kernel.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
    )
    return token


def _verificar_dns(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch, token: str
) -> dict[str, object]:
    """Completa una verificación DNS correcta. El TXT es inyectado y el objetivo no se contacta."""
    inicio = _iniciar(kernel, token, ORIGEN_PUBLICO, METODO_DNS)
    valor = _instrucciones(inicio)["valor"]
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    monkeypatch.setattr(kernel.pruebas, "_consultar_txt", lambda nombre: [valor])
    return _completar(kernel, token, ORIGEN_PUBLICO, inicio["desafio_id"])


def _objetivo_laboratorio(
    kernel: Kernel,
    monkeypatch: pytest.MonkeyPatch,
    certificado: tuple[Path, Path],
    lab: LaboratorioHttp,
) -> str:
    """Laboratorio HTTPS local, registrado y declarado. Loopback no necesita declaración para ejecutar,
    pero la verificación sí, porque la verificación siempre va ligada a una declaración."""
    _confiar_en(kernel, monkeypatch, certificado)
    monkeypatch.setattr(kernel.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(token, lab.origen, confirmed=True, autorizacion=AUTORIZACION)
    kernel.pruebas.declarar_autorizacion(token, lab.origen, _declaracion(), confirmed=True)
    return token


def _eventos(kernel: Kernel, tipo: str) -> list[str]:
    base = kernel.services.fetch(DATABASE)
    filas = base.fetchall("SELECT event_type, payload FROM audit_events ORDER BY id")
    return [str(payload) for (evento, payload) in filas if evento == tipo]


def _volcado(kernel: Kernel) -> str:
    base = kernel.services.fetch(DATABASE)
    partes: list[str] = []
    for tabla in (
        "audit_events",
        "http_authorizations",
        "http_verifications",
        "http_verification_challenges",
        "http_verification_results",
    ):
        for fila in base.fetchall(f"SELECT * FROM {tabla}"):
            partes.append(repr(tuple(fila)))
    return "\n".join(partes)


# ----- Reglas puras ----------------------------------------------------------------------------


def test_el_metodo_debe_ser_uno_de_los_dos_admitidos() -> None:
    with pytest.raises(ValidationError, match="método de verificación"):
        validar_metodo("ftp", normalizar_origen(ORIGEN_PUBLICO))


@pytest.mark.parametrize("origen", ["https://127.0.0.1:8443", "https://8.8.8.8"])
def test_dns_no_sirve_para_una_direccion_ip(origen: str) -> None:
    with pytest.raises(ValidationError, match="dirección IP"):
        validar_metodo(METODO_DNS, normalizar_origen(origen))


def test_http_exige_https_porque_el_token_viajaria_sin_cifrar() -> None:
    with pytest.raises(ValidationError, match="exige HTTPS"):
        validar_metodo(METODO_HTTP, normalizar_origen("http://app.ejemplo.test"))


def test_dns_acepta_un_nombre_y_http_acepta_https() -> None:
    origen = normalizar_origen(ORIGEN_PUBLICO)
    assert validar_metodo(METODO_DNS, origen) == METODO_DNS
    assert validar_metodo(METODO_HTTP, origen) == METODO_HTTP


def test_el_registro_txt_necesita_la_clave_y_la_huella_del_token() -> None:
    token = "token-de-prueba-0123456789"
    esperada = huella(token)
    assert coincide_txt([f"{CLAVE_TXT}{token}"], esperada)
    assert coincide_txt(["otro-registro", f"{CLAVE_TXT}{token}"], esperada)
    assert not coincide_txt([token], esperada)
    assert not coincide_txt([f"{CLAVE_TXT}otro"], esperada)


def test_el_cuerpo_se_compara_sin_los_espacios_del_final() -> None:
    token = "token-de-prueba-0123456789"
    assert coincide_cuerpo(token + "\n", huella(token))
    assert not coincide_cuerpo(token + "x", huella(token))


def test_el_nombre_dns_es_el_host_exacto_con_prefijo() -> None:
    assert nombre_dns("app.ejemplo.test") == TOKEN_NOMBRE


def test_la_ruta_de_verificacion_es_la_que_sirve_el_laboratorio() -> None:
    assert RUTA_VERIFICACION == "/.well-known/natxajo-verificacion.txt"


def test_sin_dnspython_la_consulta_dns_falla_con_un_mensaje_claro(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "dns.resolver", None)
    with pytest.raises(ValidationError, match="dnspython"):
        consultar_txt_del_sistema(TOKEN_NOMBRE)


# ----- Modelo y migración 19 -------------------------------------------------------------------


def test_la_migracion_19_crea_los_desafios_y_sus_usos(plataforma: Kernel) -> None:
    base = plataforma.services.fetch(DATABASE)
    tablas = {
        str(fila[0])
        for fila in base.fetchall("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    assert {"http_verification_challenges", "http_verification_results"} <= tablas


def test_desafios_y_usos_no_se_modifican_ni_se_borran(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    _verificar_dns(plataforma, monkeypatch, token)
    base = plataforma.services.fetch(DATABASE)
    sentencias = (
        "UPDATE http_verification_challenges SET created_by = 'otro-usuario'",
        "DELETE FROM http_verification_challenges",
        "UPDATE http_verification_results SET challenge_id = challenge_id",
        "DELETE FROM http_verification_results",
    )
    for sentencia in sentencias:
        with pytest.raises(sqlite3.DatabaseError), base.transaction() as conexion:
            conexion.execute(sentencia)


def test_la_base_de_datos_impide_consumir_dos_veces_el_mismo_desafio(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    resultado = _verificar_dns(plataforma, monkeypatch, token)
    base = plataforma.services.fetch(DATABASE)
    repositorio = RepositorioPruebas(base)
    # Una segunda verificación válida para la misma declaración, que intenta consumir el mismo desafío.
    # La verificación nueva tiene su propio identificador, así que el único conflicto posible es UNIQUE.
    nueva = str(uuid.uuid4())
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"), base.transaction() as conexion:
        repositorio.insertar_verificacion(
            conexion,
            id_=nueva,
            autorizacion_id=str(resultado["autorizacion_id"]),
            metodo=METODO_DNS,
            direcciones=frozenset({"8.8.8.8"}),
            verificada_por=ADMIN_USER,
            verificada_en=to_iso(datetime.now(UTC)),
        )
        repositorio.insertar_uso_desafio(
            conexion, verificacion_id=nueva, desafio_id=str(resultado["desafio_id"])
        )


# ----- Iniciar: sin contacto --------------------------------------------------------------------


def test_iniciar_no_contacta_el_objetivo_y_muestra_el_token_una_sola_vez(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    inicio = _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    instrucciones = _instrucciones(inicio)
    assert instrucciones["tipo"] == "TXT"
    assert instrucciones["nombre"] == TOKEN_NOMBRE
    assert instrucciones["valor"].startswith(CLAVE_TXT)
    secreto = instrucciones["valor"][len(CLAVE_TXT) :]
    # Solo la huella queda guardada; el token no aparece ni en la base ni en la auditoría.
    volcado = _volcado(plataforma)
    assert huella(secreto) in volcado
    assert secreto not in volcado
    assert _eventos(plataforma, "pruebas.verificacion_iniciada")


def test_iniciar_no_abre_conexiones_contra_el_laboratorio(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        assert lab.peticiones == 0


def test_iniciar_exige_una_declaracion(plataforma: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("127.0.0.1"))
    token = _admin(plataforma)
    plataforma.pruebas.registrar_objetivo(
        token, ORIGEN_PUBLICO, confirmed=True, autorizacion=AUTORIZACION
    )
    with pytest.raises(ValidationError, match="no se puede verificar"):
        _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)


def test_iniciar_no_funciona_con_una_declaracion_revocada_ni_caducada(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    plataforma.pruebas.revocar_autorizacion(token, ORIGEN_PUBLICO, REVOCACION, confirmed=True)
    with pytest.raises(ValidationError, match="no se puede verificar"):
        _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    plataforma.pruebas.declarar_autorizacion(token, ORIGEN_PUBLICO, _declaracion(), confirmed=True)
    monkeypatch.setattr(
        plataforma.pruebas, "_clock", lambda: datetime.now(UTC) + timedelta(days=31)
    )
    with pytest.raises(ValidationError, match="no se puede verificar"):
        _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)


def test_iniciar_exige_confirmacion(plataforma: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    _objetivo_publico_declarado(plataforma, monkeypatch)
    token = _admin(plataforma)
    with pytest.raises(AuthorizationError, match="confirmación"):
        plataforma.pruebas.iniciar_verificacion(token, ORIGEN_PUBLICO, METODO_DNS, confirmed=False)


def test_un_operador_no_inicia_ni_completa_verificaciones(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token_admin = _objetivo_publico_declarado(plataforma, monkeypatch)
    inicio = _iniciar(plataforma, token_admin, ORIGEN_PUBLICO, METODO_DNS)
    plataforma.security.accounts.create("operador-prueba", CLAVE_OPERADOR, roles=["operador"])
    token_operador = plataforma.security.login("operador-prueba", CLAVE_OPERADOR)
    plataforma.security.reauthenticate(token_operador, CLAVE_OPERADOR)
    with pytest.raises(AuthorizationError):
        _iniciar(plataforma, token_operador, ORIGEN_PUBLICO, METODO_DNS)
    with pytest.raises(AuthorizationError):
        _completar(plataforma, token_operador, ORIGEN_PUBLICO, inicio["desafio_id"])


# ----- Verificación DNS: sin contacto con el objetivo -------------------------------------------


def test_la_verificacion_dns_se_cumple_con_el_txt_del_nombre_sin_contactar_el_objetivo(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    inicio = _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    valor = _instrucciones(inicio)["valor"]
    consultas: list[str] = []

    def consultar(nombre: str) -> list[str]:
        consultas.append(nombre)
        return [valor]

    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    monkeypatch.setattr(plataforma.pruebas, "_consultar_txt", consultar)
    resultado = _completar(plataforma, token, ORIGEN_PUBLICO, inicio["desafio_id"])
    assert consultas == [TOKEN_NOMBRE]
    assert resultado["direcciones"] == ["8.8.8.8"]
    estado = plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)
    assert estado["estado"] == "vigente"
    verificacion = estado["verificacion"]
    assert isinstance(verificacion, dict)
    assert verificacion["metodo"] == METODO_DNS
    assert _eventos(plataforma, "pruebas.autorizacion_verificada")


def test_un_txt_sin_el_token_no_verifica_queda_auditado_y_no_consume_el_desafio(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    inicio = _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    valor = _instrucciones(inicio)["valor"]
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    monkeypatch.setattr(plataforma.pruebas, "_consultar_txt", lambda nombre: [CLAVE_TXT + "otro"])
    with pytest.raises(VerificacionFallida, match="registro TXT"):
        _completar(plataforma, token, ORIGEN_PUBLICO, inicio["desafio_id"])
    assert len(_eventos(plataforma, "pruebas.verificacion_fallida")) == 1
    assert (
        plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)["estado"]
        == "sin_verificacion"
    )
    monkeypatch.setattr(plataforma.pruebas, "_consultar_txt", lambda nombre: [valor])
    resultado = _completar(plataforma, token, ORIGEN_PUBLICO, inicio["desafio_id"])
    assert resultado["direcciones"] == ["8.8.8.8"]


def test_verificar_un_nombre_no_verifica_sus_subdominios_ni_su_dominio_padre(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    _verificar_dns(plataforma, monkeypatch, token)
    for otro in ("https://otro.ejemplo.test", "https://ejemplo.test"):
        plataforma.pruebas.registrar_objetivo(
            token, otro, confirmed=True, autorizacion=AUTORIZACION, declaracion=_declaracion()
        )
        estado = plataforma.pruebas.estado_autorizacion(token, otro)
        assert estado["estado"] == "sin_verificacion"
        assert estado["verificacion"] is None


def test_una_direccion_no_admitida_detiene_la_verificacion_antes_de_consultar(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    inicio = _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    consultas: list[str] = []
    monkeypatch.setattr(plataforma.pruebas, "_resolver", _fijo("0.0.0.0"))
    monkeypatch.setattr(
        plataforma.pruebas, "_consultar_txt", lambda nombre: consultas.append(nombre) or []
    )
    with pytest.raises(PoliticaDestinoError, match="no admitida"):
        _completar(plataforma, token, ORIGEN_PUBLICO, inicio["desafio_id"])
    assert consultas == []


# ----- Verificación HTTP: contacto confirmado y laboratorio HTTPS -------------------------------


def test_la_verificacion_http_se_cumple_con_el_token_servido_por_https(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        instrucciones = _instrucciones(inicio)
        assert instrucciones["url"] == lab.origen + RUTA_VERIFICACION
        lab.escenario.verificacion = instrucciones["cuerpo"]
        resultado = _completar(plataforma, token, lab.origen, inicio["desafio_id"], contacto=True)
        assert resultado["direcciones"] == ["127.0.0.1"]
        assert lab.rutas_visitadas == [RUTA_VERIFICACION]
        assert lab.peticiones == 1
        estado = plataforma.pruebas.estado_autorizacion(token, lab.origen)
        assert estado["estado"] == "vigente"
        verificacion = estado["verificacion"]
        assert isinstance(verificacion, dict)
        assert verificacion["metodo"] == METODO_HTTP


def test_sin_contacto_confirmado_no_se_abre_ninguna_conexion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        original = servicio.ClienteHttp
        monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
        with pytest.raises(ValidationError, match="confirme el contacto"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"], contacto=False)
        monkeypatch.setattr(servicio, "ClienteHttp", original)
        assert lab.peticiones == 0
        assert not _eventos(plataforma, "pruebas.verificacion_fallida")
        resultado = _completar(plataforma, token, lab.origen, inicio["desafio_id"], contacto=True)
        assert resultado["direcciones"] == ["127.0.0.1"]


def test_un_contenido_distinto_falla_queda_auditado_y_no_consume_el_desafio(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        cuerpo = _instrucciones(inicio)["cuerpo"]
        lab.escenario.verificacion = "contenido-equivocado"
        with pytest.raises(VerificacionFallida, match="no coincide"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        fallos = _eventos(plataforma, "pruebas.verificacion_fallida")
        assert len(fallos) == 1
        assert "no coincide" in fallos[0]
        lab.escenario.verificacion = cuerpo
        resultado = _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert resultado["direcciones"] == ["127.0.0.1"]


def test_una_redireccion_no_se_sigue_y_la_verificacion_falla(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    escenario = Escenario(certificado=certificado, redirige_verificacion=True)
    with LaboratorioHttp(escenario) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        with pytest.raises(VerificacionFallida, match="redirige"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        # La ruta redirigida (/inicio) no se visita: la redirección no se sigue.
        assert lab.rutas_visitadas == [RUTA_VERIFICACION]
        assert lab.peticiones == 1


def test_una_ruta_inexistente_falla_sin_registrar_nada(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        with pytest.raises(VerificacionFallida, match="respondió 404"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert (
            plataforma.pruebas.estado_autorizacion(token, lab.origen)["estado"]
            == "sin_verificacion"
        )


def test_un_desafio_no_se_reutiliza_tras_una_verificacion_correcta(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        peticiones = lab.peticiones
        with pytest.raises(ValidationError, match="ya se usó"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert lab.peticiones == peticiones


def test_un_desafio_caducado_no_contacta_el_objetivo(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        monkeypatch.setattr(
            plataforma.pruebas, "_clock", lambda: datetime.now(UTC) + timedelta(hours=25)
        )
        with pytest.raises(ValidationError, match="caducó"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert lab.peticiones == 0


def test_un_desafio_de_una_declaracion_anterior_no_sirve(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        plataforma.pruebas.revocar_autorizacion(token, lab.origen, REVOCACION, confirmed=True)
        plataforma.pruebas.declarar_autorizacion(token, lab.origen, _declaracion(), confirmed=True)
        with pytest.raises(ValidationError, match="no corresponde a la declaración vigente"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert lab.peticiones == 0


def test_una_revocacion_tras_iniciar_impide_completar(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        plataforma.pruebas.revocar_autorizacion(token, lab.origen, REVOCACION, confirmed=True)
        with pytest.raises(ValidationError, match="no se puede verificar"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert lab.peticiones == 0


def test_si_el_nombre_cambia_de_direccion_durante_la_comprobacion_no_se_registra(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]

        def resolver(host: str, puerto: int) -> frozenset[str]:
            # Tras la primera petición, el nombre resuelve también a otra dirección. Esa dirección
            # nunca se contacta: el cambio se detecta antes de registrar nada.
            if lab.peticiones >= 1:
                return frozenset({"127.0.0.1", "8.8.8.8"})
            return frozenset({"127.0.0.1"})

        monkeypatch.setattr(plataforma.pruebas, "_resolver", resolver)
        with pytest.raises(VerificacionFallida, match="cambió de dirección"):
            _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        assert lab.peticiones == 1
        estado = plataforma.pruebas.estado_autorizacion(token, lab.origen)
        assert estado["estado"] == "sin_verificacion"


def test_la_verificacion_no_se_extiende_a_otro_origen_del_mismo_host(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch, certificado: tuple[Path, Path]
) -> None:
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _objetivo_laboratorio(plataforma, monkeypatch, certificado, lab)
        inicio = _iniciar(plataforma, token, lab.origen, METODO_HTTP)
        lab.escenario.verificacion = _instrucciones(inicio)["cuerpo"]
        _completar(plataforma, token, lab.origen, inicio["desafio_id"])
        puerto = lab.origen.rsplit(":", 1)[1]
        otro = f"https://localhost:{puerto}"
        plataforma.pruebas.registrar_objetivo(
            token, otro, confirmed=True, autorizacion=AUTORIZACION
        )
        plataforma.pruebas.declarar_autorizacion(token, otro, _declaracion(), confirmed=True)
        estado = plataforma.pruebas.estado_autorizacion(token, otro)
        assert estado["estado"] == "sin_verificacion"


# ----- Secretos y auditoría ---------------------------------------------------------------------


def test_la_verificacion_correcta_queda_auditada_sin_el_token(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _objetivo_publico_declarado(plataforma, monkeypatch)
    inicio = _iniciar(plataforma, token, ORIGEN_PUBLICO, METODO_DNS)
    valor = _instrucciones(inicio)["valor"]
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    monkeypatch.setattr(plataforma.pruebas, "_consultar_txt", lambda nombre: [valor])
    _completar(plataforma, token, ORIGEN_PUBLICO, inicio["desafio_id"])
    verificadas = _eventos(plataforma, "pruebas.autorizacion_verificada")
    assert len(verificadas) == 1
    assert "8.8.8.8" in verificadas[0]
    assert valor not in _volcado(plataforma)
    # El evento identifica la verificación guardada, para poder enlazarla con la ejecución.
    autorizacion_id = plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)[
        "autorizacion_id"
    ]
    guardada = RepositorioPruebas(plataforma.services.fetch(DATABASE)).verificacion_mas_reciente(
        str(autorizacion_id)
    )
    assert guardada is not None
    evento = plataforma.audit.events_of_type("pruebas.autorizacion_verificada")[-1]
    assert evento["payload"]["verificacion_id"] == guardada.id
