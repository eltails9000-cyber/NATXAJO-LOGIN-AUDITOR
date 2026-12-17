"""Adaptador DNS real (dnspython) contra un servidor DNS local de prueba.

Estas pruebas ejecutan `consultar_txt_del_sistema` con dnspython de verdad: construyen la consulta, la envían
por UDP y leen la respuesta. El servidor escucha solo en 127.0.0.1 y responde solo a los nombres de la prueba;
el resto recibe NXDOMAIN. No se consulta ningún dominio real ni se contacta ningún objetivo.

Se omite si dnspython no está instalado o si no se puede abrir un socket UDP local.
"""

from __future__ import annotations

import contextlib
import socketserver
import threading
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from natxajo_auditor.pruebas.verificacion import (
    CLAVE_TXT,
    VerificacionFallida,
    coincide_txt,
    consultar_txt_del_sistema,
    huella,
    nombre_dns,
)
from tests.test_politica_destinos import ORIGEN_PUBLICO, _admin, _declaracion, _fijo

dns_flags = pytest.importorskip("dns.flags")
dns_message = pytest.importorskip("dns.message")
dns_name = pytest.importorskip("dns.name")
dns_rcode = pytest.importorskip("dns.rcode")
dns_rdatatype = pytest.importorskip("dns.rdatatype")
dns_resolver = pytest.importorskip("dns.resolver")
dns_rrset = pytest.importorskip("dns.rrset")

AUTORIZACION = "Laboratorio local: propietario de prueba"
TOKEN_CON_CLAVE = CLAVE_TXT + "Ejemplo-de-token_123"


def _prohibido(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("la verificación DNS no debe contactar el objetivo")


def _dict(valor: Any) -> dict[str, Any]:
    assert isinstance(valor, dict)
    return valor


class _ServidorLocal:
    """Servidor DNS UDP de prueba. Cada nombre tiene una lista de registros TXT, y cada registro, una lista de
    cadenas. Un nombre con None existe sin TXT. Cualquier otro nombre responde NXDOMAIN."""

    def __init__(self) -> None:
        self.consultas: list[tuple[str, str]] = []
        self._registros: dict[str, list[list[str]] | None] = {}
        self._cerrojo = threading.Lock()
        servidor = self

        class Manejador(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                datos, sock = self.request
                consulta = dns_message.from_wire(datos)
                pregunta = consulta.question[0]
                nombre = pregunta.name.to_text().lower()
                tipo = dns_rdatatype.to_text(pregunta.rdtype)
                respuesta = dns_message.make_response(consulta)
                respuesta.flags |= dns_flags.AA
                with servidor._cerrojo:
                    servidor.consultas.append((nombre, tipo))
                    registros = servidor._registros.get(nombre, "ausente")
                if registros == "ausente":
                    respuesta.set_rcode(dns_rcode.NXDOMAIN)
                elif registros is not None and tipo == "TXT":
                    for cadenas in registros:
                        texto = " ".join(f'"{cadena}"' for cadena in cadenas)
                        respuesta.answer.append(
                            dns_rrset.from_text(pregunta.name, 60, "IN", "TXT", texto)
                        )
                sock.sendto(respuesta.to_wire(), self.client_address)

        class Servidor(socketserver.ThreadingUDPServer):
            allow_reuse_address = True

        self._servidor = Servidor(("127.0.0.1", 0), Manejador)
        self.puerto: int = self._servidor.server_address[1]
        self._hilo = threading.Thread(target=self._servidor.serve_forever, daemon=True)

    def publicar(self, nombre: str, registros: list[list[str]] | None) -> None:
        clave = dns_name.from_text(nombre).to_text().lower()
        with self._cerrojo:
            self._registros[clave] = registros

    def iniciar(self) -> None:
        self._hilo.start()

    def detener(self) -> None:
        self._servidor.shutdown()
        self._servidor.server_close()


@contextlib.contextmanager
def _dns_local(
    monkeypatch: pytest.MonkeyPatch, *, busqueda: list[str] | None = None
) -> Iterator[_ServidorLocal]:
    """Servidor local y un resolutor de dnspython que solo lo usa. Así `resolve` consulta ese servidor.
    Con `busqueda`, el resolutor usa esos sufijos de búsqueda del sistema, como en algunas redes."""
    try:
        servidor = _ServidorLocal()
    except OSError as exc:
        pytest.skip(f"no se puede abrir un socket UDP local: {exc}")
    servidor.iniciar()
    try:
        resolutor = dns_resolver.Resolver(configure=False)
        resolutor.nameservers = ["127.0.0.1"]
        resolutor.port = servidor.puerto
        resolutor.lifetime = 2.0
        if busqueda is not None:
            resolutor.search = [dns_name.from_text(sufijo) for sufijo in busqueda]
            resolutor.ndots = 1
            resolutor.use_search_by_default = True
        monkeypatch.setattr(dns_resolver, "default_resolver", resolutor)
        yield servidor
    finally:
        servidor.detener()


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


# ----- Adaptador: construcción y lectura del TXT -----------------------------------------------


def test_la_consulta_va_al_nombre_exacto_de_la_verificacion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nombre = nombre_dns("app.ejemplo.test")
    with _dns_local(monkeypatch) as servidor:
        servidor.publicar(nombre, [[TOKEN_CON_CLAVE]])
        registros = consultar_txt_del_sistema(nombre)

    assert registros == [TOKEN_CON_CLAVE]
    # Un solo nombre absoluto: no se prueban sufijos de búsqueda del sistema.
    assert servidor.consultas == [(nombre + ".", "TXT")]
    assert coincide_txt(registros, huella("Ejemplo-de-token_123"))


def test_una_lista_de_busqueda_del_sistema_no_desplaza_el_nombre_verificado(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # El registro existe solo bajo un sufijo de búsqueda. Verificar otro nombre con él no demuestra control
    # del objetivo: la consulta debe quedarse en el nombre exacto y el resultado, vacío.
    nombre = nombre_dns("app.ejemplo.test")
    with _dns_local(monkeypatch, busqueda=["corp.test."]) as servidor:
        servidor.publicar(nombre + ".corp.test.", [[TOKEN_CON_CLAVE]])
        assert consultar_txt_del_sistema(nombre) == []
    assert servidor.consultas == [(nombre + ".", "TXT")]


def test_las_cadenas_de_un_registro_se_unen_en_orden(monkeypatch: pytest.MonkeyPatch) -> None:
    nombre = nombre_dns("app.ejemplo.test")
    with _dns_local(monkeypatch) as servidor:
        servidor.publicar(nombre, [["natxajo-verificacion=", "Ejemplo-de-token_123"]])
        registros = consultar_txt_del_sistema(nombre)

    assert registros == [TOKEN_CON_CLAVE]


def test_un_nombre_sin_registro_TXT_da_lista_vacia(monkeypatch: pytest.MonkeyPatch) -> None:
    nombre = nombre_dns("app.ejemplo.test")
    with _dns_local(monkeypatch) as servidor:
        servidor.publicar(nombre, None)
        assert consultar_txt_del_sistema(nombre) == []


def test_un_nombre_inexistente_da_lista_vacia(monkeypatch: pytest.MonkeyPatch) -> None:
    with _dns_local(monkeypatch):
        assert consultar_txt_del_sistema(nombre_dns("app.ejemplo.test")) == []


def test_un_servidor_inalcanzable_se_informa_como_fallo_de_verificacion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _dns_local(monkeypatch) as servidor:
        puerto_cerrado = servidor.puerto
    # El servidor ya está parado: el puerto no responde.
    resolutor = dns_resolver.Resolver(configure=False)
    resolutor.nameservers = ["127.0.0.1"]
    resolutor.port = puerto_cerrado
    monkeypatch.setattr(dns_resolver, "default_resolver", resolutor)

    with pytest.raises(VerificacionFallida) as error:
        consultar_txt_del_sistema(nombre_dns("app.ejemplo.test"))
    assert "no se pudo consultar el DNS del objetivo" in str(error.value)


# ----- Verificación completa con el adaptador real ----------------------------------------------


def _registrar_publico(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(kernel.pruebas, "_resolver", _fijo("8.8.8.8"))
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(
        token,
        ORIGEN_PUBLICO,
        confirmed=True,
        autorizacion=AUTORIZACION,
        declaracion=_declaracion(),
    )
    return token


def test_la_verificacion_dns_completa_con_el_adaptador_real(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    token = _registrar_publico(plataforma, monkeypatch)
    with _dns_local(monkeypatch) as servidor:
        inicio = plataforma.pruebas.iniciar_verificacion(
            token, ORIGEN_PUBLICO, "dns_txt", confirmed=True
        )
        instrucciones = inicio["instrucciones"]
        assert isinstance(instrucciones, dict)
        nombre = str(instrucciones["nombre"])
        assert nombre == "_natxajo-verificacion.app.ejemplo.test"
        assert str(instrucciones["valor"]).startswith(CLAVE_TXT)

        # Primer intento: el TXT publicado no es el del desafío. No debe consumirlo.
        servidor.publicar(nombre, [[CLAVE_TXT + "otro-token"]])
        with pytest.raises(VerificacionFallida):
            plataforma.pruebas.completar_verificacion(
                token, ORIGEN_PUBLICO, str(inicio["desafio_id"]), confirmed=True
            )

        servidor.publicar(nombre, [[str(instrucciones["valor"])]])
        completado = plataforma.pruebas.completar_verificacion(
            token, ORIGEN_PUBLICO, str(inicio["desafio_id"]), confirmed=True
        )

    assert completado["direcciones"] == ["8.8.8.8"]
    estado = plataforma.pruebas.estado_autorizacion(token, ORIGEN_PUBLICO)
    assert estado["estado"] == "vigente"
    # El desafío se consumió con la verificación correcta: el mismo no vale otra vez.
    with pytest.raises(ValidationError, match="ya se usó"):
        plataforma.pruebas.completar_verificacion(
            token, ORIGEN_PUBLICO, str(inicio["desafio_id"]), confirmed=True
        )
    # Solo se consultó el nombre de la verificación, en absoluto y por TXT.
    assert set(servidor.consultas) == {(nombre + ".", "TXT")}


def test_el_token_no_aparece_en_la_auditoria_de_la_verificacion_dns(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    token = _registrar_publico(plataforma, monkeypatch)
    with _dns_local(monkeypatch) as servidor:
        inicio = plataforma.pruebas.iniciar_verificacion(
            token, ORIGEN_PUBLICO, "dns_txt", confirmed=True
        )
        valor = str(_dict(inicio["instrucciones"])["valor"])
        servidor.publicar("_natxajo-verificacion.app.ejemplo.test", [[valor]])
        plataforma.pruebas.completar_verificacion(
            token, ORIGEN_PUBLICO, str(inicio["desafio_id"]), confirmed=True
        )

    filas = plataforma.services.fetch(DATABASE).fetchall(
        "SELECT event_type, payload FROM audit_events WHERE event_type LIKE 'pruebas.%' ORDER BY id"
    )
    tipos = [str(f[0]) for f in filas]
    assert "pruebas.verificacion_iniciada" in tipos
    assert "pruebas.autorizacion_verificada" in tipos
    # Ni el valor publicado ni su token aparecen en ningún evento de auditoría.
    token_secreto = valor.removeprefix(CLAVE_TXT)
    assert all(token_secreto not in str(f[1]) for f in filas)
    assert all(valor not in str(f[1]) for f in filas)
