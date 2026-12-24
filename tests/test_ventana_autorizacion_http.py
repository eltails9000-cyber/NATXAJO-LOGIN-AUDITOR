"""Ventana entre la comprobación de la autorización y el envío de cada petición (fase 9, punto 1).

Cada conexión y cada envío vuelven a aplicar la política a las direcciones fijadas. Estas pruebas hacen que una
revocación o una caducidad se confirme en mitad de la conexión, y comprueban que la petición no llega a salir.

Ninguna prueba contacta un host público. El nombre se resuelve a 127.0.0.1 y la dirección pública solo forma
parte del conjunto fijado, como en test_politica_destinos. Las que sustituyen socket.create_connection la
envuelven y solo cambian el momento en que ocurre la revocación o la caducidad.

Límite que estas pruebas no cambian: una revocación confirmada después de la última comprobación no se ve, y una
petición ya escrita en el socket no se puede recuperar. Lo que se garantiza es que ninguna petición que empiece
después de una revocación confirmada llega a enviarse.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import pytest

from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import cliente
from natxajo_auditor.pruebas.cliente import CambioDnsError, ClienteHttp, Sesion
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError
from tests import test_plazo_tls_y_conexion as plazo_tls
from tests import test_politica_destinos as politica_destinos
from tests.laboratorio_http import (
    Escenario,
    LaboratorioHttp,
    OpensslNoDisponible,
    generar_certificado,
)
from tests.test_verificacion_autorizaciones import REVOCACION, _eventos


def _loopback(_host: str, _puerto: int) -> frozenset[str]:
    return frozenset({"127.0.0.1"})


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


@pytest.fixture(scope="module")
def certificado(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    try:
        return generar_certificado(tmp_path_factory.mktemp("tls-ventana"))
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


def _en_hilo(accion: Callable[[], object]) -> None:
    """Ejecuta la acción en otro hilo, con su propia conexión a la base, y espera a que termine. La escritura de
    la revocación se confirma antes de que el hilo principal siga."""
    errores: list[BaseException] = []

    def trabajo() -> None:
        try:
            accion()
        except Exception as exc:  # noqa: BLE001  (se guarda para relanzarlo en el hilo principal)
            errores.append(exc)

    hilo = threading.Thread(target=trabajo)
    hilo.start()
    hilo.join(timeout=10)
    assert not hilo.is_alive(), "la revocación en otro hilo no terminó"
    if errores:
        raise errores[0]


def _objetivo_publico_en_laboratorio(
    kernel: Kernel,
    monkeypatch: pytest.MonkeyPatch,
    lab: LaboratorioHttp,
    *,
    dias: int | None = None,
) -> str:
    monkeypatch.setattr(
        kernel.pruebas, "_resolver", politica_destinos._fijo("127.0.0.1", "8.8.8.8")
    )
    token = politica_destinos._admin(kernel)
    kernel.pruebas.registrar_objetivo(
        token,
        lab.origen,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
        declaracion=politica_destinos._declaracion(dias=dias),
    )
    politica_destinos._verificar_en_pruebas(kernel, token, lab.origen, {"127.0.0.1", "8.8.8.8"})
    return token


def _ejecutar(kernel: Kernel, token: str, lab: LaboratorioHttp) -> dict[str, object]:
    return kernel.pruebas.ejecutar_suite(
        token,
        suite="validation",
        objetivo=lab.origen,
        formulario_id="login",
        cuentas=["a"],
        confirmed=True,
    )


def _prohibido_conectar(*args: object, **kwargs: object) -> None:
    raise AssertionError("se abrió una conexión que la autorización ya no permitía")


class _Registrador:
    """Escucha en loopback y guarda lo que llega en la primera conexión, sin responder."""

    def __init__(self) -> None:
        self._escucha = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._escucha.bind(("127.0.0.1", 0))
        self._escucha.listen(1)
        self.puerto: int = self._escucha.getsockname()[1]
        self.recibido = b""
        self._hilo = threading.Thread(target=self._atender, daemon=True)

    def _atender(self) -> None:
        try:
            conexion, _ = self._escucha.accept()
        except OSError:
            return
        with conexion:
            conexion.settimeout(2.0)
            try:
                self.recibido = conexion.recv(65536)
            except OSError:
                self.recibido = b""

    def __enter__(self) -> Self:
        self._hilo.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._escucha.close()
        self._hilo.join(timeout=5)


# ----- Revocación y caducidad durante la conexión: la petición no sale --------------------------------------


def test_una_revocacion_durante_la_conexion_no_deja_salir_la_peticion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = socket.create_connection
    with LaboratorioHttp() as lab:
        token = _objetivo_publico_en_laboratorio(plataforma, monkeypatch, lab)

        def conectar_con_revocacion(
            direccion: object, timeout: object = None, *a: object, **k: object
        ) -> socket.socket:
            # La revocación se confirma en otro hilo mientras esta conexión todavía se establece.
            _en_hilo(
                lambda: plataforma.pruebas.revocar_autorizacion(
                    token, lab.origen, REVOCACION, confirmed=True
                )
            )
            return original(direccion, timeout, *a, **k)  # type: ignore[arg-type]

        monkeypatch.setattr(socket, "create_connection", conectar_con_revocacion)
        with pytest.raises(CambioDnsError, match="política de destinos"):
            _ejecutar(plataforma, token, lab)

    assert lab.peticiones == 0
    ejecucion = plataforma.pruebas.inspeccionar(token, plataforma.pruebas.historial(token)[0]["id"])
    assert ejecucion["estado"] == "cancelada"
    assert ejecucion["motivo_cierre"] == "cambio_dns"


def test_una_revocacion_entre_la_comprobacion_inicial_y_la_conexion_no_abre_el_socket(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_iniciar = cliente._PlazoTotal.iniciar
    revocado: list[bool] = []
    with LaboratorioHttp() as lab:
        token = _objetivo_publico_en_laboratorio(plataforma, monkeypatch, lab)

        def iniciar_con_revocacion(self: cliente._PlazoTotal) -> None:
            # Se ejecuta después de la primera comprobación de la política y antes de la conexión.
            if not revocado:
                revocado.append(True)
                _en_hilo(
                    lambda: plataforma.pruebas.revocar_autorizacion(
                        token, lab.origen, REVOCACION, confirmed=True
                    )
                )
            original_iniciar(self)

        monkeypatch.setattr(cliente._PlazoTotal, "iniciar", iniciar_con_revocacion)
        monkeypatch.setattr(socket, "create_connection", _prohibido_conectar)
        with pytest.raises(CambioDnsError, match="política de destinos"):
            _ejecutar(plataforma, token, lab)

    assert revocado == [True]
    assert lab.peticiones == 0


def test_una_caducidad_durante_la_conexion_no_deja_salir_la_peticion(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = socket.create_connection
    base = datetime.now(UTC)
    ahora = [base]
    # Solo el reloj del servicio de pruebas avanza. La sesión conserva el suyo.
    monkeypatch.setattr(plataforma.pruebas, "_clock", lambda: ahora[0])
    with LaboratorioHttp() as lab:
        token = _objetivo_publico_en_laboratorio(plataforma, monkeypatch, lab, dias=1)

        def conectar_con_caducidad(
            direccion: object, timeout: object = None, *a: object, **k: object
        ) -> socket.socket:
            # La declaración de un día caduca mientras la conexión se establece.
            ahora[0] = base + timedelta(days=2)
            return original(direccion, timeout, *a, **k)  # type: ignore[arg-type]

        monkeypatch.setattr(socket, "create_connection", conectar_con_caducidad)
        with pytest.raises(CambioDnsError, match="política de destinos"):
            _ejecutar(plataforma, token, lab)

    assert lab.peticiones == 0
    # La caducidad observada queda anotada una sola vez, en el mismo flujo que la rechazó.
    assert len(_eventos(plataforma, "pruebas.autorizacion_caducada")) == 1


# ----- Comprobaciones dentro de la conexión TLS ------------------------------------------------------------


def test_una_revocacion_antes_del_handshake_tls_no_envia_el_clienthello(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = socket.create_connection
    revocada = threading.Event()

    def politica(_direcciones: frozenset[str]) -> None:
        if revocada.is_set():
            raise PoliticaDestinoError("la autorización fue revocada")

    def conectar_con_revocacion(
        direccion: object, timeout: object = None, *a: object, **k: object
    ) -> socket.socket:
        revocada.set()
        return original(direccion, timeout, *a, **k)  # type: ignore[arg-type]

    with _Registrador() as registrador:
        origen = normalizar_origen(f"https://127.0.0.1:{registrador.puerto}")
        cliente_http = ClienteHttp(
            origen,
            2.0,
            resolver=_loopback,
            contexto_tls=ssl.create_default_context(),
            politica=politica,
        )
        cliente_http.fijar_direcciones()
        monkeypatch.setattr(socket, "create_connection", conectar_con_revocacion)
        with pytest.raises(CambioDnsError, match="política de destinos"):
            cliente_http.enviar("GET", "/", None, Sesion())

    # Se abrió la conexión TCP, pero ningún byte de TLS salió hacia el destino.
    assert registrador.recibido == b""


def test_una_revocacion_tras_el_handshake_no_envia_la_peticion(
    certificado: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    revocada = threading.Event()
    handshake_original = ssl.SSLSocket.do_handshake

    def handshake_y_revocacion(self: ssl.SSLSocket, *args: object, **kwargs: object) -> None:
        handshake_original(self, *args, **kwargs)  # type: ignore[arg-type]
        # Solo el cliente: el servidor de laboratorio también usa SSLSocket y no debe activar la revocación.
        if not self.server_side:
            revocada.set()

    def politica(_direcciones: frozenset[str]) -> None:
        if revocada.is_set():
            raise PoliticaDestinoError("la autorización fue revocada")

    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        contexto = ssl.create_default_context(cafile=str(certificado[0]))
        cliente_http = ClienteHttp(
            normalizar_origen(lab.origen),
            5.0,
            resolver=_loopback,
            contexto_tls=contexto,
            politica=politica,
        )
        cliente_http.fijar_direcciones()
        monkeypatch.setattr(ssl.SSLSocket, "do_handshake", handshake_y_revocacion)
        with pytest.raises(CambioDnsError, match="política de destinos"):
            cliente_http.enviar("GET", "/", None, Sesion())

    assert lab.peticiones == 0


def test_el_informe_tls_no_se_conecta_si_la_revocacion_llega_tras_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    revocada = threading.Event()

    def politica(_direcciones: frozenset[str]) -> None:
        if revocada.is_set():
            raise PoliticaDestinoError("la autorización fue revocada")

    original_direccion = ClienteHttp._direccion_vigilada

    def direccion_con_revocacion(self: ClienteHttp) -> str | None:
        resultado = original_direccion(self)
        revocada.set()
        return resultado

    cliente_http = ClienteHttp(
        normalizar_origen("https://127.0.0.1:9"),
        1.0,
        resolver=_loopback,
        politica=politica,
    )
    cliente_http.fijar_direcciones()
    monkeypatch.setattr(ClienteHttp, "_direccion_vigilada", direccion_con_revocacion)
    monkeypatch.setattr(socket, "create_connection", _prohibido_conectar)
    with pytest.raises(CambioDnsError, match="política de destinos"):
        cliente_http.informe_tls()


# ----- Regresiones: el plazo total y el corte TLS ----------------------------------------------------------


def test_el_plazo_total_corta_el_handshake_aunque_la_conexion_haya_consumido_parte_del_plazo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Antes el socket se separaba al envolverlo: el plazo no alcanzaba el handshake y la suma de conexión y
    # handshake llegaba a unos 0,9 s con un plazo de 0,5 s. Ahora el socket TLS se registra antes de negociar.
    original = socket.create_connection

    def conexion_lenta(
        direccion: object, timeout: object = None, *a: object, **k: object
    ) -> socket.socket:
        time.sleep(0.4)
        return original(direccion, timeout, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(socket, "create_connection", conexion_lenta)
    with (
        plazo_tls._Servidor("mudo_tls") as servidor,
        plazo_tls._cliente_hacia(servidor, https=True) as cliente_http,
    ):
        inicio = time.perf_counter()
        respuesta = cliente_http.enviar("GET", "/", None, Sesion())
        transcurrido = time.perf_counter() - inicio

    assert respuesta.error == cliente.MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 0.8


def test_cortar_un_socket_tls_no_anula_su_objeto_tls() -> None:
    # SSLSocket.shutdown anula su objeto TLS antes de cortar. Un envío que llegara en ese instante escribiría
    # datos sin cifrar. _cortar debe cortar el transporte y dejar el objeto TLS intacto.
    a, b = socket.socketpair()
    tls = ssl.create_default_context().wrap_socket(
        a, server_hostname="localhost", do_handshake_on_connect=False
    )
    try:
        objeto_tls = tls._sslobj  # type: ignore[attr-defined]
        assert objeto_tls is not None
        cliente._cortar(tls)
        assert tls._sslobj is objeto_tls  # type: ignore[attr-defined]
    finally:
        tls.close()
        b.close()


def test_un_socket_comun_sigue_cortandose_con_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    # Regresión: el corte de sockets sin TLS sigue usando shutdown tal cual.
    cortados: list[int] = []

    class _SocketFalso:
        def shutdown(self, como: int) -> None:
            cortados.append(como)

    cliente._cortar(_SocketFalso())  # type: ignore[arg-type]
    assert cortados == [socket.SHUT_RDWR]
