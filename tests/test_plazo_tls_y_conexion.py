"""Plazo total que cubre también la conexión, el handshake TLS y la lectura del cuerpo (fase 6, F6-3).

Hallazgos que estas pruebas fijan:
- CPython ya acota el handshake TLS con el timeout del socket, pero solo desde que la conexión existe.
- Si el temporizador del plazo salta mientras la conexión todavía se establece, el socket no estaba
  registrado. La lectura posterior del cuerpo no tenía entonces ningún plazo total: podía durar lo que
  durara el servidor. Las pruebas de conexión lenta reproducen ese caso con un retraso determinista.

El resto usa servidores locales reales (solo loopback, sin terceros).
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Self

import pytest

from natxajo_auditor.pruebas import cliente as modulo_cliente
from natxajo_auditor.pruebas.cliente import MOTIVO_PLAZO_AGOTADO, ClienteHttp, Sesion, _PlazoTotal
from natxajo_auditor.pruebas.objetivos import normalizar_origen

TIMEOUT_S = 0.5
# El servidor deja de enviar tras este tiempo. Si una prueba llegara hasta aquí, el plazo no habría actuado.
DURACION_SERVIDOR_S = 4.0


class _Servidor:
    """Servidor local de loopback con tres modos:

    - "goteo_tls": cabecera de registro TLS que anuncia un registro enorme, luego un byte cada 0,1 s.
    - "mudo_tls": acepta la conexión y no responde nunca al ClientHello.
    - "goteo_http": cabeceras HTTP con un cuerpo grande, luego un byte cada 0,1 s.

    En los modos de goteo ningún recv se queda sin datos durante más de 0,1 s, así que el timeout por
    operación nunca salta: solo un plazo total puede cortar la espera.
    """

    def __init__(self, modo: str) -> None:
        self._modo = modo
        self._escucha = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._escucha.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._escucha.bind(("127.0.0.1", 0))
        self._escucha.listen(4)
        self.puerto: int = self._escucha.getsockname()[1]
        self._hilo = threading.Thread(target=self._atender, daemon=True)

    def _atender(self) -> None:
        try:
            conexion, _ = self._escucha.accept()
        except OSError:
            return
        with conexion:
            inicio = time.monotonic()
            try:
                if self._modo == "mudo_tls":
                    while time.monotonic() - inicio < DURACION_SERVIDOR_S:
                        time.sleep(0.05)
                    return
                if self._modo == "goteo_tls":
                    conexion.sendall(bytes([0x16, 0x03, 0x03, 0x40, 0x00]))
                    relleno = b"\x00"
                else:
                    conexion.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                        b"Content-Length: 100000\r\nConnection: close\r\n\r\n"
                    )
                    relleno = b"x"
                while time.monotonic() - inicio < DURACION_SERVIDOR_S:
                    conexion.sendall(relleno)
                    time.sleep(0.1)
            except OSError:
                return

    def __enter__(self) -> Self:
        self._hilo.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._escucha.close()


@contextmanager
def _cliente_hacia(servidor: _Servidor, *, https: bool) -> Iterator[ClienteHttp]:
    esquema = "https" if https else "http"
    origen = normalizar_origen(f"{esquema}://127.0.0.1:{servidor.puerto}")
    cliente = ClienteHttp(
        origen,
        TIMEOUT_S,
        resolver=lambda host, puerto: frozenset({"127.0.0.1"}),
        contexto_tls=ssl.create_default_context(),
    )
    cliente.fijar_direcciones()
    yield cliente


@contextmanager
def _conexion_lenta(retardo_s: float) -> Iterator[None]:
    """La conexión TCP tarda `retardo_s` segundos en establecerse, como en una red lenta."""
    original: Callable[..., socket.socket] = socket.create_connection

    def lenta(direccion: Any, timeout: Any = None, *args: Any, **kwargs: Any) -> socket.socket:
        time.sleep(retardo_s)
        return original(direccion, timeout, *args, **kwargs)

    socket.create_connection = lenta  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.create_connection = original  # type: ignore[assignment]


def test_el_informe_tls_termina_al_cumplirse_el_plazo_con_el_servidor_mudo() -> None:
    with _Servidor("mudo_tls") as servidor, _cliente_hacia(servidor, https=True) as cliente:
        inicio = time.perf_counter()
        informe = cliente.informe_tls()
        transcurrido = time.perf_counter() - inicio

    assert informe.motivo == MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 2.0


@pytest.mark.parametrize("operacion", ["informe", "peticion"])
def test_el_plazo_corta_el_handshake_aunque_cortar_el_socket_no_despierte_la_espera(
    operacion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """En Windows, `shutdown` desde otro hilo no despierta una espera en curso. Se imita anulando el corte."""
    monkeypatch.setattr(modulo_cliente, "_cortar", lambda _sock: None)
    with (
        _Servidor("mudo_tls") as servidor,
        _cliente_hacia(servidor, https=True) as cliente,
        _conexion_lenta(0.4),
    ):
        inicio = time.perf_counter()
        if operacion == "informe":
            motivo = cliente.informe_tls().motivo
        else:
            motivo = cliente.enviar("GET", "/", None, Sesion()).error
        transcurrido = time.perf_counter() - inicio

    assert motivo == MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 0.8


@pytest.mark.parametrize("operacion", ["informe", "peticion"])
@pytest.mark.parametrize("aviso", [ssl.SSLWantReadError, ssl.SSLWantWriteError, TimeoutError])
def test_todas_las_formas_de_avisar_del_tiempo_agotado_dan_el_mismo_motivo(
    aviso: type[OSError], operacion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Visto en Windows con una máquina lenta: el plazo vencido llegaba como «error TLS (SSLWantReadError)»."""

    def agotado(*_args: object, **_kwargs: object) -> None:
        raise aviso("tiempo agotado")

    monkeypatch.setattr(ssl.SSLSocket, "do_handshake", agotado)
    with _Servidor("mudo_tls") as servidor, _cliente_hacia(servidor, https=True) as cliente:
        if operacion == "informe":
            motivo = cliente.informe_tls().motivo
        else:
            motivo = cliente.enviar("GET", "/", None, Sesion()).error

    assert motivo == MOTIVO_PLAZO_AGOTADO


def test_el_informe_tls_no_suma_la_conexion_y_el_handshake_por_encima_del_plazo() -> None:
    # Con la conexión retrasada 1 s, el plazo de 0,5 s ya se ha cumplido al establecerse. Sin registro
    # previo, el handshake tendría otros 0,5 s y el total pasaría de 1,5 s.
    with (
        _Servidor("mudo_tls") as servidor,
        _cliente_hacia(servidor, https=True) as cliente,
        _conexion_lenta(1.0),
    ):
        inicio = time.perf_counter()
        informe = cliente.informe_tls()
        transcurrido = time.perf_counter() - inicio

    assert informe.motivo == MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 1.3


def test_una_peticion_https_termina_al_cumplirse_el_plazo_con_el_cuerpo_goteando() -> None:
    with _Servidor("goteo_tls") as servidor, _cliente_hacia(servidor, https=True) as cliente:
        inicio = time.perf_counter()
        respuesta = cliente.enviar("GET", "/", None, Sesion())
        transcurrido = time.perf_counter() - inicio

    assert respuesta.error == MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 2.0


def test_una_peticion_http_con_conexion_lenta_no_pierde_el_plazo_del_cuerpo() -> None:
    # La conexión tarda 0,7 s, más que el plazo: el temporizador salta antes de que exista el socket.
    # Sin registro al abrirlo, el cuerpo que gotea después no tendría límite.
    with (
        _Servidor("goteo_http") as servidor,
        _cliente_hacia(servidor, https=False) as cliente,
        _conexion_lenta(0.7),
    ):
        inicio = time.perf_counter()
        respuesta = cliente.enviar("GET", "/", None, Sesion())
        transcurrido = time.perf_counter() - inicio

    assert respuesta.error == MOTIVO_PLAZO_AGOTADO
    assert transcurrido < 2.0


def test_el_informe_tls_no_deja_temporizadores_vivos() -> None:
    antes = set(threading.enumerate())
    with _Servidor("mudo_tls") as servidor, _cliente_hacia(servidor, https=True) as cliente:
        cliente.informe_tls()

    # El temporizador se cancela al cerrar el plazo: su hilo termina pronto y no queda en segundo plano.
    nuevos = [h for h in threading.enumerate() if h not in antes and isinstance(h, threading.Timer)]
    limite = time.monotonic() + 2.0
    while any(h.is_alive() for h in nuevos) and time.monotonic() < limite:
        time.sleep(0.05)
    assert not any(h.is_alive() for h in nuevos)


class _SocketFalso:
    def __init__(self) -> None:
        self.cortado = False

    def settimeout(self, segundos: float) -> None:
        assert segundos > 0

    def shutdown(self, _como: int) -> None:
        self.cortado = True


def test_un_socket_registrado_despues_del_plazo_se_corta_en_el_acto() -> None:
    plazo = _PlazoTotal(0.05)
    plazo.iniciar()
    time.sleep(0.2)
    assert plazo.expirado.is_set()

    tardio = _SocketFalso()
    plazo.registrar(tardio)  # type: ignore[arg-type]
    plazo.cerrar()

    assert tardio.cortado


def test_un_plazo_cerrado_no_toca_los_sockets_que_su_dueno_ya_cerro() -> None:
    plazo = _PlazoTotal(0.1)
    plazo.iniciar()
    registrado = _SocketFalso()
    plazo.registrar(registrado)  # type: ignore[arg-type]
    plazo.cerrar()

    time.sleep(0.3)

    assert not plazo.expirado.is_set()
    assert not registrado.cortado


def test_un_plazo_que_no_se_cumple_no_corta_nada() -> None:
    plazo = _PlazoTotal(5.0)
    plazo.iniciar()
    sano = _SocketFalso()
    plazo.registrar(sano)  # type: ignore[arg-type]
    plazo.cerrar()

    assert not plazo.expirado.is_set()
    assert not sano.cortado
