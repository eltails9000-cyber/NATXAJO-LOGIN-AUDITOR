"""Plazo total de una petición HTTP: cabeceras y cuerpo, no solo cada operación de socket.

Sin red: la conexión es falsa. La conexión bloqueada espera a que el temporizador corte su socket; si el
corte no ocurriera, la espera de la prueba termina sola a los 5 s y la prueba falla.
"""

from __future__ import annotations

import threading
import time

import pytest

from natxajo_auditor.pruebas.cliente import ClienteHttp, Sesion
from natxajo_auditor.pruebas.objetivos import normalizar_origen

ORIGEN = normalizar_origen("http://127.0.0.1:8080")
MOTIVO_PLAZO = "tiempo máximo de la petición agotado"


class _SocketFalso:
    def __init__(self) -> None:
        self.cortado = threading.Event()

    def shutdown(self, _como: int) -> None:
        self.cortado.set()


class _ConexionBloqueada:
    """Simula un servidor que no responde: la lectura de cabeceras no termina hasta que se corta el socket."""

    def __init__(self) -> None:
        self.sock = _SocketFalso()

    def request(self, metodo: str, destino: str, body: bytes | None = None, **_: object) -> None:
        return None

    def getresponse(self) -> object:
        # Espera de seguridad: si el corte no ocurre, la prueba falla en lugar de quedarse colgada.
        self.sock.cortado.wait(5)
        raise ConnectionResetError("conexión cortada")

    def close(self) -> None:
        return None


class _RespuestaRapida:
    status = 200

    class _Cabeceras:
        def get_all(self, nombre: str) -> list[str]:
            return []

    headers = _Cabeceras()

    def read(self, cantidad: int) -> bytes:
        return b"Bienvenido"

    def getheader(self, nombre: str) -> str | None:
        return None

    def getheaders(self) -> list[tuple[str, str]]:
        return []


class _ConexionRapida:
    sock = None

    def request(self, metodo: str, destino: str, body: bytes | None = None, **_: object) -> None:
        return None

    def getresponse(self) -> _RespuestaRapida:
        return _RespuestaRapida()

    def close(self) -> None:
        return None


def _cliente(monkeypatch: pytest.MonkeyPatch, conexion: object, timeout_s: float) -> ClienteHttp:
    cliente = ClienteHttp(ORIGEN, timeout_s, resolver=lambda host, puerto: frozenset({"127.0.0.1"}))
    cliente.fijar_direcciones()
    monkeypatch.setattr(cliente, "_conexion", lambda direccion: conexion)
    return cliente


def test_una_conexion_bloqueada_termina_al_cumplirse_el_plazo_total(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cliente = _cliente(monkeypatch, _ConexionBloqueada(), timeout_s=0.2)

    inicio = time.perf_counter()
    respuesta = cliente.enviar("GET", "/", None, Sesion())
    transcurrido = time.perf_counter() - inicio

    assert respuesta.error == MOTIVO_PLAZO
    # Cerca del plazo, no a los 5 s de la espera de seguridad.
    assert transcurrido < 3.0


def test_una_respuesta_dentro_del_plazo_no_se_marca_como_expirada(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cliente = _cliente(monkeypatch, _ConexionRapida(), timeout_s=2.0)

    respuesta = cliente.enviar("GET", "/", None, Sesion())

    assert respuesta.error is None
    assert respuesta.codigo == 200
    assert respuesta.cuerpo == "Bienvenido"


def test_el_plazo_no_se_aplica_a_un_socket_que_ya_no_existe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Una conexión sin socket (fallo antes de conectar) no debe romper el temporizador al expirar.
    class _SinSocket(_ConexionBloqueada):
        def __init__(self) -> None:
            self.sock = None

        def getresponse(self) -> object:
            time.sleep(0.3)
            raise ConnectionResetError("sin socket")

    cliente = _cliente(monkeypatch, _SinSocket(), timeout_s=0.1)

    respuesta = cliente.enviar("GET", "/", None, Sesion())

    assert respuesta.error == MOTIVO_PLAZO
