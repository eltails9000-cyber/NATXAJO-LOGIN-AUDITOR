"""Concurrencia de la interfaz gráfica: cliente lento, peticiones en paralelo y límite de sesiones.

El servidor real atiende cada petición en un hilo. Las pruebas de servidor usan `serve_forever` en un
hilo auxiliar y clientes HTTP reales; la de límite de sesiones lanza inicios simultáneos sobre el mismo
`GuiApp`. Ninguna depende de tiempos justos: los umbrales son holgados frente al tiempo de espera de 10 s.
"""

from __future__ import annotations

import socket
import threading
import time
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest

from natxajo_auditor.interfaces.gui import app as app_module
from natxajo_auditor.interfaces.gui.app import GuiApp, WebSession
from natxajo_auditor.interfaces.gui.http_security import GuiError
from natxajo_auditor.interfaces.gui.server import GuiServer
from natxajo_auditor.kernel.kernel import Kernel
from tests.gui_cliente import ClienteGui
from tests.test_gui_acciones import admin, mundo  # noqa: F401  (fixtures reutilizadas)


@pytest.fixture
def servidor_en_hilos(mundo: Kernel) -> Iterator[GuiServer]:  # noqa: F811
    servidor = GuiServer(0, mundo)
    hilo = threading.Thread(target=servidor.serve_forever, daemon=True)
    hilo.start()
    try:
        yield servidor
    finally:
        servidor.shutdown()
        hilo.join(10)
        servidor.server_close()


def _pedir(servidor: GuiServer, ruta: str, *, timeout: float = 5.0) -> int:
    with urllib.request.urlopen(f"{servidor.url}{ruta.lstrip('/')}", timeout=timeout) as respuesta:
        return int(respuesta.status)


def test_un_cliente_parado_no_bloquea_a_otro(servidor_en_hilos: GuiServer) -> None:
    # Socket abierto que envía una petición incompleta y no envía nada más: el manejador de esa
    # conexión espera hasta su tiempo de espera (10 s). Otro cliente debe ser atendido ya.
    parado = socket.create_connection(("127.0.0.1", servidor_en_hilos.server_port))
    try:
        parado.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        inicio = time.monotonic()
        assert _pedir(servidor_en_hilos, "/api/sesion", timeout=5.0) == 200
        assert time.monotonic() - inicio < 3.0
    finally:
        parado.close()


def test_peticiones_simultaneas_de_visitantes_nuevos_no_fallan(
    servidor_en_hilos: GuiServer,
) -> None:
    # Sin cookie, cada petición crea una sesión de visitante. Las creaciones concurrentes no deben
    # romper el diccionario de sesiones (antes podía cambiar de tamaño durante una iteración).
    with ThreadPoolExecutor(max_workers=12) as grupo:
        estados = list(grupo.map(lambda _: _pedir(servidor_en_hilos, "/"), range(36)))
    assert estados == [200] * 36


def test_el_limite_de_sesiones_no_se_supera_con_inicios_simultaneos(
    mundo: Kernel,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Con un límite de 3 plazas y 10 inicios que comprueban a la vez, solo 3 pueden admitirse.
    # Sin la reserva de plaza, todos verían la misma plaza libre y entrarían los 10.
    monkeypatch.setattr(app_module, "WEB_SESSION_LIMIT", 3)
    aplicacion = GuiApp(mundo, 0)
    barrera = threading.Barrier(10)

    def intentar_inicio(_: int) -> bool:
        barrera.wait()
        try:
            aplicacion._admit(WebSession(sid="sesion-prueba", csrf="ficha-prueba"))
        except GuiError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=10) as grupo:
        admitidos = sum(grupo.map(intentar_inicio, range(10)))
    assert admitidos == 3


def test_soltar_una_plaza_permite_otro_inicio(
    mundo: Kernel,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module, "WEB_SESSION_LIMIT", 1)
    aplicacion = GuiApp(mundo, 0)
    aplicacion._admit(WebSession(sid="a", csrf="a"))
    with pytest.raises(GuiError):
        aplicacion._admit(WebSession(sid="b", csrf="b"))
    aplicacion._soltar_plaza()
    aplicacion._admit(WebSession(sid="c", csrf="c"))


def test_la_limpieza_rechaza_campos_desconocidos(admin: ClienteGui) -> None:  # noqa: F811
    # Regresión: la limpieza aceptaba cualquier campo, a diferencia del resto de acciones de
    # mantenimiento. Un campo que no existe debe rechazarse antes de tocar ningún archivo.
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/mantenimiento/limpiar",
        datos={"horas": 24, "confirmado": True, "directorio": "/tmp"},
    )
    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"
