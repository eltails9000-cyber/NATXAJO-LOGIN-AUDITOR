"""Cuerpos truncados y límites de las cookies del motor HTTP. Sin red: la conexión se sustituye por una
falsa que devuelve un cuerpo de tamaño conocido."""

from __future__ import annotations

import pytest

from natxajo_auditor.pruebas.clasificacion import clasificar
from natxajo_auditor.pruebas.cliente import (
    MAX_BYTES_COOKIES,
    MAX_COOKIES_SESION,
    MAX_CUERPO_BYTES,
    MAX_VALOR_COOKIE,
    ClienteHttp,
    Respuesta,
    Sesion,
    _procesar_cookies,
)
from natxajo_auditor.pruebas.modelo import Observado, ReglasRespuesta
from natxajo_auditor.pruebas.objetivos import normalizar_origen

ORIGEN = normalizar_origen("http://127.0.0.1:8080")
REGLAS = ReglasRespuesta(
    exito=("Bienvenido",),
    fallo=("Credenciales incorrectas",),
    bloqueo=(),
    ruta_login="/login",
)


class _CabecerasFalsas:
    def get_all(self, nombre: str) -> list[str]:
        return []


class _RespuestaFalsa:
    status = 200
    headers = _CabecerasFalsas()

    def __init__(self, cuerpo: bytes) -> None:
        self._cuerpo = cuerpo
        self._pos = 0

    def read(self, cantidad: int) -> bytes:
        trozo = self._cuerpo[self._pos : self._pos + cantidad]
        self._pos += len(trozo)
        return trozo

    def getheader(self, nombre: str) -> str | None:
        return "text/html" if nombre == "Content-Type" else None

    def getheaders(self) -> list[tuple[str, str]]:
        return [("Content-Type", "text/html")]


class _ConexionFalsa:
    def __init__(self, cuerpo: bytes) -> None:
        self._cuerpo = cuerpo

    def request(self, metodo: str, destino: str, body: bytes | None = None, **_: object) -> None:
        return None

    def getresponse(self) -> _RespuestaFalsa:
        return _RespuestaFalsa(self._cuerpo)

    def close(self) -> None:
        return None


def _cliente_que_devuelve(monkeypatch: pytest.MonkeyPatch, cuerpo: bytes) -> ClienteHttp:
    cliente = ClienteHttp(ORIGEN, 5.0, resolver=lambda host, puerto: frozenset({"127.0.0.1"}))
    cliente.fijar_direcciones()
    monkeypatch.setattr(cliente, "_conexion", lambda direccion: _ConexionFalsa(cuerpo))
    return cliente


# ----- Cuerpos truncados -----------------------------------------------------------------------


def test_un_cuerpo_del_tamano_exacto_del_limite_no_se_marca_truncado(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cliente = _cliente_que_devuelve(monkeypatch, b"x" * MAX_CUERPO_BYTES)

    respuesta = cliente.enviar("GET", "/", None, Sesion())

    assert respuesta.truncada is False
    assert len(respuesta.cuerpo) == MAX_CUERPO_BYTES


def test_un_cuerpo_mayor_que_el_limite_se_marca_truncado_y_se_acota(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cliente = _cliente_que_devuelve(monkeypatch, b"x" * (MAX_CUERPO_BYTES + 500))

    respuesta = cliente.enviar("GET", "/", None, Sesion())

    assert respuesta.truncada is True
    assert len(respuesta.cuerpo) == MAX_CUERPO_BYTES


def _respuesta(codigo: int, cuerpo: str, *, truncada: bool = False) -> Respuesta:
    return Respuesta(
        codigo=codigo,
        ubicacion=None,
        cuerpo=cuerpo,
        duracion_ms=1,
        cookies=(),
        truncada=truncada,
    )


def test_un_2xx_sin_marcador_en_un_cuerpo_truncado_no_se_da_por_ausente() -> None:
    # El marcador puede estar en la parte que no se leyó: el motivo debe decirlo.
    observado, motivo = clasificar(_respuesta(200, "relleno", truncada=True), REGLAS)

    assert observado is Observado.INCONSISTENTE
    assert "256 KiB" in motivo
    assert "límite de lectura" in motivo


def test_un_2xx_sin_marcador_y_sin_truncar_conserva_su_motivo() -> None:
    observado, motivo = clasificar(_respuesta(200, "relleno"), REGLAS)

    assert observado is Observado.INCONSISTENTE
    assert motivo == "respuesta 2xx sin marcador de éxito ni de fallo"


def test_un_marcador_de_exito_visible_sigue_siendo_aceptada_aunque_el_cuerpo_se_trunque() -> None:
    observado, _ = clasificar(_respuesta(200, "Bienvenido", truncada=True), REGLAS)

    assert observado is Observado.ACEPTADA


# ----- Límites de las cookies reenviadas ----------------------------------------------------------


def test_el_numero_de_cookies_reenviadas_tiene_tope_y_el_informe_las_lista_todas() -> None:
    sesion = Sesion()
    lineas = [f"c{i}=v{i}; Path=/" for i in range(MAX_COOKIES_SESION + 8)]

    infos = _procesar_cookies(lineas, sesion)

    assert len(sesion.valores) == MAX_COOKIES_SESION
    assert len(infos) == MAX_COOKIES_SESION + 8


def test_una_cookie_con_valor_demasiado_grande_no_se_reenvia_pero_si_se_informa() -> None:
    sesion = Sesion()

    infos = _procesar_cookies([f"grande={'x' * (MAX_VALOR_COOKIE + 1)}; Path=/"], sesion)

    assert "grande" not in sesion.valores
    assert [info.nombre for info in infos] == ["grande"]


def test_el_total_de_las_cookies_reenviadas_tiene_tope() -> None:
    sesion = Sesion()
    valor = "v" * 3000

    _procesar_cookies([f"a={valor}", f"b={valor}", f"c={valor}"], sesion)

    assert list(sesion.valores) == ["a", "b"]
    total = sum(len(nombre) + len(texto) for nombre, texto in sesion.valores.items())
    assert total <= MAX_BYTES_COOKIES


def test_una_cookie_ya_guardada_se_actualiza_aunque_el_tope_este_lleno() -> None:
    sesion = Sesion()
    _procesar_cookies([f"c{i}=v{i}" for i in range(MAX_COOKIES_SESION)], sesion)

    _procesar_cookies(["c0=nuevo"], sesion)

    assert sesion.valores["c0"] == "nuevo"
    assert len(sesion.valores) == MAX_COOKIES_SESION
