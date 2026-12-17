"""Equivalencia de la autorización de objetivos entre CLI, terminal y GUI.

Cada interfaz recibe su propia plataforma: misma configuración, mismo administrador, misma resolución de
nombres y su propio laboratorio. Las operaciones se hacen siempre por la interfaz. Lo que se compara es lo
que queda: lo que devuelve cada una, el estado del servicio, las direcciones verificadas, las peticiones al
laboratorio y los tipos de evento de auditoría. El texto de cada mensaje no se compara, salvo cuando la
operación debe rechazarse: entonces se exige que el rechazo exista y diga lo mismo que el servicio.

Ningún host público se contacta: los nombres públicos se resuelven con una tabla fija y su verificación DNS
usa un TXT inyectado. La verificación HTTP usa el laboratorio local con certificado propio.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import ssl
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final, cast
from urllib.parse import urlencode

import pytest

from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.gui_cliente import PORT, ClienteGui
from tests.laboratorio_http import (
    Escenario,
    LaboratorioHttp,
    OpensslNoDisponible,
    generar_certificado,
)
from tests.test_equivalencia_interfaces import _plataforma, _terminal

INTERFACES: Final = ("cli", "terminal", "gui")
AUTORIZACION: Final = "Laboratorio local: propietario de prueba"
REFERENCIA: Final = "Ticket LAB-1234"
MOTIVO: Final = "Laboratorio aprobado por el responsable de seguridad"
REVOCACION: Final = "Revocada por el responsable durante la prueba"
OPERADOR: Final = "operador-prueba"
CLAVE_OPERADOR: Final = "contraseña-de-operador-9"
ORIGEN_PUBLICO: Final = "https://app.ejemplo.test"
ORIGEN_CANONICO: Final = "https://app.ejemplo.test:443"
ORIGEN_PRIVADO: Final = "https://127.0.0.1:8443"
DIRECCION_PUBLICA: Final = "8.8.8.8"
NOMBRE_DNS: Final = "_natxajo-verificacion.app.ejemplo.test"
METODO_DNS: Final = "dns_txt"
METODO_HTTP: Final = "http_token"
EVIDENCIA: Final = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
OTRO_ORIGEN_PRIVADO: Final = "https://127.0.0.1:9443"
# La vigencia por defecto es la de la configuración (30 días). Sin dias, las tres interfaces la aplican igual.
VIGENCIA_POR_DEFECTO: Final = 30
SIN_DECLARACION: Final = {
    "estado": "sin_declaracion",
    "referencia": None,
    "verificacion": None,
    "vigencia_dias": None,
    "evidencia_sha256": None,
}
SIN_VERIFICACION: Final = {
    "estado": "sin_verificacion",
    "referencia": REFERENCIA,
    "verificacion": None,
    "vigencia_dias": VIGENCIA_POR_DEFECTO,
    "evidencia_sha256": None,
}
EVENTOS_RECORRIDO: Final = (
    "pruebas.objetivo_registrado",
    "pruebas.autorizacion_declarada",
    "pruebas.verificacion_iniciada",
    "pruebas.autorizacion_verificada",
    "pruebas.autorizacion_revocada",
)
# En la terminal, instrucciones y desafío aparecen como líneas. Los campos que llevan el token se
# sustituyen en la comparación, porque cada plataforma genera el suyo.
CAMPOS_PUBLICADOS: Final = ("valor", "cuerpo")
PATRON_DESAFIO = re.compile(r"^Desafío (\S+) para (\S+) \((\w+)\), válido hasta", re.MULTILINE)
PATRON_INSTRUCCION = re.compile(r"^  (\w+): (.+)$", re.MULTILINE)


class _Rechazado(Exception):
    """La interfaz no hizo la operación y lo dijo. El mensaje es el que muestra, sin prefijos."""


@dataclass(frozen=True)
class _Inicio:
    desafio_id: str
    instrucciones: dict[str, str]
    publicado: str


def _si(valor: bool) -> str:
    return "sí" if valor else "no"


def _ruta(valor: object) -> str:
    texto = str(valor)
    return "" if texto in ("", "/") else texto


def _alta(origen: object, ruta: object, declarada: object) -> dict[str, object]:
    return {"origen": str(origen), "ruta": _ruta(ruta), "declarada": bool(declarada)}


def _vigencia_dias(declarada: object, expira: object) -> int | None:
    """Días de vigencia de una declaración. Cada interfaz muestra su propia hora, así que se compara la
    duración entre la declaración y su caducidad, nunca la hora absoluta."""
    if declarada is None or expira is None:
        return None
    segundos = (
        datetime.fromisoformat(str(expira)) - datetime.fromisoformat(str(declarada))
    ).total_seconds()
    assert segundos % 86400 == 0, (declarada, expira)
    return int(segundos // 86400)


def _estado(
    estado: object,
    referencia: object,
    verificacion: object,
    *,
    declarada: object = None,
    expira: object = None,
    evidencia: object = None,
) -> dict[str, object]:
    if isinstance(verificacion, Mapping):
        verificacion = {
            "metodo": verificacion["metodo"],
            "direcciones": list(cast(Sequence[object], verificacion["direcciones"])),
        }
    return {
        "estado": str(estado),
        "referencia": referencia,
        "verificacion": verificacion if verificacion else None,
        "vigencia_dias": _vigencia_dias(declarada, expira),
        "evidencia_sha256": None if evidencia in (None, "") else str(evidencia),
    }


def _verificado(datos: Mapping[str, Any]) -> dict[str, object]:
    return {
        "origen": str(datos["origen"]),
        "metodo": str(datos["metodo"]),
        "direcciones": list(datos["direcciones"]),
    }


def _mensaje_de_error(salida: str, errores: str) -> str:
    """Sin --json la CLI escribe el error en los errores. Con --json lo escribe en la salida, como JSON."""
    if errores.strip():
        return errores.strip().removeprefix("natxajo: ")
    with contextlib.suppress(ValueError, KeyError, TypeError):
        return str(json.loads(salida)["error"])
    return salida.strip()


def _normalizar(instrucciones: Mapping[str, object]) -> tuple[dict[str, str], str]:
    publicado = next(str(instrucciones[c]) for c in CAMPOS_PUBLICADOS if c in instrucciones)
    normales = {
        clave: ("<token>" if clave in CAMPOS_PUBLICADOS else str(valor))
        for clave, valor in instrucciones.items()
    }
    return normales, publicado


# ----- Interfaz de prueba ----------------------------------------------------------------------


class _Interfaz:
    """Hace cada operación por una interfaz y devuelve lo que esa interfaz muestra, ya normalizado."""

    def __init__(
        self, nombre: str, kernel: Kernel, usuario: str, clave: str, app: GuiApp | None
    ) -> None:
        self.nombre = nombre
        self.kernel = kernel
        self._usuario = usuario
        self._clave = clave
        self._cliente: ClienteGui | None = None
        if app is not None:
            cliente = ClienteGui(app)
            entrada = cliente.entrar(usuario, clave)
            assert entrada.estado == 200, entrada.cuerpo
            self._cliente = cliente

    def _cli(self, argv: Sequence[str]) -> dict[str, Any]:
        salida, errores = io.StringIO(), io.StringIO()
        codigo = ejecutar_cli(
            self.kernel,
            [*argv, "--usuario", self._usuario, "--json"],
            salida=salida,
            errores=errores,
            entrada=io.StringIO(""),
            leer_contrasena=lambda _pregunta: self._clave,
        )
        if codigo != 0:
            raise _Rechazado(_mensaje_de_error(salida.getvalue(), errores.getvalue()))
        return cast(dict[str, Any], json.loads(salida.getvalue()))

    def _terminal(self, opcion: str, respuestas: Sequence[str]) -> list[str]:
        """Opción del submenú de pruebas HTTP con sus respuestas. Lanza si la terminal rechazó la operación."""
        terminal = _terminal(
            self.kernel, [self._usuario, "34", opcion, *respuestas, "0"], [self._clave, self._clave]
        )
        for linea in terminal.lineas:
            if linea.startswith("Error: "):
                raise _Rechazado(linea.removeprefix("Error: "))
            if linea in ("Operación cancelada", "Opción no disponible para su cuenta"):
                raise _Rechazado(linea)
        # Si una respuesta no encaja con el orden de la terminal, la siguiente llega al menú: es un error
        # de la prueba, no un rechazo de la interfaz.
        assert not any("Opción no válida" in linea for linea in terminal.lineas), terminal.texto
        return terminal.lineas

    def _gui(
        self, metodo: str, ruta: str, datos: Mapping[str, object] | None = None
    ) -> dict[str, Any]:
        """Envía la petición como la página: si el servidor pide reautenticación, la pide y repite."""
        assert self._cliente is not None
        respuesta = self._cliente.pedir(metodo, ruta, datos=datos)
        if respuesta.codigo == "reautenticacion_requerida":
            reautenticacion = self._cliente.pedir(
                "POST", "/api/sesion/reautenticar", datos={"contrasena": self._clave}
            )
            assert reautenticacion.estado == 200, reautenticacion.cuerpo
            respuesta = self._cliente.pedir(metodo, ruta, datos=datos)
        if respuesta.estado != 200:
            raise _Rechazado(respuesta.mensaje)
        return cast(dict[str, Any], respuesta.datos)

    # Operaciones. Cada una devuelve lo que la interfaz muestra, normalizado.

    def alta(
        self, url: str, *, declaracion: bool = False, confirmado: bool = True
    ) -> dict[str, object]:
        if self.nombre == "cli":
            argv = ["targets", "add", url, "--autorizacion", AUTORIZACION]
            if declaracion:
                argv += ["--excepcion-publica", MOTIVO, "--referencia", REFERENCIA]
            if confirmado:
                argv.append("--confirmar")
            datos = self._cli(argv)
            return _alta(datos["origen"], datos["ruta"], datos["autorizacion_declarada"])
        if self.nombre == "terminal":
            declaracion_t = [REFERENCIA, MOTIVO, "", ""] if declaracion else [""]
            lineas = self._terminal("5", [url, AUTORIZACION, *declaracion_t, _si(confirmado)])
            linea = next(x for x in lineas if x.startswith("Objetivo registrado: "))
            origen = re.match(r"Objetivo registrado: (\S+)", linea)
            ruta = re.search(r"la ruta (\S+) se indica aparte", linea)
            assert origen is not None, linea
            return _alta(
                origen.group(1), ruta.group(1) if ruta else "", "autorización declarada" in linea
            )
        datos_gui: dict[str, object] = {
            "origen": url,
            "autorizacion": AUTORIZACION,
            "confirmado": confirmado,
        }
        if declaracion:
            datos_gui.update({"referencia": REFERENCIA, "motivo": MOTIVO})
        datos = self._gui("POST", "/api/acciones/pruebas/objetivo", datos_gui)
        return _alta(datos["origen"], datos["ruta"], datos["autorizacion_declarada"])

    def declarar(
        self,
        origen: str,
        *,
        dias: int | str | None = None,
        evidencia: str | None = None,
        confirmado: bool = True,
    ) -> dict[str, object]:
        texto_dias = "" if dias is None else str(dias)
        texto_evidencia = evidencia or ""
        if self.nombre == "cli":
            argv = [
                "targets",
                "allow-public",
                origen,
                "--motivo",
                MOTIVO,
                "--referencia",
                REFERENCIA,
            ]
            if dias is not None:
                argv += ["--dias", texto_dias]
            if evidencia is not None:
                argv += ["--evidencia", texto_evidencia]
            if confirmado:
                argv.append("--confirmar")
            datos = self._cli(argv)
            return {"origen": datos["origen"], "referencia": datos["referencia"]}
        if self.nombre == "terminal":
            respuestas = [origen, REFERENCIA, MOTIVO, texto_dias, texto_evidencia, _si(confirmado)]
            lineas = self._terminal("14", respuestas)
            texto = "\n".join(lineas)
            declarada = re.search(
                r"Autorización declarada para (\S+) \(referencia (.+?)\), válida", texto
            )
            assert declarada is not None, texto
            return {"origen": declarada.group(1), "referencia": declarada.group(2)}
        datos = self._gui(
            "POST",
            "/api/acciones/pruebas/objetivo/declarar",
            {
                "origen": origen,
                "referencia": REFERENCIA,
                "motivo": MOTIVO,
                "dias": texto_dias,
                "evidencia": texto_evidencia,
                "confirmado": confirmado,
            },
        )
        return {"origen": datos["origen"], "referencia": datos["referencia"]}

    def estado(self, origen: str) -> dict[str, object]:
        if self.nombre == "cli":
            datos = self._cli(["targets", "estado", origen])
            return _estado(
                datos["estado"],
                datos["referencia"],
                datos["verificacion"],
                declarada=datos["declarada_en"],
                expira=datos["expira_en"],
                evidencia=datos["evidencia_sha256"],
            )
        if self.nombre == "terminal":
            # La opción 13 pide el origen: la respuesta debe describir solo ese objetivo.
            texto = "\n".join(self._terminal("13", [origen]))
            assert len(re.findall(r"^https?://\S+: \w+\. ", texto, re.MULTILINE)) == 1, texto
            cabecera = re.search(rf"^{re.escape(origen)}: (\w+)\.", texto, re.MULTILINE)
            if cabecera is None:
                raise _Rechazado("el objetivo no está registrado")
            declaracion = re.search(
                r"^  declaración: referencia (.+?), declarada el (\S+), válida hasta (\S+)$",
                texto,
                re.MULTILINE,
            )
            evidencia = re.search(r"^  evidencia SHA-256: (\S+)$", texto, re.MULTILINE)
            verificacion = re.search(
                r"^  verificación técnica: (\w+), direcciones (.+)$", texto, re.MULTILINE
            )
            datos_verificacion = (
                {"metodo": verificacion.group(1), "direcciones": verificacion.group(2).split(", ")}
                if verificacion
                else None
            )
            return _estado(
                cabecera.group(1),
                declaracion.group(1) if declaracion else None,
                datos_verificacion,
                declarada=declaracion.group(2) if declaracion else None,
                expira=declaracion.group(3) if declaracion else None,
                evidencia=evidencia.group(1) if evidencia else None,
            )
        # La GUI consulta un objetivo por su origen, como la CLI: el rechazo lo decide el servicio.
        datos = self._gui("GET", "/api/pruebas/autorizacion?" + urlencode({"origen": origen}))
        return _estado(
            datos["estado"],
            datos["referencia"],
            datos["verificacion"],
            declarada=datos["declarada_en"],
            expira=datos["expira_en"],
            evidencia=datos["evidencia_sha256"],
        )

    def iniciar(self, origen: str, metodo: str, *, confirmado: bool = True) -> _Inicio:
        if self.nombre == "cli":
            argv = ["targets", "verificar", "iniciar", origen, "--metodo", metodo]
            if confirmado:
                argv.append("--confirmar")
            datos = self._cli(argv)
            desafio_id, instrucciones = str(datos["desafio_id"]), datos["instrucciones"]
        elif self.nombre == "terminal":
            texto = "\n".join(self._terminal("15", [origen, metodo, _si(confirmado)]))
            cabecera = PATRON_DESAFIO.search(texto)
            assert cabecera is not None, texto
            desafio_id = cabecera.group(1)
            # Solo las líneas posteriores a la cabecera: la terminal imprime también «Sesión: …» al inicio.
            instrucciones = dict(PATRON_INSTRUCCION.findall(texto[cabecera.end() :]))
        else:
            datos = self._gui(
                "POST",
                "/api/acciones/pruebas/objetivo/verificacion/iniciar",
                {"origen": origen, "metodo": metodo, "confirmado": confirmado},
            )
            desafio_id, instrucciones = str(datos["desafio_id"]), datos["instrucciones"]
        normales, publicado = _normalizar(cast(Mapping[str, object], instrucciones))
        return _Inicio(desafio_id, normales, publicado)

    def completar(
        self,
        origen: str,
        desafio_id: str,
        metodo: str,
        *,
        contacto: bool = False,
        confirmado: bool = True,
    ) -> dict[str, object]:
        if self.nombre == "cli":
            argv = ["targets", "verificar", "completar", origen, "--desafio", desafio_id]
            if contacto:
                argv.append("--contacto-confirmado")
            if confirmado:
                argv.append("--confirmar")
            return _verificado(self._cli(argv))
        if self.nombre == "terminal":
            respuestas = [origen, desafio_id, metodo]
            if metodo == METODO_HTTP:
                # Sin permiso de contacto, la terminal cancela aquí: no hay confirmación que pedir.
                respuestas.append(_si(contacto))
            if metodo != METODO_HTTP or contacto:
                respuestas.append(_si(confirmado))
            texto = "\n".join(self._terminal("16", respuestas))
            verificado = re.search(
                r"Control técnico verificado para (\S+) \((\w+)\): (.+?)\. Esto prueba", texto
            )
            assert verificado is not None, texto
            return {
                "origen": verificado.group(1),
                "metodo": verificado.group(2),
                "direcciones": verificado.group(3).split(", "),
            }
        return _verificado(
            self._gui(
                "POST",
                "/api/acciones/pruebas/objetivo/verificacion/completar",
                {
                    "origen": origen,
                    "desafio": desafio_id,
                    "contacto_confirmado": contacto,
                    "confirmado": confirmado,
                },
            )
        )

    def revocar(self, origen: str, *, confirmado: bool = True) -> dict[str, object]:
        if self.nombre == "cli":
            argv = ["targets", "revocar", origen, "--motivo", REVOCACION]
            if confirmado:
                argv.append("--confirmar")
            return {"origen": self._cli(argv)["origen"]}
        if self.nombre == "terminal":
            texto = "\n".join(self._terminal("17", [origen, REVOCACION, _si(confirmado)]))
            revocada = re.search(r"Autorización revocada para (\S+)\.", texto)
            assert revocada is not None, texto
            return {"origen": revocada.group(1)}
        datos = self._gui(
            "POST",
            "/api/acciones/pruebas/objetivo/revocar",
            {"origen": origen, "motivo": REVOCACION, "confirmado": confirmado},
        )
        return {"origen": datos["origen"]}


@contextlib.contextmanager
def _plataforma_de(
    nombre: str, raiz: Path, *, direcciones: Sequence[str], tls: ssl.SSLContext | None = None
) -> Iterator[Callable[..., _Interfaz]]:
    """Plataforma propia de una interfaz, con la resolución de nombres de la prueba. Devuelve una función que
    abre la interfaz para un usuario. La GUI tiene una sola aplicación por plataforma y se cierra al salir."""
    with _plataforma(raiz, {}) as kernel, contextlib.ExitStack() as pila:
        conjunto = frozenset(direcciones)
        kernel.pruebas._resolver = lambda _host, _puerto: conjunto
        if tls is not None:
            kernel.pruebas._contexto_tls = tls
        app: GuiApp | None = None
        if nombre == "gui":
            app = GuiApp(kernel, PORT)
            pila.callback(app.cerrar)

        def abrir(usuario: str = ADMIN_USER, clave: str = ADMIN_PASSWORD) -> _Interfaz:
            return _Interfaz(nombre, kernel, usuario, clave, app)

        yield abrir


@pytest.fixture(scope="module")
def certificado(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    try:
        return generar_certificado(tmp_path_factory.mktemp("tls-equivalencia-autorizacion"))
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


def _contexto(certificado: tuple[Path, Path]) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(certificado[0]))


def _prohibido(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("se intentó contactar el objetivo, y esta operación no debe hacerlo")


def _txt_publicado(valor: str) -> Callable[[str], list[str]]:
    """Consulta DNS de prueba: responde solo al nombre de verificación del objetivo público."""
    return lambda nombre: [valor] if nombre == NOMBRE_DNS else []


def _rechazo(operacion: Callable[..., object], *args: object, **kwargs: object) -> str:
    """Hace la operación y devuelve el mensaje con el que la interfaz la rechazó. Si se hace, falla."""
    try:
        operacion(*args, **kwargs)
    except _Rechazado as exc:
        return str(exc)
    raise AssertionError("la operación debió rechazarse y se hizo")


def _eventos_de_pruebas(kernel: Kernel) -> list[tuple[str, str]]:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT event_type, payload FROM audit_events WHERE event_type LIKE 'pruebas.%' ORDER BY id"
    )
    return [(str(f[0]), str(f[1])) for f in filas]


# ----- Casos -----------------------------------------------------------------------------------


def test_el_alta_con_url_completa_y_declaracion_da_el_mismo_resultado(
    tmp_path: Path, entorno: None
) -> None:
    resultados: dict[str, tuple[object, object]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            alta = admin.alta(f"{ORIGEN_PUBLICO}/login", declaracion=True)
            resultados[nombre] = (alta, admin.estado(ORIGEN_CANONICO))

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    assert resultados["gui"] == (
        {"origen": ORIGEN_CANONICO, "ruta": "/login", "declarada": True},
        SIN_VERIFICACION,
    )


def test_una_url_con_consulta_se_rechaza_igual_en_las_tres(tmp_path: Path, entorno: None) -> None:
    rechazos: dict[str, tuple[str, str]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            alta = _rechazo(admin.alta, f"{ORIGEN_PUBLICO}/login?x=1", declaracion=True)
            sin_registro = _rechazo(admin.estado, ORIGEN_CANONICO)
            rechazos[nombre] = (alta, sin_registro)

    for nombre, (alta, sin_registro) in rechazos.items():
        assert "sin consulta ni fragmento" in alta, nombre
        assert sin_registro == "el objetivo no está registrado", nombre


def test_un_destino_publico_sin_declaracion_se_rechaza_igual(tmp_path: Path, entorno: None) -> None:
    rechazos: dict[str, tuple[str, str]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            alta = _rechazo(admin.alta, ORIGEN_PUBLICO)
            sin_registro = _rechazo(admin.estado, ORIGEN_CANONICO)
            rechazos[nombre] = (alta, sin_registro)

    for nombre, (alta, sin_registro) in rechazos.items():
        assert "Declare la autorización" in alta, nombre
        assert sin_registro == "el objetivo no está registrado", nombre


def test_declarar_la_autorizacion_de_un_objetivo_registrado_da_el_mismo_estado(
    tmp_path: Path, entorno: None
) -> None:
    resultados: dict[str, tuple[object, ...]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=["127.0.0.1"]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PRIVADO)
            antes = admin.estado(ORIGEN_PRIVADO)
            rechazo = _rechazo(admin.declarar, ORIGEN_PRIVADO, confirmado=False)
            tras_rechazo = admin.estado(ORIGEN_PRIVADO)
            declarado = admin.declarar(ORIGEN_PRIVADO)
            despues = admin.estado(ORIGEN_PRIVADO)
            resultados[nombre] = (antes, rechazo != "", tras_rechazo, declarado, despues)

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    antes, rechazada, tras_rechazo, declarado, despues = resultados["gui"]
    assert antes == SIN_DECLARACION
    assert rechazada is True
    assert tras_rechazo == SIN_DECLARACION
    assert declarado == {"origen": ORIGEN_PRIVADO, "referencia": REFERENCIA}
    assert despues == SIN_VERIFICACION


def test_los_dias_y_la_evidencia_dan_el_mismo_estado_en_las_tres(
    tmp_path: Path, entorno: None
) -> None:
    resultados: dict[str, dict[str, object]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=["127.0.0.1"]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PRIVADO)
            admin.declarar(ORIGEN_PRIVADO, dias=7, evidencia=EVIDENCIA)
            resultados[nombre] = admin.estado(ORIGEN_PRIVADO)

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    # Los campos que pidió el administrador llegan a las tres, y la caducidad es la de 7 días.
    assert resultados["gui"]["vigencia_dias"] == 7
    assert resultados["gui"]["evidencia_sha256"] == EVIDENCIA


def test_consultar_un_objetivo_no_muestra_los_demas_en_ninguna(
    tmp_path: Path, entorno: None
) -> None:
    resultados: dict[str, tuple[dict[str, object], dict[str, object]]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=["127.0.0.1"]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PRIVADO)
            admin.alta(OTRO_ORIGEN_PRIVADO)
            admin.declarar(ORIGEN_PRIVADO, dias=10)
            resultados[nombre] = (admin.estado(ORIGEN_PRIVADO), admin.estado(OTRO_ORIGEN_PRIVADO))

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    declarado, sin_declarar = resultados["gui"]
    assert declarado["vigencia_dias"] == 10
    assert sin_declarar == SIN_DECLARACION


def test_consultar_un_origen_no_registrado_se_rechaza_igual(tmp_path: Path, entorno: None) -> None:
    rechazos: dict[str, str] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=["127.0.0.1"]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PRIVADO)
            rechazos[nombre] = _rechazo(admin.estado, OTRO_ORIGEN_PRIVADO)

    # Las tres lo rechazan con el texto del servicio: la GUI consulta el mismo origen por su endpoint.
    assert (
        rechazos["cli"]
        == rechazos["terminal"]
        == rechazos["gui"]
        == ("el objetivo no está registrado")
    ), rechazos


def test_la_verificacion_dns_da_el_mismo_control_sin_contactar_el_objetivo(
    tmp_path: Path, entorno: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    resultados: dict[str, tuple[object, ...]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PUBLICO, declaracion=True)
            inicio = admin.iniciar(ORIGEN_PUBLICO, METODO_DNS)
            admin.kernel.pruebas._consultar_txt = _txt_publicado(inicio.publicado)
            completado = admin.completar(ORIGEN_PUBLICO, inicio.desafio_id, METODO_DNS)
            resultados[nombre] = (inicio.instrucciones, completado, admin.estado(ORIGEN_CANONICO))

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    instrucciones, completado, estado = resultados["gui"]
    assert instrucciones == {"tipo": "TXT", "nombre": NOMBRE_DNS, "valor": "<token>"}
    assert completado == {
        "origen": ORIGEN_CANONICO,
        "metodo": METODO_DNS,
        "direcciones": [DIRECCION_PUBLICA],
    }
    assert estado == {
        "estado": "vigente",
        "referencia": REFERENCIA,
        "verificacion": {"metodo": METODO_DNS, "direcciones": [DIRECCION_PUBLICA]},
        "vigencia_dias": VIGENCIA_POR_DEFECTO,
        "evidencia_sha256": None,
    }


def test_la_verificacion_http_sin_consentimiento_no_contacta_en_ninguna(
    tmp_path: Path, entorno: None, certificado: tuple[Path, Path]
) -> None:
    resultados: dict[str, tuple[bool, object, int]] = {}
    for nombre in INTERFACES:
        with (
            LaboratorioHttp(Escenario(certificado=certificado)) as lab,
            _plataforma_de(
                nombre, tmp_path / nombre, direcciones=["127.0.0.1"], tls=_contexto(certificado)
            ) as abrir,
        ):
            admin = abrir()
            admin.alta(lab.origen, declaracion=True)
            inicio = admin.iniciar(lab.origen, METODO_HTTP)
            lab.escenario.verificacion = inicio.publicado
            rechazo = _rechazo(
                admin.completar, lab.origen, inicio.desafio_id, METODO_HTTP, contacto=False
            )
            resultados[nombre] = (rechazo != "", admin.estado(lab.origen), lab.peticiones)

    for nombre, (rechazada, estado, peticiones) in resultados.items():
        assert rechazada, nombre
        assert estado == SIN_VERIFICACION, nombre
        assert peticiones == 0, nombre


def test_la_verificacion_http_con_consentimiento_da_el_mismo_resultado(
    tmp_path: Path, entorno: None, certificado: tuple[Path, Path]
) -> None:
    resultados: dict[str, tuple[object, object, int]] = {}
    for nombre in INTERFACES:
        with (
            LaboratorioHttp(Escenario(certificado=certificado)) as lab,
            _plataforma_de(
                nombre, tmp_path / nombre, direcciones=["127.0.0.1"], tls=_contexto(certificado)
            ) as abrir,
        ):
            admin = abrir()
            admin.alta(lab.origen, declaracion=True)
            inicio = admin.iniciar(lab.origen, METODO_HTTP)
            lab.escenario.verificacion = inicio.publicado
            completado = admin.completar(lab.origen, inicio.desafio_id, METODO_HTTP, contacto=True)
            # El origen del laboratorio cambia de una plataforma a otra: se comprueba dentro del bucle.
            assert completado["origen"] == lab.origen, nombre
            resultados[nombre] = (
                {"metodo": completado["metodo"], "direcciones": completado["direcciones"]},
                admin.estado(lab.origen),
                lab.peticiones,
            )

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    _, estado, peticiones = resultados["gui"]
    assert estado == {
        "estado": "vigente",
        "referencia": REFERENCIA,
        "verificacion": {"metodo": METODO_HTTP, "direcciones": ["127.0.0.1"]},
        "vigencia_dias": VIGENCIA_POR_DEFECTO,
        "evidencia_sha256": None,
    }
    # Una dirección admisible, una petición: el mismo contacto en las tres interfaces.
    assert peticiones == 1


def test_el_recorrido_completo_deja_los_mismos_eventos_y_no_guarda_el_token(
    tmp_path: Path, entorno: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    resultados: dict[str, tuple[list[str], object, bool]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PUBLICO, declaracion=True)
            inicio = admin.iniciar(ORIGEN_PUBLICO, METODO_DNS)
            admin.kernel.pruebas._consultar_txt = _txt_publicado(inicio.publicado)
            admin.completar(ORIGEN_PUBLICO, inicio.desafio_id, METODO_DNS)
            admin.revocar(ORIGEN_PUBLICO)
            eventos = _eventos_de_pruebas(admin.kernel)
            token_en_auditoria = any(inicio.publicado in carga for _, carga in eventos)
            resultados[nombre] = (
                [tipo for tipo, _ in eventos],
                admin.estado(ORIGEN_CANONICO),
                token_en_auditoria,
            )

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"]
    for nombre, (eventos, estado, token_en_auditoria) in resultados.items():
        assert eventos == list(EVENTOS_RECORRIDO), nombre
        assert cast(dict[str, object], estado)["estado"] == "revocada", nombre
        assert token_en_auditoria is False, nombre


def test_un_operador_no_declara_verifica_ni_revoca_en_ninguna(
    tmp_path: Path, entorno: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servicio, "ClienteHttp", _prohibido)
    resultados: dict[str, tuple[list[str], object]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PUBLICO, declaracion=True)
            admin.kernel.security.create_account(OPERADOR, CLAVE_OPERADOR, ["operador"])
            operador = abrir(OPERADOR, CLAVE_OPERADOR)
            rechazos = [
                _rechazo(operador.declarar, ORIGEN_PUBLICO),
                _rechazo(operador.iniciar, ORIGEN_PUBLICO, METODO_DNS),
                _rechazo(operador.revocar, ORIGEN_PUBLICO),
            ]
            resultados[nombre] = (rechazos, admin.estado(ORIGEN_CANONICO))

    for nombre, (rechazos, estado) in resultados.items():
        assert all(rechazos), nombre
        assert estado == SIN_VERIFICACION, nombre


def test_sin_confirmacion_no_cambia_nada_en_ninguna(tmp_path: Path, entorno: None) -> None:
    resultados: dict[str, tuple[str, str, str, object]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=[DIRECCION_PUBLICA]) as abrir:
            admin = abrir()
            alta = _rechazo(admin.alta, ORIGEN_PUBLICO, declaracion=True, confirmado=False)
            sin_registro = _rechazo(admin.estado, ORIGEN_CANONICO)
            admin.alta(ORIGEN_PUBLICO, declaracion=True)
            revocacion = _rechazo(admin.revocar, ORIGEN_PUBLICO, confirmado=False)
            resultados[nombre] = (alta, sin_registro, revocacion, admin.estado(ORIGEN_CANONICO))

    for nombre, (alta, sin_registro, revocacion, estado) in resultados.items():
        assert alta and revocacion, nombre
        assert sin_registro == "el objetivo no está registrado", nombre
        assert estado == SIN_VERIFICACION, nombre


@pytest.mark.parametrize("dias", ["0", "91", "abc", "30.5", "-1", "+5", "9" * 20])
def test_una_caducidad_invalida_se_rechaza_igual_y_no_cambia_el_estado(
    tmp_path: Path, entorno: None, dias: str
) -> None:
    resultados: dict[str, tuple[str, dict[str, object]]] = {}
    for nombre in INTERFACES:
        with _plataforma_de(nombre, tmp_path / nombre, direcciones=["127.0.0.1"]) as abrir:
            admin = abrir()
            admin.alta(ORIGEN_PRIVADO)
            rechazo = _rechazo(admin.declarar, ORIGEN_PRIVADO, dias=dias)
            resultados[nombre] = (rechazo, admin.estado(ORIGEN_PRIVADO))

    assert resultados["cli"] == resultados["terminal"] == resultados["gui"], resultados
    rechazo, estado = resultados["gui"]
    assert "caducidad" in rechazo or "días" in rechazo, rechazo
    assert estado == SIN_DECLARACION
