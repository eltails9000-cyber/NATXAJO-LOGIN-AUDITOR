"""Equivalencia de la CLI, la terminal y la GUI ante el mismo motor y el mismo laboratorio.

Etapa 5.1: «Ejecutar el motor desde CLI, terminal interactiva, PowerShell, CMD y GUI. Comprobar que
todas las interfaces producen resultados equivalentes.» Este archivo cubre CLI, terminal y GUI.
PowerShell y CMD no pueden ejecutarse en este sistema Linux: quedan pendientes de GitHub Actions
(Windows) y este archivo no las cubre.

Cada caso ejecuta el mismo plan en tres plataformas idénticas (misma configuración, misma cuenta
sintética, mismo objetivo) contra un laboratorio con el mismo escenario. Cada interfaz recibe su
propia plataforma y su propio laboratorio: el laboratorio guarda contadores de intentos fallidos entre
peticiones, así que reutilizarlo cambiaría la segunda interfaz por motivos ajenos a ella.

Se compara lo que devuelve cada interfaz: el JSON de la CLI y la respuesta de la API de la GUI. La
terminal solo imprime texto, así que sus filas y su estado se leen del servicio a partir del
identificador que muestra, y sus totales impresos se comparan con esas filas.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui, Respuesta
from tests.laboratorio_http import (
    LIMITES_PRUEBA,
    Escenario,
    LaboratorioHttp,
    escribir_configuracion,
)

INTERFACES: Final = ("cli", "terminal", "gui")
FORMULARIO: Final = "login"
CUENTA: Final = "a"
CONTRASENA_INCORRECTA: Final = "contraseña-equivocada-1"
OBJETIVO_NO_REGISTRADO: Final = "http://127.0.0.1:9"
MENSAJE_OBJETIVO: Final = (
    f"el objetivo no está registrado como permitido: registre antes {OBJETIVO_NO_REGISTRADO} "
    "en los objetivos autorizados"
)
MENSAJE_CREDENCIALES: Final = "credenciales no válidas"
CASOS_VALIDATION: Final = 6
COMANDO_PROCEDIMIENTO: Final[dict[str, tuple[str, ...]]] = {
    "rate-limit": ("security", "rate-limit", "test"),
    "csrf": ("security", "csrf", "test"),
}
PATRON_EJECUCION: Final = re.compile(r"Ejecución ([0-9a-f-]{36}):")
RUTA_EJECUTAR: Final = "/api/acciones/pruebas/ejecutar"
TIEMPO_MAXIMO_TRABAJO_S: Final = 120.0


# ----- Plataforma, sesiones y lectores ---------------------------------------------------------


@contextlib.contextmanager
def _plataforma(raiz: Path, limites: Mapping[str, Any]) -> Iterator[Kernel]:
    """Plataforma nueva con la configuración de prueba y el administrador instalado."""
    contexto = RuntimeContext(project_root=raiz)
    escribir_configuracion(contexto.config_dir, limites={**LIMITES_PRUEBA, **limites})
    kernel = Kernel(contexto, password_iterations=1_000)
    kernel.start()
    try:
        install_administrator(kernel)
        yield kernel
    finally:
        kernel.stop()


@contextlib.contextmanager
def _sesion(kernel: Kernel) -> Iterator[str]:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    try:
        yield token
    finally:
        kernel.security.logout(token)


def _registrar(kernel: Kernel, origen: str) -> None:
    """Registra el objetivo del laboratorio. Es la preparación común, no lo que se compara."""
    with _sesion(kernel) as token:
        kernel.security.reauthenticate(token, ADMIN_PASSWORD)
        kernel.pruebas.registrar_objetivo(
            token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
        )


def _leer(respuestas: Sequence[str]) -> Callable[[str], str]:
    """Lector con respuestas fijas. Al agotarse, la terminal recibe fin de entrada."""
    pendientes = iter(respuestas)

    def leer(_pregunta: str) -> str:
        try:
            return next(pendientes)
        except StopIteration:
            raise EOFError from None

    return leer


@dataclass(frozen=True)
class _Cli:
    codigo: int
    salida: str
    errores: str


def _cli(kernel: Kernel, argv: Sequence[str], *, contrasena: str = ADMIN_PASSWORD) -> _Cli:
    salida = io.StringIO()
    errores = io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        [*argv, "--usuario", ADMIN_USER],
        salida=salida,
        errores=errores,
        entrada=io.StringIO(""),
        leer_contrasena=lambda _pregunta: contrasena,
    )
    return _Cli(codigo, salida.getvalue(), errores.getvalue())


@dataclass(frozen=True)
class _Terminal:
    codigo: int
    lineas: list[str]

    @property
    def texto(self) -> str:
        return "\n".join(self.lineas)


def _terminal(kernel: Kernel, lecturas: Sequence[str], secretos: Sequence[str]) -> _Terminal:
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_leer(lecturas),
        write=lineas.append,
        read_secret=_leer(secretos),
    )
    return _Terminal(codigo, lineas)


@contextlib.contextmanager
def _gui(kernel: Kernel) -> Iterator[ClienteGui]:
    """Cliente de la GUI con sesión iniciada. Al salir espera a los trabajos en curso."""
    app = GuiApp(kernel, PORT)
    cliente = ClienteGui(app)
    try:
        entrada = cliente.entrar(ADMIN_USER, ADMIN_PASSWORD)
        assert entrada.estado == 200, entrada.cuerpo
        yield cliente
    finally:
        app.cerrar()


# ----- Construcción de las órdenes de cada interfaz -------------------------------------------


def _argv_cli(nombre: str, origen: str, *, como_json: bool) -> list[str]:
    if nombre in COMANDO_PROCEDIMIENTO:
        base = list(COMANDO_PROCEDIMIENTO[nombre])
    else:
        base = ["test", "suites", "run", nombre]
    argv = [*base, "--objetivo", origen, "--formulario", FORMULARIO, "--cuenta", CUENTA]
    argv.append("--confirmar")
    if como_json:
        argv.append("--json")
    return argv


def _lecturas_terminal(nombre: str, origen: str) -> list[str]:
    """Usuario, opción 34 (pruebas HTTP), opción 6 (suite) o 7 (procedimiento) y respuestas."""
    opcion = "7" if nombre in COMANDO_PROCEDIMIENTO else "6"
    return [ADMIN_USER, "34", opcion, nombre, origen, FORMULARIO, CUENTA, "sí", "0"]


def _cuerpo_gui(nombre: str, origen: str) -> dict[str, Any]:
    tipo = "procedimiento" if nombre in COMANDO_PROCEDIMIENTO else "suite"
    return {
        "tipo": tipo,
        "nombre": nombre,
        "formulario": FORMULARIO,
        "objetivo": origen,
        "cuentas": [CUENTA],
    }


def _enviar_gui(cliente: ClienteGui, cuerpo: Mapping[str, Any]) -> Respuesta:
    """Envía una ejecución como la página: si el servidor pide reautenticación, la pide y repite."""
    envio = {**cuerpo, "confirmado": True}
    respuesta = cliente.pedir("POST", RUTA_EJECUTAR, datos=envio)
    if respuesta.codigo == "reautenticacion_requerida":
        reautenticacion = cliente.pedir(
            "POST", "/api/sesion/reautenticar", datos={"contrasena": ADMIN_PASSWORD}
        )
        assert reautenticacion.estado == 200, reautenticacion.cuerpo
        respuesta = cliente.pedir("POST", RUTA_EJECUTAR, datos=envio)
    return respuesta


def _esperar_trabajo(cliente: ClienteGui, trabajo: str) -> dict[str, Any]:
    """Consulta el trabajo como la página: hasta que deja de estar en curso."""
    limite = time.monotonic() + TIEMPO_MAXIMO_TRABAJO_S
    while True:
        respuesta = cliente.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}")
        assert respuesta.estado == 200, respuesta.cuerpo
        if respuesta.datos["estado"] != "en_curso":
            return dict(respuesta.datos)
        assert time.monotonic() < limite, "el trabajo sigue en curso tras el tiempo máximo"
        time.sleep(0.05)


# ----- Lectura de lo que deja cada interfaz ----------------------------------------------------


def _run_de_terminal(texto: str) -> str:
    ids = PATRON_EJECUCION.findall(texto)
    assert len(ids) == 1, f"la terminal no muestra una ejecución:\n{texto}"
    return ids[0]


def _totales_de_texto(texto: str) -> dict[str, int]:
    renglon = next((r for r in texto.splitlines() if r.startswith("Totales: ")), "")
    return {nombre: int(valor) for nombre, valor in re.findall(r"(\w+)=(\d+)", renglon)}


def _totales(resultados: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    cuenta = Counter(str(r["resultado"]) for r in resultados)
    return {
        nombre: cuenta.get(nombre, 0) for nombre in ("PASS", "FAIL", "BLOCKED", "ERROR", "SKIPPED")
    }


def _filas(resultados: Sequence[Mapping[str, Any]]) -> list[tuple[Any, ...]]:
    return [
        (r["caso"], r["cuenta"], r["resultado"], r["observado"], r["codigo_http"])
        for r in resultados
    ]


def _http_runs(kernel: Kernel) -> list[tuple[str, int, int]]:
    """Filas de http_runs: (estado final, solicitudes, casos)."""
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT status, requests, cases FROM http_runs ORDER BY started_at"
    )
    return [(str(f[0]), int(f[1]), int(f[2])) for f in filas]


@dataclass(frozen=True)
class Observada:
    """Lo que una interfaz deja tras una ejecución, con lo que el servicio guarda."""

    interfaz: str
    run_id: str
    estado: str
    solicitudes: int
    filas: list[tuple[Any, ...]]
    totales: dict[str, int]
    totales_mostrados: dict[str, int] | None
    http_runs: list[tuple[str, int, int]]
    peticiones_laboratorio: int
    codigo: int | None
    texto: str


def _ejecutar(
    interfaz: str,
    raiz: Path,
    nombre: str,
    *,
    escenario: Escenario | None = None,
    limites: Mapping[str, Any] | None = None,
) -> Observada:
    """Ejecuta una suite o un procedimiento con una interfaz y devuelve lo que deja."""
    mostrados: dict[str, int] | None = None
    with _plataforma(raiz, limites or {}) as kernel, LaboratorioHttp(escenario) as lab:
        _registrar(kernel, lab.origen)
        if interfaz == "cli":
            cli = _cli(kernel, _argv_cli(nombre, lab.origen, como_json=True))
            assert cli.codigo in (0, 1), cli.errores
            codigo, texto, ejecucion = cli.codigo, cli.salida, json.loads(cli.salida)
        elif interfaz == "terminal":
            terminal = _terminal(
                kernel,
                _lecturas_terminal(nombre, lab.origen),
                [ADMIN_PASSWORD, ADMIN_PASSWORD],
            )
            codigo, texto = terminal.codigo, terminal.texto
            mostrados = _totales_de_texto(texto)
            with _sesion(kernel) as token:
                ejecucion = kernel.pruebas.inspeccionar(token, _run_de_terminal(texto))
        elif interfaz == "gui":
            with _gui(kernel) as cliente:
                respuesta = _enviar_gui(cliente, _cuerpo_gui(nombre, lab.origen))
                assert respuesta.estado == 200, respuesta.cuerpo
                estado = _esperar_trabajo(cliente, str(respuesta.datos["trabajo"]))
            assert estado["estado"] == "completado", estado
            codigo, texto, ejecucion = None, "", estado["resultado"]
        else:
            raise AssertionError(f"interfaz desconocida: {interfaz}")
        resultados = ejecucion["resultados"]
        return Observada(
            interfaz=interfaz,
            run_id=str(ejecucion["id"]),
            estado=str(ejecucion["estado"]),
            solicitudes=int(ejecucion["solicitudes"]),
            filas=_filas(resultados),
            totales=_totales(resultados),
            totales_mostrados=mostrados,
            http_runs=_http_runs(kernel),
            peticiones_laboratorio=lab.peticiones,
            codigo=codigo,
            texto=texto,
        )


def _ejecutar_en_tres(
    raiz: Path,
    nombre: str,
    *,
    escenario: Escenario | None = None,
    limites: Mapping[str, Any] | None = None,
) -> dict[str, Observada]:
    return {
        interfaz: _ejecutar(interfaz, raiz / interfaz, nombre, escenario=escenario, limites=limites)
        for interfaz in INTERFACES
    }


# ----- Informes --------------------------------------------------------------------------------


def _leer_informe(exportado: Mapping[str, Any]) -> dict[str, Any]:
    """Lee el archivo exportado y comprueba que su huella coincide con la que informa el servicio."""
    contenido = Path(str(exportado["ruta"])).read_bytes()
    assert hashlib.sha256(contenido).hexdigest() == exportado["sha256"]
    documento: dict[str, Any] = json.loads(contenido)
    return documento


def _sin_identificadores_ni_marcas(documento: Mapping[str, Any]) -> dict[str, Any]:
    """Quita solo el identificador de la ejecución y las marcas de tiempo; el resto se compara."""
    copia: dict[str, Any] = json.loads(json.dumps(documento))
    for seccion, claves in (
        ("metadatos", ("generado_en",)),
        ("ejecucion", ("id", "iniciado_en", "terminado_en")),
    ):
        for clave in claves:
            assert clave in copia[seccion], f"falta {seccion}.{clave}"
            del copia[seccion][clave]
    return copia


# ----- Casos -----------------------------------------------------------------------------------


def test_la_suite_validation_da_la_misma_lista_en_las_tres_interfaces(
    tmp_path: Path, entorno: None
) -> None:
    observadas = _ejecutar_en_tres(tmp_path, "validation")
    cli, terminal, gui = observadas["cli"], observadas["terminal"], observadas["gui"]

    assert cli.codigo == 0, cli.texto
    assert cli.estado == terminal.estado == gui.estado == "completada"
    assert {fila[2] for fila in cli.filas} == {"PASS"}
    assert cli.filas == terminal.filas == gui.filas
    assert cli.totales == terminal.totales == gui.totales
    assert terminal.totales_mostrados == terminal.totales


def test_csrf_permisivo_da_los_mismos_fail_en_las_tres_interfaces(
    tmp_path: Path, entorno: None
) -> None:
    observadas = _ejecutar_en_tres(tmp_path, "csrf", escenario=Escenario(csrf_obligatorio=False))
    cli, terminal, gui = observadas["cli"], observadas["terminal"], observadas["gui"]

    assert cli.codigo == 1, cli.texto
    assert "FAIL" in {fila[2] for fila in cli.filas}
    assert cli.filas == terminal.filas == gui.filas
    assert cli.totales == terminal.totales == gui.totales


def test_el_limite_de_frecuencia_con_bloqueo_da_los_mismos_blocked(
    tmp_path: Path, entorno: None
) -> None:
    observadas = _ejecutar_en_tres(tmp_path, "rate-limit", escenario=Escenario(umbral_bloqueo=3))
    cli, terminal, gui = observadas["cli"], observadas["terminal"], observadas["gui"]

    assert cli.codigo == 0, cli.texto
    assert "BLOCKED" in {fila[2] for fila in cli.filas}
    assert cli.filas == terminal.filas == gui.filas
    assert cli.totales == terminal.totales == gui.totales


def test_contrasena_incorrecta_se_rechaza_igual_en_las_tres_interfaces(
    tmp_path: Path, entorno: None
) -> None:
    with _plataforma(tmp_path / "cli", {}) as kernel:
        cli = _cli(kernel, ["forms", "list"], contrasena=CONTRASENA_INCORRECTA)
    with _plataforma(tmp_path / "terminal", {}) as kernel:
        terminal = _terminal(
            kernel,
            [ADMIN_USER] * 3,
            [CONTRASENA_INCORRECTA] * 3,
        )
    with _plataforma(tmp_path / "gui", {}) as kernel:
        app = GuiApp(kernel, PORT)
        cliente = ClienteGui(app)
        rechazo = cliente.entrar(ADMIN_USER, CONTRASENA_INCORRECTA)
        sin_sesion = cliente.pedir("GET", "/api/panel")

    # CLI: código 3 de autorización y el mensaje del servicio, sin ejecutar el comando.
    assert cli.codigo == 3
    assert MENSAJE_CREDENCIALES in cli.errores
    # Terminal: tres intentos, mismo mensaje cada vez, y sin menú ni sesión.
    assert terminal.codigo == 1
    assert terminal.texto.count(f"Error: {MENSAJE_CREDENCIALES}") == 3
    assert "NATXAJO-LOGIN-AUDITOR" not in terminal.texto
    # GUI: 401 con el código estable de credenciales y ninguna sesión abierta.
    assert rechazo.estado == 401
    assert rechazo.codigo == "credenciales"
    assert sin_sesion.estado == 401
    # La contraseña nunca aparece en lo que se muestra.
    for salida in (cli.errores, terminal.texto, rechazo.cuerpo.decode("utf-8")):
        assert CONTRASENA_INCORRECTA not in salida


@dataclass(frozen=True)
class _Rechazo:
    mensaje: str
    codigo: int | None
    http_runs: list[tuple[str, int, int]]
    respuesta_inicial: int | None


def _rechazar(interfaz: str, raiz: Path, origen: str) -> _Rechazo:
    with _plataforma(raiz, {}) as kernel, LaboratorioHttp() as registrado:
        _registrar(kernel, registrado.origen)
        if interfaz == "cli":
            cli = _cli(kernel, _argv_cli("validation", origen, como_json=False))
            mensaje = cli.errores.strip().removeprefix("natxajo: ")
            return _Rechazo(mensaje, cli.codigo, _http_runs(kernel), None)
        if interfaz == "terminal":
            terminal = _terminal(
                kernel,
                _lecturas_terminal("validation", origen),
                [ADMIN_PASSWORD, ADMIN_PASSWORD],
            )
            errores = [
                r.removeprefix("Error: ") for r in terminal.lineas if r.startswith("Error: ")
            ]
            assert len(errores) == 1, terminal.texto
            return _Rechazo(errores[0], terminal.codigo, _http_runs(kernel), None)
        with _gui(kernel) as cliente:
            respuesta = _enviar_gui(cliente, _cuerpo_gui("validation", origen))
            if respuesta.estado != 200:
                mensaje = respuesta.mensaje
            else:
                estado = _esperar_trabajo(cliente, str(respuesta.datos["trabajo"]))
                assert estado["estado"] == "fallido", estado
                mensaje = str(estado["error"])
        return _Rechazo(mensaje, None, _http_runs(kernel), respuesta.estado)


def test_un_objetivo_no_registrado_se_rechaza_sin_ejecucion_en_las_tres(
    tmp_path: Path, entorno: None
) -> None:
    rechazos = {
        interfaz: _rechazar(interfaz, tmp_path / interfaz, OBJETIVO_NO_REGISTRADO)
        for interfaz in INTERFACES
    }

    assert [r.mensaje for r in rechazos.values()] == [MENSAJE_OBJETIVO] * 3
    assert all(r.http_runs == [] for r in rechazos.values())
    assert rechazos["cli"].codigo == 3
    # Las tres interfaces rechazan antes de crear ninguna ejecución. La GUI responde en la propia
    # petición (403, sin identificador de trabajo): no acepta el plan para fallarlo después.
    assert rechazos["gui"].respuesta_inicial == 403


def test_el_presupuesto_de_solicitudes_da_el_mismo_corte_en_las_tres(
    tmp_path: Path, entorno: None
) -> None:
    observadas = _ejecutar_en_tres(tmp_path, "validation", limites={"max_solicitudes": 3})
    cli, terminal, gui = observadas["cli"], observadas["terminal"], observadas["gui"]

    for observada in observadas.values():
        assert observada.solicitudes == 3
        assert observada.peticiones_laboratorio == 3
        assert "SKIPPED" in {fila[2] for fila in observada.filas}
    assert cli.filas == terminal.filas == gui.filas
    assert cli.solicitudes == terminal.solicitudes == gui.solicitudes


def test_el_informe_json_de_la_cli_y_de_la_gui_tiene_el_mismo_contenido(
    tmp_path: Path, entorno: None
) -> None:
    with _plataforma(tmp_path, {}) as kernel, LaboratorioHttp() as lab:
        _registrar(kernel, lab.origen)
        ejecutada = _cli(kernel, _argv_cli("validation", lab.origen, como_json=True))
        assert ejecutada.codigo == 0, ejecutada.errores
        run_id = str(json.loads(ejecutada.salida)["id"])

        exportado_cli = _cli(
            kernel, ["reports", "export", "--run", run_id, "--format", "json", "--json"]
        )
        assert exportado_cli.codigo == 0, exportado_cli.errores
        por_cli = json.loads(exportado_cli.salida)

        with _gui(kernel) as cliente:
            respuesta = cliente.pedir(
                "POST", "/api/acciones/pruebas/exportar", datos={"run": run_id, "formato": "json"}
            )
        assert respuesta.estado == 200, respuesta.cuerpo
        por_gui = respuesta.datos["informe"]

    doc_cli = _leer_informe(por_cli)
    doc_gui = _leer_informe(por_gui)
    assert doc_cli["ejecucion"]["id"] == doc_gui["ejecucion"]["id"] == run_id
    assert por_cli["ruta"] != por_gui["ruta"]
    assert _sin_identificadores_ni_marcas(doc_cli) == _sin_identificadores_ni_marcas(doc_gui)


def test_cada_interfaz_deja_una_fila_en_http_runs_con_el_mismo_estado(
    tmp_path: Path, entorno: None
) -> None:
    observadas = _ejecutar_en_tres(tmp_path, "validation")

    # Cada interfaz crea su propia ejecución: ninguna reutiliza la de otra.
    assert len({o.run_id for o in observadas.values()}) == len(INTERFACES)
    for interfaz, observada in observadas.items():
        esperada = [("completada", observada.solicitudes, CASOS_VALIDATION)]
        assert observada.http_runs == esperada, interfaz
    assert observadas["cli"].http_runs == observadas["terminal"].http_runs
    assert observadas["terminal"].http_runs == observadas["gui"].http_runs
