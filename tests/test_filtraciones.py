"""Auditoría de filtraciones: ningún valor sensible queda en archivos, base de datos, registros ni informes.

Cada prueba usa marcadores sintéticos únicos. Un marcador es una cadena que no existe en ningún otro sitio,
así que si aparece en algún lugar es una filtración real. Las pruebas nunca imprimen el marcador: solo
comprueban si aparece, y el mensaje de fallo indica dónde.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage.instancia import NOMBRE_BLOQUEO
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    CLAVE_A,
    CLAVE_B,
    LIMITES_PRUEBA,
    VAR_CLAVE_A,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)

MARCADOR_CLAVE = "MARCADOR-CLAVE-7f3c9a1e-SINTETICO-no-real"


@pytest.fixture
def entorno_con_marcador(monkeypatch: pytest.MonkeyPatch) -> str:
    """La contraseña de la cuenta A es el marcador: el laboratorio la rechaza, pero el valor viaja en la solicitud."""
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    monkeypatch.setenv(VAR_CLAVE_A, MARCADOR_CLAVE)
    return MARCADOR_CLAVE


@pytest.fixture
def plataforma(context: RuntimeContext, entorno_con_marcador: str) -> Iterator[Kernel]:
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


def _token(kernel: Kernel) -> str:
    sesion = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(sesion, ADMIN_PASSWORD)
    return sesion


def _todo_el_contenido(kernel: Kernel, registros: str) -> dict[str, str]:
    """Todo lo que la plataforma deja en disco: archivos del proyecto, filas de la base y registros."""
    contenido: dict[str, str] = {"registros de logging": registros}
    for ruta in kernel.context.project_root.rglob("*"):
        # Windows no deja leer el archivo de bloqueo mientras la plataforma está en marcha. No guarda datos:
        # solo se admite sin leer si está vacío.
        if sys.platform == "win32" and ruta.name == NOMBRE_BLOQUEO:
            assert ruta.stat().st_size == 0
            continue
        if ruta.is_file():
            contenido[f"archivo {ruta.relative_to(kernel.context.project_root)}"] = (
                ruta.read_bytes().decode("latin-1")
            )
    base = kernel.services.fetch(DATABASE)
    tablas = base.fetchall("SELECT name FROM sqlite_master WHERE type = 'table'")
    for (tabla,) in tablas:
        filas = base.fetchall(f'SELECT * FROM "{tabla}"')
        contenido[f"tabla {tabla}"] = "\n".join(repr(fila) for fila in filas)
    return contenido


def _filtraciones(contenido: dict[str, str], valores: list[str]) -> list[str]:
    hallazgos = []
    for lugar, texto in contenido.items():
        for valor in valores:
            if valor and valor in texto:
                hallazgos.append(lugar)
    return hallazgos


def test_la_contrasena_de_una_cuenta_no_aparece_en_ningun_sitio(
    plataforma: Kernel, entorno_con_marcador: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        ejecucion = plataforma.pruebas.ejecutar_suite(
            token,
            suite="credentials",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
        exportes = [
            plataforma.pruebas.exportar(token, ejecucion["id"], f)
            for f in ("json", "csv", "html", "txt")
        ]
        # El valor sí viajó al laboratorio: sin esto, la comprobación sería vacía.
        assert any(MARCADOR_CLAVE in str(c) for c in lab.campos_recibidos)

    plataforma.pruebas.inspeccionar(token, ejecucion["id"])
    plataforma.pruebas.historial(token)
    contenido = _todo_el_contenido(plataforma, caplog.text)
    for exporte in exportes:
        contenido[f"informe {exporte['formato']}"] = Path(exporte["ruta"]).read_text(
            encoding="utf-8"
        )
    contenido["resultado devuelto"] = repr(ejecucion)

    assert _filtraciones(contenido, [MARCADOR_CLAVE]) == []


def test_la_cookie_de_sesion_del_laboratorio_no_aparece_en_ningun_sitio(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Aquí la contraseña es la correcta del laboratorio: el inicio funciona y el servidor emite una cookie.
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    caplog.set_level(logging.DEBUG)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    try:
        install_administrator(kernel)
        token = _token(kernel)
        with LaboratorioHttp() as lab:
            kernel.pruebas.registrar_objetivo(
                token,
                lab.origen,
                confirmed=True,
                autorizacion="Laboratorio local: propietario de prueba",
            )
            ejecucion = kernel.pruebas.ejecutar_suite(
                token,
                suite="credentials",
                objetivo=lab.origen,
                formulario_id="login",
                cuentas=["a"],
                confirmed=True,
            )
            cookies = list(lab.sesiones_emitidas)
            kernel.pruebas.exportar(token, ejecucion["id"], "json")
        assert cookies, "el laboratorio debía emitir una cookie para la prueba"
        contenido = _todo_el_contenido(kernel, caplog.text)
        contenido["resultado devuelto"] = repr(ejecucion)
        assert _filtraciones(contenido, cookies + [CLAVE_A]) == []
    finally:
        kernel.stop()


def test_un_error_de_servidor_no_revela_la_contrasena_en_su_motivo(
    plataforma: Kernel, entorno_con_marcador: str
) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        lab.escenario.fallar_500 = True
        ejecucion = plataforma.pruebas.ejecutar_suite(
            token,
            suite="credentials",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )

    assert {r["resultado"] for r in ejecucion["resultados"]} == {"ERROR"}
    assert _filtraciones({"motivos": repr(ejecucion)}, [MARCADOR_CLAVE]) == []


def test_un_fallo_de_validacion_no_repite_el_valor_que_rechaza(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Un valor demasiado largo para el formulario se rechaza sin repetirlo en el mensaje de error.
    largo = "X" * 90 + "-SENSIBLE-LARGO"
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    monkeypatch.setenv(VAR_CLAVE_A, largo)
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    try:
        install_administrator(kernel)
        token = _token(kernel)
        with LaboratorioHttp() as lab:
            kernel.pruebas.registrar_objetivo(
                token,
                lab.origen,
                confirmed=True,
                autorizacion="Laboratorio local: propietario de prueba",
            )
            ejecucion = kernel.pruebas.ejecutar_suite(
                token,
                suite="credentials",
                objetivo=lab.origen,
                formulario_id="login",
                cuentas=["a"],
                confirmed=True,
            )
        # El laboratorio rechaza el valor largo (422): el motivo no debe repetirlo.
        assert any(r["codigo_http"] == 422 for r in ejecucion["resultados"])
        assert "SENSIBLE" not in repr(ejecucion)
        assert largo not in repr(ejecucion)
    finally:
        kernel.stop()


def test_la_base_y_el_proyecto_no_contienen_ninguna_contrasena_de_prueba(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    token = _token(kernel)
    with LaboratorioHttp() as lab:
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        ejecucion = kernel.pruebas.ejecutar_suite(
            token,
            suite="credentials",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a", "b"],
            confirmed=True,
        )
        exporte = kernel.pruebas.exportar(token, ejecucion["id"], "html")
    # Se lee todo antes de detener la plataforma: la base queda cerrada al parar.
    contenido = _todo_el_contenido(kernel, "")
    contenido["informe html"] = Path(exporte["ruta"]).read_text(encoding="utf-8")
    kernel.stop()

    # Solo las contraseñas: un código MFA numérico podría coincidir con cualquier otro número.
    secretos = [CLAVE_A, CLAVE_B]
    assert _filtraciones(contenido, secretos) == [], "un secreto de prueba quedó en el disco"


def test_el_buscador_de_filtraciones_encuentra_un_marcador_plantado(tmp_path: Path) -> None:
    # Control del propio buscador: si no detectara un valor plantado, las pruebas anteriores no probarían nada.
    archivo = tmp_path / "registro.txt"
    archivo.write_text(f"linea normal\n{MARCADOR_CLAVE}\n", encoding="utf-8")
    contenido = {"archivo planta": archivo.read_bytes().decode("latin-1")}
    assert _filtraciones(contenido, [MARCADOR_CLAVE]) == ["archivo planta"]
