"""Campos personalizados: integración con la CLI y comprobaciones estáticas del JavaScript del editor."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest

from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.campos import valor_base
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)
from tests.test_campos_personalizados_e2e import formulario

GUI_STATIC = Path(__file__).resolve().parents[1] / "src/natxajo_auditor/interfaces/gui/static"


@pytest.fixture
def cli_kernel(context: RuntimeContext, monkeypatch: pytest.MonkeyPatch) -> Kernel:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(
        context.config_dir,
        formularios=formulario(),
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


def _cli(kernel: Kernel, *argv: str) -> tuple[int, str, str]:
    salida = io.StringIO()
    errores = io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        [*argv, "--usuario", ADMIN_USER],
        salida=salida,
        errores=errores,
        entrada=io.StringIO(""),
        leer_contrasena=lambda _pregunta: ADMIN_PASSWORD,
    )
    return codigo, salida.getvalue(), errores.getvalue()


def test_forms_inspect_muestra_los_campos_personalizados_en_una_tabla(cli_kernel: Kernel) -> None:
    codigo, salida, errores = _cli(cli_kernel, "forms", "inspect", "registro")

    assert codigo == 0, errores
    assert "Campos personalizados:" in salida
    for nombre in ("edad", "ciudad", "acepta"):
        assert nombre in salida
    assert "viejo" in salida  # el desactivado también se lista, con su estado
    cabecera = next(
        linea for linea in salida.splitlines() if "obligatorio" in linea and "nombre" in linea
    )
    assert "activo" in cabecera


def test_forms_inspect_en_json_entrega_los_campos_con_su_forma(cli_kernel: Kernel) -> None:
    codigo, salida, _ = _cli(cli_kernel, "forms", "inspect", "registro", "--json")

    datos = json.loads(salida)
    assert codigo == 0
    assert datos["metodo"] == "POST"
    assert [c["nombre"] for c in datos["campos_personalizados"]][:2] == ["edad", "ciudad"]


def test_la_suite_custom_fields_se_ejecuta_desde_la_cli_contra_el_laboratorio(
    cli_kernel: Kernel,
) -> None:
    with LaboratorioHttp() as lab:
        registro, _, errores = _cli(
            cli_kernel,
            "targets",
            "add",
            lab.origen,
            "--confirmar",
            "--autorizacion",
            "Laboratorio local: propietario de prueba",
        )
        assert registro == 0, errores
        codigo, salida, errores = _cli(
            cli_kernel,
            "forms",
            "test",
            "--suite",
            "custom-fields",
            "--formulario",
            "registro",
            "--confirmar",
            "--json",
        )

    datos = json.loads(salida)
    assert codigo == 0, errores
    assert datos["estado"] == "completada"
    assert {r["resultado"] for r in datos["resultados"]} == {"PASS"}


def test_test_suites_list_incluye_la_suite_de_campos(cli_kernel: Kernel) -> None:
    codigo, salida, _ = _cli(cli_kernel, "test", "suites", "list")

    assert codigo == 0
    assert "custom-fields" in salida


# ----- Comprobaciones estáticas del JavaScript del editor -------------------------------------------

PROHIBIDO = re.compile(
    r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|\beval\s*\(|new Function\s*\("
)


@pytest.mark.parametrize("archivo", ["formularios.js", "core.js"])
def test_el_javascript_del_editor_no_inserta_html_ni_ejecuta_texto(archivo: str) -> None:
    texto = (GUI_STATIC / archivo).read_text(encoding="utf-8")
    hallazgos = [linea.strip() for linea in texto.splitlines() if PROHIBIDO.search(linea)]
    assert hallazgos == [], hallazgos


def test_los_valores_de_linea_base_de_un_campo_son_texto_plano() -> None:
    from natxajo_auditor.pruebas.esquema import formularios_desde_datos

    cargado = formularios_desde_datos(formulario())["registro"]
    for campo in cargado.campos_personalizados:
        valor = valor_base(campo)
        assert valor is None or ("<" not in valor and ">" not in valor)
