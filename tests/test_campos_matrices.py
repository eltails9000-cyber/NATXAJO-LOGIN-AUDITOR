"""Generador de matrices con campos personalizados: crecimiento lineal, un fallo por caso y cobertura."""

from __future__ import annotations

from typing import Any

import pytest

from natxajo_auditor.pruebas.esquema import formularios_desde_datos
from natxajo_auditor.pruebas.matrices import generar_casos
from natxajo_auditor.pruebas.modelo import Credencial, Observado

CREDENCIAL = Credencial(usuario="prueba-a", contrasena="clave-sintetica-a-0001")


def _formulario(campos: list[dict[str, Any]]) -> Any:
    datos = {
        "version": 2,
        "formularios": [
            {
                "id": "f",
                "tipo": "usuario_contrasena",
                "ruta": "/f",
                "campos": {"identidad": "usuario", "contrasena": "clave"},
                "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
                "extra": {},
                "respuesta": {"exito": ["ok"], "fallo": ["no"], "bloqueo": [], "ruta_login": "/f"},
                "campos_personalizados": campos,
            }
        ],
    }
    return formularios_desde_datos(datos)["f"]


def _campo(i: int, **cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": f"c{i}",
        "nombre": f"c{i}",
        "etiqueta": f"Campo {i}",
        "tipo": "numero",
        "obligatorio": True,
        "activo": True,
        "orden": i,
        "minimo": "1",
        "maximo": "9",
    }
    base.update(cambios)
    if base["tipo"] != "numero":
        base.pop("minimo", None)
        base.pop("maximo", None)
    return base


def test_la_matriz_crece_en_linea_con_los_campos_activos() -> None:
    uno = generar_casos("custom-fields", _formulario([_campo(0)]), [("a", CREDENCIAL)])
    veinte = generar_casos(
        "custom-fields",
        _formulario([_campo(i) for i in range(20)]),
        [("a", CREDENCIAL)],
    )

    # Un caso global («formulario-valido») más, y ocho casos por cada campo activo.
    assert len(veinte) == 20 * (len(uno) - 1) + 1
    assert len(veinte) <= 20 * 8 + 1


def test_cada_caso_de_campo_cambia_exactamente_un_valor_respecto_a_la_linea_base() -> None:
    formulario = _formulario([_campo(i) for i in range(3)])
    casos = generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])

    for caso in casos:
        mapa = dict(caso.valores_personalizados or {})
        base = {"c0": "1", "c1": "1", "c2": "1"}
        diferencias = {k for k in base if mapa.get(k) != base[k]}
        assert len(diferencias) <= 1, caso.id


def test_los_obligatorios_se_esperan_rechazados_cuando_faltan_o_estan_vacios() -> None:
    casos = generar_casos("custom-fields", _formulario([_campo(0)]), [("a", CREDENCIAL)])
    por_id = {c.id: c for c in casos}

    assert por_id["campo-c0-obligatorio-ausente"].esperado is Observado.RECHAZADA
    assert por_id["campo-c0-obligatorio-vacio"].esperado is Observado.RECHAZADA


def test_el_opcional_omitido_se_espera_aceptado_y_no_es_un_caso_negativo() -> None:
    formulario = _formulario([_campo(0, obligatorio=False)])
    casos = generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])
    omitido = next(c for c in casos if c.id == "campo-c0-opcional-omitido")

    assert omitido.esperado is Observado.ACEPTADA


def test_los_casos_distinguen_ausente_tipo_limites_y_opcion() -> None:
    formulario = _formulario(
        [
            _campo(0),
            _campo(1, tipo="seleccion", opciones=[{"valor": "a", "etiqueta": "A"}]),
            _campo(2, tipo="fecha", fecha_minima="2026-01-01", fecha_maxima="2026-12-31"),
        ]
    )
    ids = {c.id for c in generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])}

    assert {
        "campo-c0-obligatorio-ausente",
        "campo-c0-tipo-incorrecto",
        "campo-c0-fuera-de-limites",
    } <= ids
    assert "campo-c1-opcion-no-permitida" in ids
    assert {"campo-c2-fuera-de-limites", "campo-c2-tipo-incorrecto"} <= ids


def test_un_campo_desactivado_no_genera_casos() -> None:
    formulario = _formulario([_campo(0), _campo(1, activo=False)])
    ids = {c.id for c in generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])}

    assert not any(i.startswith("campo-c1-") for i in ids)


def test_las_suites_existentes_no_cambian_con_campos_personalizados() -> None:
    sin = _formulario([])
    con = _formulario([_campo(0, obligatorio=False)])
    antes = {c.id: c.esperado for c in generar_casos("validation", sin, [("a", CREDENCIAL)])}
    despues = {c.id: c.esperado for c in generar_casos("validation", con, [("a", CREDENCIAL)])}

    assert antes == despues


@pytest.mark.parametrize("suite", ["validation", "format", "credentials", "synthetic-accounts"])
def test_las_suites_existentes_usan_la_linea_base_de_los_campos_obligatorios(suite: str) -> None:
    formulario = _formulario([_campo(0)])
    casos = generar_casos(suite, formulario, [("a", CREDENCIAL)])
    for caso in casos:
        assert caso.valores_personalizados is None, caso.id


def test_el_formulario_valido_es_un_caso_global_aceptado() -> None:
    formulario = _formulario([_campo(i) for i in range(3)])
    casos = generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])

    globales = [c for c in casos if c.id == "formulario-valido"]
    assert len(globales) == 1
    assert globales[0].esperado is Observado.ACEPTADA
    assert dict(globales[0].valores_personalizados or {}) == {"c0": "1", "c1": "1", "c2": "1"}


def test_un_opcional_ausente_no_hace_invalido_el_formulario_valido() -> None:
    # El caso global omite el opcional: su ausencia es válida, así que el formulario se espera aceptado.
    formulario = _formulario([_campo(0), _campo(1, obligatorio=False, minimo="5", maximo="9")])
    casos = generar_casos("custom-fields", formulario, [("a", CREDENCIAL)])

    global_ = next(c for c in casos if c.id == "formulario-valido")
    assert global_.esperado is Observado.ACEPTADA
    assert "c1" not in dict(global_.valores_personalizados or {}) or (
        dict(global_.valores_personalizados or {})["c1"] is None
    )
