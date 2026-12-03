"""Campos personalizados: compatibilidad JSON, migración, copias de seguridad y editor.

Cubre el apartado E (compatibilidad) de la etapa 5.2. Cada prueba trabaja sobre un formularios.json real
en una carpeta temporal; las comprobaciones de «no cambia» comparan bytes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import sha256_bytes
from natxajo_auditor.pruebas import editor
from natxajo_auditor.pruebas.esquema import (
    ARCHIVO_FORMULARIOS,
    VERSIONES_FORMULARIOS,
    cargar_formularios,
    formularios_desde_datos,
    leer_json,
)
from natxajo_auditor.pruebas.modelo import TipoCampo
from tests.laboratorio_http import FORMULARIOS_PRUEBA

FORMULARIO_BASE: dict[str, Any] = {
    "id": "login",
    "tipo": "usuario_contrasena",
    "ruta": "/login",
    "campos": {"identidad": "usuario", "contrasena": "clave"},
    "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
    "extra": {},
    "respuesta": {
        "exito": ["Bienvenido"],
        "fallo": ["Credenciales"],
        "bloqueo": [],
        "ruta_login": "/login",
    },
}

CAMPO_NUMERO: dict[str, Any] = {
    "id": "edad",
    "nombre": "edad",
    "etiqueta": "Edad",
    "tipo": "numero",
    "obligatorio": True,
    "activo": True,
    "orden": 0,
    "minimo": "18",
    "maximo": "99",
}


def _documento(version: int, formularios: list[dict[str, Any]]) -> dict[str, Any]:
    return {"version": version, "formularios": formularios}


def _con(**cambios: Any) -> dict[str, Any]:
    entrada = json.loads(json.dumps(FORMULARIO_BASE))
    entrada.update(cambios)
    return entrada


def _archivo(directorio: Path, documento: Any) -> Path:
    directorio.mkdir(parents=True, exist_ok=True)
    ruta = directorio / ARCHIVO_FORMULARIOS
    ruta.write_text(json.dumps(documento, ensure_ascii=False, indent=2), encoding="utf-8")
    return ruta


# ----- Lectura de formularios antiguos y nuevos ----------------------------------------------------


def test_un_archivo_de_version_1_sin_campos_se_lee_sin_cambios(tmp_path: Path) -> None:
    _archivo(tmp_path / "pruebas", FORMULARIOS_PRUEBA)

    formularios = cargar_formularios(tmp_path / "pruebas")

    assert set(formularios) == {"login", "acceso", "mfa"}
    assert all(f.campos_personalizados == () for f in formularios.values())
    assert all(f.metodo == "POST" for f in formularios.values())


def test_un_archivo_de_version_2_sin_funciones_nuevas_tambien_se_lee() -> None:
    formularios = formularios_desde_datos(_documento(2, [_con()]))
    assert formularios["login"].campos_personalizados == ()


def test_la_version_3_se_rechaza_con_un_mensaje_que_indica_las_admitidas(tmp_path: Path) -> None:
    _archivo(tmp_path / "pruebas", _documento(3, [_con()]))

    with pytest.raises(ValidationError, match="1 o 2"):
        cargar_formularios(tmp_path / "pruebas")


def test_un_archivo_de_version_1_con_campos_personalizados_se_rechaza() -> None:
    with pytest.raises(ValidationError, match='"version": 2'):
        formularios_desde_datos(_documento(1, [_con(campos_personalizados=[CAMPO_NUMERO])]))


def test_un_archivo_de_version_1_con_metodo_get_se_rechaza() -> None:
    # Un formulario con contraseña no admite GET en ninguna versión: la URL no puede llevar credenciales.
    with pytest.raises(ValidationError, match="GET enviaría la contraseña"):
        formularios_desde_datos(_documento(1, [_con(metodo="GET")]))
    with pytest.raises(ValidationError, match="GET enviaría la contraseña"):
        formularios_desde_datos(_documento(2, [_con(metodo="GET")]))


def test_el_metodo_solo_admite_get_o_post() -> None:
    with pytest.raises(ValidationError, match="POST o GET"):
        formularios_desde_datos(_documento(2, [_con(metodo="PUT")]))


def test_un_json_que_no_es_objeto_se_rechaza(tmp_path: Path) -> None:
    _archivo(tmp_path / "pruebas", ["no", "es", "objeto"])
    with pytest.raises(ValidationError, match="no es JSON válido|se espera un objeto"):
        leer_json(tmp_path / "pruebas" / ARCHIVO_FORMULARIOS, VERSIONES_FORMULARIOS)


def test_un_json_truncado_se_rechaza_sin_mostrar_su_contenido(tmp_path: Path) -> None:
    carpeta = tmp_path / "pruebas"
    carpeta.mkdir()
    (carpeta / ARCHIVO_FORMULARIOS).write_text(
        '{"version": 2, "formularios": [{"id": "secreto-', encoding="utf-8"
    )

    with pytest.raises(ValidationError) as info:
        cargar_formularios(carpeta)

    assert "secreto" not in str(info.value)
    assert "no es JSON válido" in str(info.value)


def test_una_clave_desconocida_en_un_campo_se_rechaza_con_su_ruta() -> None:
    campo = dict(CAMPO_NUMERO, clave_inventada=1)
    with pytest.raises(ValidationError, match="claves no admitidas: clave_inventada"):
        formularios_desde_datos(_documento(2, [_con(campos_personalizados=[campo])]))


def test_los_limites_de_cantidad_se_aplican() -> None:
    campos = [dict(CAMPO_NUMERO, id=f"c{i}", nombre=f"c{i}", orden=i) for i in range(21)]
    with pytest.raises(ValidationError, match="se espera una lista de 0 a 20"):
        formularios_desde_datos(_documento(2, [_con(campos_personalizados=campos)]))


# ----- Escritura, versión y migración --------------------------------------------------------------


@pytest.fixture
def config_pruebas(tmp_path: Path) -> Path:
    carpeta = tmp_path / "pruebas"
    carpeta.mkdir()
    return carpeta


def _datos_nuevo(**cambios: Any) -> dict[str, Any]:
    datos = _con(id="nuevo", ruta="/nuevo")
    datos.update(cambios)
    return datos


def test_guardar_un_formulario_sin_funciones_nuevas_escribe_la_version_1(
    config_pruebas: Path,
) -> None:
    editor.guardar(config_pruebas, _datos_nuevo(), "crear")

    assert (
        json.loads((config_pruebas / ARCHIVO_FORMULARIOS).read_text(encoding="utf-8"))["version"]
        == 1
    )


def test_guardar_campos_personalizados_escribe_la_version_2(config_pruebas: Path) -> None:
    editor.guardar(config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO]), "crear")

    assert (
        json.loads((config_pruebas / ARCHIVO_FORMULARIOS).read_text(encoding="utf-8"))["version"]
        == 2
    )


def test_una_version_ya_alcanzada_nunca_baja(config_pruebas: Path) -> None:
    _archivo(config_pruebas, _documento(2, [_con(id="antiguo", ruta="/antiguo")]))

    editor.guardar(config_pruebas, _datos_nuevo(), "crear")

    assert (
        json.loads((config_pruebas / ARCHIVO_FORMULARIOS).read_text(encoding="utf-8"))["version"]
        == 2
    )


def test_los_formularios_no_editados_se_conservan_byte_a_byte(config_pruebas: Path) -> None:
    antiguo = _con(id="antiguo", ruta="/antiguo")
    _archivo(config_pruebas, _documento(1, [antiguo]))

    editor.guardar(config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO]), "crear")

    datos = json.loads((config_pruebas / ARCHIVO_FORMULARIOS).read_text(encoding="utf-8"))
    assert datos["formularios"][0] == antiguo


def test_una_copia_de_seguridad_se_crea_antes_de_cada_cambio(config_pruebas: Path) -> None:
    original = _documento(1, [_con(id="antiguo", ruta="/antiguo")])
    ruta = _archivo(config_pruebas, original)
    antes = ruta.read_bytes()

    resultado = editor.guardar(
        config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO]), "crear"
    )

    assert resultado.respaldo is not None
    assert (config_pruebas / resultado.respaldo).read_bytes() == antes
    assert sha256_bytes(antes) == resultado.huella_anterior


def test_una_copia_de_seguridad_se_puede_restaurar_y_se_lee(config_pruebas: Path) -> None:
    ruta = _archivo(config_pruebas, _documento(1, [_con(id="antiguo", ruta="/antiguo")]))
    resultado = editor.guardar(
        config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO]), "crear"
    )
    copia = config_pruebas / str(resultado.respaldo)

    ruta.write_bytes(copia.read_bytes())

    restaurados = cargar_formularios(config_pruebas)
    assert set(restaurados) == {"antiguo"}


def test_un_formulario_con_campos_no_valido_no_modifica_el_archivo(config_pruebas: Path) -> None:
    ruta = _archivo(config_pruebas, _documento(1, [_con(id="antiguo", ruta="/antiguo")]))
    antes = ruta.read_bytes()
    malo = _datos_nuevo(campos_personalizados=[dict(CAMPO_NUMERO, minimo="99", maximo="18")])

    with pytest.raises(ValidationError):
        editor.guardar(config_pruebas, malo, "crear")

    assert ruta.read_bytes() == antes


def test_editar_un_campo_conserva_los_demas_campos(config_pruebas: Path) -> None:
    segundo = dict(CAMPO_NUMERO, id="peso", nombre="peso", orden=1, minimo="1", maximo="300")
    editor.guardar(
        config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO, segundo]), "crear"
    )

    cambiado = dict(CAMPO_NUMERO, etiqueta="Edad en años")
    editor.guardar(
        config_pruebas, _datos_nuevo(campos_personalizados=[cambiado, segundo]), "editar"
    )

    cargado = cargar_formularios(config_pruebas)["nuevo"]
    etiquetas = {c.id: c.etiqueta for c in cargado.campos_personalizados}
    assert etiquetas == {"edad": "Edad en años", "peso": "Edad"}


def test_el_formulario_con_campos_sobrevive_a_un_ciclo_completo_de_serializacion(
    config_pruebas: Path,
) -> None:
    completo = {
        "id": "completo",
        "nombre": "completo",
        "etiqueta": "Completo",
        "tipo": "seleccion",
        "obligatorio": False,
        "activo": True,
        "orden": 0,
        "predeterminado": "b",
        "opciones": [{"valor": "a", "etiqueta": "A"}, {"valor": "b", "etiqueta": "B"}],
    }
    otros = [
        {
            "id": "fecha",
            "nombre": "fecha",
            "etiqueta": "Fecha",
            "tipo": "fecha",
            "obligatorio": True,
            "activo": True,
            "orden": 1,
            "fecha_minima": "2026-01-01",
            "fecha_maxima": "2026-12-31",
        },
        {
            "id": "texto",
            "nombre": "texto",
            "etiqueta": "Texto",
            "tipo": "texto",
            "obligatorio": True,
            "activo": False,
            "orden": 2,
            "longitud_minima": 3,
            "longitud_maxima": 9,
        },
        {
            "id": "correo",
            "nombre": "correo",
            "etiqueta": "Correo",
            "tipo": "correo",
            "obligatorio": False,
            "activo": True,
            "orden": 3,
        },
        {
            "id": "flag",
            "nombre": "flag",
            "etiqueta": "Flag",
            "tipo": "booleano",
            "obligatorio": False,
            "activo": True,
            "orden": 4,
            "predeterminado": "false",
        },
    ]
    editor.guardar(
        config_pruebas,
        _datos_nuevo(campos_personalizados=[completo, *otros], metodo="POST"),
        "crear",
    )

    primero = cargar_formularios(config_pruebas)["nuevo"]
    datos = editor.a_datos(primero)
    segunda_ronda = formularios_desde_datos(_documento(2, [datos]))["nuevo"]

    assert segunda_ronda == primero
    assert {c.tipo for c in primero.campos_personalizados} == {
        TipoCampo.SELECCION,
        TipoCampo.FECHA,
        TipoCampo.TEXTO,
        TipoCampo.CORREO,
        TipoCampo.BOOLEANO,
    }
    assert primero.metodo == "POST"


def test_la_vista_previa_muestra_la_linea_base_y_no_envia_nada(config_pruebas: Path) -> None:
    editor.guardar(config_pruebas, _datos_nuevo(campos_personalizados=[CAMPO_NUMERO]), "crear")
    formulario = cargar_formularios(config_pruebas)["nuevo"]

    vista = editor.previsualizar(formulario)

    assert vista["sin_envio"] is True
    assert vista["solicitud"]["campos"]["edad"] == "18"
    assert vista["casos_por_suite"]["custom-fields"] > 0
