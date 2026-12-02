"""Campos personalizados: seguridad de las entradas (apartado G de la etapa 5.2).

Las etiquetas, nombres y opciones son datos: se validan, se guardan como texto y nunca se interpretan.
"""

from __future__ import annotations

from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas import editor
from natxajo_auditor.pruebas.campos import errores_de_definicion, validar_valor
from natxajo_auditor.pruebas.esquema import formularios_desde_datos
from natxajo_auditor.pruebas.formulario import construir_campos
from natxajo_auditor.pruebas.modelo import CampoPersonalizado, TipoCampo

ETIQUETA_HTML: str = '<img src=x onerror="alert(1)"><script>x()</script>'


def _formulario(campos: list[dict[str, Any]]) -> dict[str, Any]:
    return {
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


def _texto(**cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "dato",
        "nombre": "dato",
        "etiqueta": "Dato",
        "tipo": "texto",
        "obligatorio": False,
        "activo": True,
        "orden": 0,
    }
    base.update(cambios)
    return base


def _seleccion(opciones: list[dict[str, str]], **cambios: Any) -> dict[str, Any]:
    return _texto(tipo="seleccion", opciones=opciones, **cambios)


# ----- Etiquetas con contenido HTML ---------------------------------------------------------------


def test_una_etiqueta_con_html_se_guarda_como_texto_sin_interpretarla() -> None:
    formulario = formularios_desde_datos(_formulario([_texto(etiqueta=ETIQUETA_HTML)]))["f"]
    campo = formulario.campos_personalizados[0]

    assert campo.etiqueta == ETIQUETA_HTML


def test_la_etiqueta_con_html_sobrevive_al_guardado_sin_escapes_ejecutables(tmp_path: Any) -> None:
    carpeta = tmp_path / "pruebas"
    carpeta.mkdir()
    datos = _formulario([_texto(etiqueta=ETIQUETA_HTML)])["formularios"][0]
    editor.guardar(carpeta, datos, "crear")

    cargado = formularios_desde_datos(
        {
            "version": 2,
            "formularios": [
                editor.a_datos(
                    formularios_desde_datos(_formulario([_texto(etiqueta=ETIQUETA_HTML)]))["f"]
                )
            ],
        }
    )["f"]
    assert cargado.campos_personalizados[0].etiqueta == ETIQUETA_HTML


@pytest.mark.parametrize("etiqueta", ["", "x" * 81, "con\ncontrol", "tab\tdentro", "nul\x00"])
def test_una_etiqueta_fuera_de_limites_o_con_control_se_rechaza(etiqueta: str) -> None:
    with pytest.raises(ValidationError, match="etiqueta|caracteres|texto"):
        formularios_desde_datos(_formulario([_texto(etiqueta=etiqueta)]))


# ----- Opciones manipuladas ----------------------------------------------------------------------


def test_una_opcion_con_caracteres_de_control_en_su_valor_se_rechaza() -> None:
    opciones = [{"valor": "a\x00", "etiqueta": "A"}]
    with pytest.raises(ValidationError, match="valor no válido"):
        formularios_desde_datos(_formulario([_seleccion(opciones)]))


def test_una_opcion_con_html_en_su_etiqueta_se_guarda_como_dato() -> None:
    opciones = [{"valor": "a", "etiqueta": ETIQUETA_HTML}]
    campo = formularios_desde_datos(_formulario([_seleccion(opciones)]))["f"].campos_personalizados[
        0
    ]

    assert campo.opciones[0].etiqueta == ETIQUETA_HTML


def test_un_valor_manipulado_que_no_es_una_opcion_se_rechaza() -> None:
    campo = formularios_desde_datos(
        _formulario(
            [_seleccion([{"valor": "a", "etiqueta": "A"}, {"valor": "b", "etiqueta": "B"}])]
        )
    )["f"].campos_personalizados[0]

    for manipulado in ("a\x00", "A", "a ", "b'; DROP", "a,b", "../a"):
        assert validar_valor(campo, manipulado).valido is False


def test_las_opciones_duplicadas_se_rechazan_al_cargar() -> None:
    opciones = [{"valor": "a", "etiqueta": "A"}, {"valor": "a", "etiqueta": "Otra"}]
    with pytest.raises(ValidationError, match="mismo valor"):
        formularios_desde_datos(_formulario([_seleccion(opciones)]))


def test_mas_de_cincuenta_opciones_se_rechazan() -> None:
    opciones = [{"valor": f"v{i}", "etiqueta": f"E{i}"} for i in range(51)]
    with pytest.raises(ValidationError, match="0 a 50|1 a 50"):
        formularios_desde_datos(_formulario([_seleccion(opciones)]))


def test_una_opcion_con_una_clave_extra_se_rechaza() -> None:
    opciones = [{"valor": "a", "etiqueta": "A", "script": "x"}]
    with pytest.raises(ValidationError, match="claves no admitidas"):
        formularios_desde_datos(_formulario([_seleccion(opciones)]))


def test_el_predeterminado_de_una_seleccion_debe_ser_una_de_sus_opciones() -> None:
    opciones = [{"valor": "a", "etiqueta": "A"}]
    with pytest.raises(ValidationError, match="predeterminado"):
        formularios_desde_datos(_formulario([_seleccion(opciones, predeterminado="z")]))


# ----- Identificadores duplicados y nombres reservados ----------------------------------------------


def test_los_identificadores_de_campo_repetidos_se_rechazan() -> None:
    with pytest.raises(ValidationError, match="identificador de campo repetido"):
        formularios_desde_datos(_formulario([_texto(), _texto(nombre="otro", orden=1)]))


def test_los_nombres_de_campo_repetidos_se_rechazan() -> None:
    with pytest.raises(ValidationError, match="nombre de campo repetido"):
        formularios_desde_datos(_formulario([_texto(), _texto(id="otro", orden=1)]))


def test_dos_campos_con_el_mismo_orden_se_rechazan() -> None:
    with pytest.raises(ValidationError, match="mismo orden"):
        formularios_desde_datos(_formulario([_texto(), _texto(id="otro", nombre="otro")]))


@pytest.mark.parametrize("nombre", ["usuario", "clave"])
def test_un_campo_no_puede_sobrescribir_identidad_ni_contrasena(nombre: str) -> None:
    # El nombre real de identidad y contraseña en este formulario es «usuario» y «clave».
    with pytest.raises(ValidationError, match="ya se usa"):
        formularios_desde_datos(_formulario([_texto(nombre=nombre)]))


def test_un_campo_no_puede_usar_el_nombre_de_un_extra() -> None:
    datos = _formulario([_texto(nombre="origen")])
    datos["formularios"][0]["extra"] = {"origen": "web"}
    with pytest.raises(ValidationError, match="ya se usa"):
        formularios_desde_datos(datos)


# ----- JSON malformado y límites ---------------------------------------------------------------------


def test_una_clave_de_tipo_ajeno_se_rechaza_en_vez_de_ignorarse() -> None:
    # Un límite numérico en un campo de texto es un error de configuración, no un dato que se descarta.
    with pytest.raises(ValidationError, match="no se admite para el tipo texto"):
        formularios_desde_datos(_formulario([_texto(minimo="1")]))


def test_un_numero_como_flotante_en_json_se_rechaza() -> None:
    campo = _texto(tipo="numero", minimo=1.5)
    with pytest.raises(ValidationError, match="número escrito como texto"):
        formularios_desde_datos(_formulario([campo]))


def test_una_fecha_inexistente_se_rechaza() -> None:
    campo = _texto(tipo="fecha", fecha_minima="2026-02-30")
    with pytest.raises(ValidationError, match="no existe|AAAA-MM-DD"):
        formularios_desde_datos(_formulario([campo]))


def test_un_campo_de_tipo_desconocido_se_rechaza() -> None:
    with pytest.raises(ValidationError, match="tipo no válido"):
        formularios_desde_datos(_formulario([_texto(tipo="ejecutable")]))


def test_un_campo_con_activo_no_booleano_se_rechaza() -> None:
    with pytest.raises(ValidationError, match="true o false"):
        formularios_desde_datos(_formulario([_texto(activo="no")]))


def test_mas_de_veinte_campos_se_rechazan() -> None:
    campos = [_texto(id=f"c{i}", nombre=f"c{i}", orden=i) for i in range(21)]
    with pytest.raises(ValidationError, match="0 a 20"):
        formularios_desde_datos(_formulario(campos))


# ----- Campos desactivados ---------------------------------------------------------------------------


def test_un_campo_desactivado_no_bloquea_el_formulario_aunque_sea_obligatorio() -> None:
    campo = CampoPersonalizado(
        id="viejo",
        nombre="viejo",
        etiqueta="Viejo",
        tipo=TipoCampo.TEXTO,
        obligatorio=True,
        activo=False,
        orden=0,
        predeterminado="no-cumple-el-minimo-pero-esta-desactivado",
        longitud_minima=50,
    )
    assert errores_de_definicion(campo) == []


def test_un_campo_desactivado_nunca_se_envia_aunque_se_le_asigne_valor() -> None:
    cargado = formularios_desde_datos(
        _formulario([_texto(id="viejo", nombre="viejo", activo=False, obligatorio=True, orden=0)])
    )["f"]

    campos = construir_campos(
        cargado,
        identidad="prueba-a",
        contrasena="x",
        personalizados={"viejo": "valor"},
    )

    assert "viejo" not in campos
    assert set(campos) == {"usuario", "clave"}


def test_un_identificador_desconocido_en_una_solicitud_se_rechaza() -> None:
    cargado = formularios_desde_datos(_formulario([_texto()]))["f"]
    with pytest.raises(ValidationError, match="no declara"):
        construir_campos(
            cargado, identidad="prueba-a", contrasena="x", personalizados={"inventado": "v"}
        )


def test_una_identidad_que_contiene_html_se_envia_como_dato_sin_codificar_como_marcado() -> None:
    cargado = formularios_desde_datos(_formulario([_texto()]))["f"]
    campos = construir_campos(cargado, identidad="<b>prueba</b>", contrasena="x")

    assert campos["usuario"] == "<b>prueba</b>"
