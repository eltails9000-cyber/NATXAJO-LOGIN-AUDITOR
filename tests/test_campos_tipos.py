"""Campos personalizados: modelo, tipos, obligatoriedad, validación por tipo y estados de cada valor.

Cubre los apartados A (modelo), B (tipos), C (obligatoriedad) y D (validación) de la etapa 5.2.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import pytest

from natxajo_auditor.pruebas.campos import (
    casos_del_campo,
    errores_de_definicion,
    validar_valor,
    valor_base,
    valor_de_prueba,
)
from natxajo_auditor.pruebas.esquema import formularios_desde_datos
from natxajo_auditor.pruebas.modelo import CampoPersonalizado, Opcion, TipoCampo


def _campo(**cambios: Any) -> CampoPersonalizado:
    base: dict[str, Any] = {
        "id": "dato",
        "nombre": "dato",
        "etiqueta": "Dato",
        "tipo": TipoCampo.TEXTO,
        "obligatorio": False,
        "activo": True,
        "orden": 0,
    }
    base.update(cambios)
    return CampoPersonalizado(**base)


def _seleccion(*valores: str, **cambios: Any) -> CampoPersonalizado:
    opciones = tuple(Opcion(valor=v, etiqueta=v.upper()) for v in valores)
    return _campo(tipo=TipoCampo.SELECCION, opciones=opciones, **cambios)


# ----- A. Modelo ---------------------------------------------------------------------------------


def test_un_campo_se_crea_con_todos_sus_atributos() -> None:
    campo = _campo(obligatorio=True, predeterminado="x", longitud_minima=1, longitud_maxima=5)

    assert campo.id == "dato"
    assert campo.nombre == "dato"
    assert campo.etiqueta == "Dato"
    assert campo.tipo is TipoCampo.TEXTO
    assert campo.obligatorio is True
    assert campo.activo is True
    assert campo.orden == 0
    assert campo.predeterminado == "x"


def test_editar_un_campo_crea_una_copia_y_no_muta_el_original() -> None:
    original = _campo(etiqueta="Antes")
    editado = _campo(etiqueta="Después", obligatorio=True)

    assert original.etiqueta == "Antes"
    assert editado.etiqueta == "Después"
    assert original.obligatorio is False


def test_la_desactivacion_es_un_atributo_y_no_borra_el_campo() -> None:
    campo = _campo(activo=False)
    assert campo.activo is False
    assert campo.id == "dato"


@pytest.mark.parametrize("tipo", list(TipoCampo))
def test_cada_tipo_tiene_una_validacion_propia_y_un_valor_de_prueba_valido(tipo: TipoCampo) -> None:
    if tipo is TipoCampo.SELECCION:
        campo = _seleccion("a", "b")
    elif tipo is TipoCampo.NUMERO:
        campo = _campo(tipo=tipo, minimo=Decimal(1), maximo=Decimal(9), obligatorio=True)
    elif tipo is TipoCampo.FECHA:
        campo = _campo(tipo=tipo, obligatorio=True)
    else:
        campo = _campo(tipo=tipo, obligatorio=True)

    assert validar_valor(campo, valor_de_prueba(campo)).valido is True


# ----- B. Tipos ----------------------------------------------------------------------------------


def test_texto_respeta_longitud_minima_y_maxima() -> None:
    campo = _campo(longitud_minima=2, longitud_maxima=4)

    assert validar_valor(campo, "ab").valido is True
    assert validar_valor(campo, "abcd").valido is True
    assert validar_valor(campo, "a").valido is False
    assert validar_valor(campo, "abcde").valido is False


def test_texto_rechaza_caracteres_de_control() -> None:
    assert validar_valor(_campo(), "linea\nnueva").valido is False
    assert validar_valor(_campo(), "tab\there").valido is False


@pytest.mark.parametrize(
    ("valor", "valido"),
    [
        ("usuario@example.com", True),
        ("nombre.apellido+etiqueta@sub.dominio.co", True),
        ("a@b.io", True),
        ("sin-arroba.com", False),
        ("doble@@example.com", False),
        ("con espacio@example.com", False),
        ("sin-punto@dominio", False),
    ],
)
def test_correo_valida_el_formato_sin_ser_excesivamente_estricto(valor: str, valido: bool) -> None:
    assert validar_valor(_campo(tipo=TipoCampo.CORREO), valor).valido is valido


@pytest.mark.parametrize(
    ("valor", "valido"),
    [
        ("0", True),
        ("-5", True),
        ("12.5", True),
        ("18", True),
        ("99", True),
        ("100", False),
        ("-11", False),
    ],
)
def test_numero_respeta_sus_limites_y_admite_cero(valor: str, valido: bool) -> None:
    campo = _campo(tipo=TipoCampo.NUMERO, minimo=Decimal(-10), maximo=Decimal("99.5"))
    assert validar_valor(campo, valor).valido is valido


def test_numero_cero_es_un_valor_y_no_una_ausencia() -> None:
    campo = _campo(tipo=TipoCampo.NUMERO, obligatorio=True)
    assert validar_valor(campo, "0").valido is True
    assert validar_valor(campo, "").valido is False


@pytest.mark.parametrize("valor", ["1e3", "NaN", "12,5", " 4", "4 ", "dos", "1.1234567"])
def test_numero_rechaza_notaciones_no_decimales(valor: str) -> None:
    assert validar_valor(_campo(tipo=TipoCampo.NUMERO), valor).valido is False


def test_seleccion_solo_acepta_sus_valores_exactos() -> None:
    campo = _seleccion("a", "b")
    assert validar_valor(campo, "a").valido is True
    assert validar_valor(campo, "A").valido is False
    assert validar_valor(campo, "c").valido is False
    assert validar_valor(campo, "a b").valido is False


@pytest.mark.parametrize(
    ("valor", "valido"),
    [
        ("2026-02-28", True),
        ("2028-02-29", True),
        ("2026-02-29", False),
        ("2026-13-01", False),
        ("2026-1-5", False),
        ("20260101", False),
    ],
)
def test_fecha_valida_fechas_reales_con_formato_iso(valor: str, valido: bool) -> None:
    assert validar_valor(_campo(tipo=TipoCampo.FECHA), valor).valido is valido


def test_fecha_respeta_sus_limites() -> None:
    from datetime import date

    campo = _campo(
        tipo=TipoCampo.FECHA,
        fecha_minima=date(2026, 1, 1),
        fecha_maxima=date(2026, 12, 31),
    )
    assert validar_valor(campo, "2026-01-01").valido is True
    assert validar_valor(campo, "2026-12-31").valido is True
    assert validar_valor(campo, "2025-12-31").valido is False
    assert validar_valor(campo, "2027-01-01").valido is False


@pytest.mark.parametrize(
    ("valor", "valido"),
    [("true", True), ("false", True), ("True", False), ("1", False), ("sí", False), ("on", False)],
)
def test_booleano_solo_acepta_true_o_false_exactos(valor: str, valido: bool) -> None:
    assert validar_valor(_campo(tipo=TipoCampo.BOOLEANO), valor).valido is valido


# ----- C. Obligatoriedad -------------------------------------------------------------------------


def test_obligatorio_presente_y_valido_pasa() -> None:
    assert validar_valor(_campo(obligatorio=True), "algo").valido is True


def test_obligatorio_ausente_falla() -> None:
    veredicto = validar_valor(_campo(obligatorio=True), None)
    assert veredicto.valido is False
    assert veredicto.motivo == "obligatorio ausente"


def test_obligatorio_vacio_falla() -> None:
    veredicto = validar_valor(_campo(obligatorio=True), "")
    assert veredicto.valido is False
    assert veredicto.motivo == "obligatorio vacío"


def test_opcional_presente_y_valido_pasa() -> None:
    assert validar_valor(_campo(obligatorio=False), "algo").valido is True


def test_opcional_ausente_es_valido() -> None:
    veredicto = validar_valor(_campo(obligatorio=False), None)
    assert veredicto.valido is True
    assert veredicto.motivo == "opcional ausente"


def test_opcional_vacio_es_valido_sin_enviarse_como_valor() -> None:
    veredicto = validar_valor(_campo(obligatorio=False, longitud_minima=3), "")
    assert veredicto.valido is True
    assert veredicto.motivo == "opcional vacío"


def test_booleano_false_no_es_una_ausencia() -> None:
    campo = _campo(tipo=TipoCampo.BOOLEANO, obligatorio=True)
    assert validar_valor(campo, "false").valido is True
    assert validar_valor(campo, None).valido is False


def test_un_campo_desactivado_no_tiene_linea_base() -> None:
    assert valor_base(_campo(activo=False, obligatorio=True)) is None


def test_el_predeterminado_sustituye_a_la_linea_base_de_un_opcional() -> None:
    assert valor_base(_campo(obligatorio=False, predeterminado="x")) == "x"
    assert valor_base(_campo(obligatorio=False)) is None


def test_un_predeterminado_que_no_cumple_el_tipo_se_rechaza() -> None:
    errores = errores_de_definicion(_campo(tipo=TipoCampo.NUMERO, predeterminado="no"))
    assert errores
    assert "predeterminado" in errores[0]


# ----- D. Validación: límites, opciones, formatos y predeterminados -------------------------------


def test_los_casos_de_un_campo_numerico_cubren_limites_y_cero() -> None:
    campo = _campo(tipo=TipoCampo.NUMERO, obligatorio=True, minimo=Decimal(18), maximo=Decimal(99))
    nombres = {sufijo for sufijo, _ in casos_del_campo(campo)}

    assert {
        "obligatorio-ausente",
        "obligatorio-vacio",
        "valor-valido",
        "cero",
        "tipo-incorrecto",
        "fuera-de-limites",
    } <= nombres


def test_una_opcion_no_permitida_se_genera_como_caso_negativo() -> None:
    campo = _seleccion("a", "b")
    casos = dict(casos_del_campo(campo))

    assert validar_valor(campo, casos["opcion-no-permitida"]).valido is False


def test_las_opciones_duplicadas_se_detectan_por_valor_y_por_etiqueta() -> None:
    por_valor = _campo(
        tipo=TipoCampo.SELECCION,
        opciones=(Opcion("a", "Uno"), Opcion("a", "Dos")),
    )
    por_etiqueta = _campo(
        tipo=TipoCampo.SELECCION,
        opciones=(Opcion("a", "Uno"), Opcion("b", "uno")),
    )
    assert any("mismo valor" in e for e in errores_de_definicion(por_valor))
    assert any("misma etiqueta" in e for e in errores_de_definicion(por_etiqueta))


def test_una_seleccion_sin_opciones_no_es_valida() -> None:
    assert errores_de_definicion(_campo(tipo=TipoCampo.SELECCION)) != []


def test_limites_invertidos_no_son_validos() -> None:
    assert errores_de_definicion(_campo(longitud_minima=5, longitud_maxima=2))
    assert errores_de_definicion(
        _campo(tipo=TipoCampo.NUMERO, minimo=Decimal(9), maximo=Decimal(1))
    )


def test_un_valor_predeterminado_que_viola_un_limite_no_se_acepta() -> None:
    campo = _campo(
        tipo=TipoCampo.NUMERO, minimo=Decimal(18), maximo=Decimal(99), predeterminado="7"
    )
    assert any("predeterminado" in e for e in errores_de_definicion(campo))


def test_el_valor_de_prueba_de_cada_tipo_respeta_sus_limites() -> None:
    casos = [
        _campo(tipo=TipoCampo.TEXTO, longitud_minima=20, longitud_maxima=25, obligatorio=True),
        _campo(tipo=TipoCampo.NUMERO, minimo=Decimal(500), maximo=Decimal(600), obligatorio=True),
        _campo(tipo=TipoCampo.NUMERO, minimo=Decimal(-900), maximo=Decimal(-800), obligatorio=True),
        _seleccion("uno", "dos", obligatorio=True),
    ]
    for campo in casos:
        assert validar_valor(campo, valor_de_prueba(campo)).valido is True


def test_formularios_con_campos_se_aceptan_solo_si_son_coherentes() -> None:
    base = {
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
                "campos_personalizados": [
                    {
                        "id": "n",
                        "nombre": "n",
                        "etiqueta": "N",
                        "tipo": "numero",
                        "obligatorio": True,
                        "activo": True,
                        "orden": 0,
                        "minimo": "5",
                        "maximo": "1",
                    }
                ],
            }
        ],
    }
    with pytest.raises(Exception, match="mínimo supera"):
        formularios_desde_datos(base)


@pytest.mark.parametrize("valor", ["٣", "１２", "1２", "٣.٥"])
def test_numero_solo_admite_digitos_ascii(valor: str) -> None:
    # Regresión: \d casaba dígitos de otros alfabetos y Decimal los convertía en silencio.
    campo = _campo(tipo=TipoCampo.NUMERO, obligatorio=True)

    assert validar_valor(campo, valor).valido is False


@pytest.mark.parametrize("valor", ["２０２６-01-01", "2026-٠١-01"])
def test_fecha_solo_admite_digitos_ascii(valor: str) -> None:
    campo = _campo(tipo=TipoCampo.FECHA, obligatorio=True)

    assert validar_valor(campo, valor).valido is False
