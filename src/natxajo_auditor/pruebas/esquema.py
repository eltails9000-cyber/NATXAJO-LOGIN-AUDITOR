"""Carga y validación de la configuración de pruebas: formularios, cuentas sintéticas y límites.

Cada archivo es JSON con `"version"`. Los formularios aceptan la versión 1 (la original) y la 2, que
añade `campos_personalizados` y `metodo`. Un archivo sigue en versión 1 mientras no use ninguna función de
la versión 2, así que los archivos anteriores no cambian. Un error de validación indica la ruta del
campo, nunca el valor, para no reflejar datos sensibles en la salida. Los archivos no son obligatorios:
sin ellos, la lista correspondiente está vacía y los límites toman sus valores por defecto.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.secretos import tiene_forma_de_secreto
from natxajo_auditor.pruebas.campos import FECHA_ISO, NUMERO_DECIMAL, errores_de_definicion
from natxajo_auditor.pruebas.modelo import (
    CONTRASENA,
    CORREO_SINTETICO,
    IDENTIDAD,
    IDENTIFICADOR,
    LIMITES_MAXIMOS,
    LIMITES_MINIMOS,
    MAX_CAMPOS_PERSONALIZADOS,
    MAX_ETIQUETA,
    MAX_OPCIONES,
    MAX_TEXTO_CAMPO,
    METODOS_FORMULARIO,
    NOMBRE_CAMPO,
    RUTA,
    USUARIO_SINTETICO,
    VARIABLE_ENTORNO,
    CampoPersonalizado,
    Csrf,
    CuentaSintetica,
    Formulario,
    Limites,
    Mfa,
    Opcion,
    ReglasRespuesta,
    TipoCampo,
    TipoFormulario,
    campos_sensibles,
)

ARCHIVO_FORMULARIOS: Final = "formularios.json"
ARCHIVO_CUENTAS: Final = "cuentas.json"
ARCHIVO_LIMITES: Final = "limites.json"
VERSION_ESQUEMA: Final = 1
# Formularios: 1 es la forma original; 2 añade campos personalizados y el método de la solicitud.
VERSION_FORMULARIOS_AMPLIADA: Final = 2
VERSIONES_FORMULARIOS: Final = frozenset({VERSION_ESQUEMA, VERSION_FORMULARIOS_AMPLIADA})
MAX_VALOR_OPCION: Final = 80
VALOR_OPCION: Final = re.compile(r"[^\x00-\x1f\x7f]{1,80}")
MAX_ORDEN: Final = 999
MAX_ARCHIVO_BYTES: Final = 262_144
MAX_MARCADORES: Final = 10
MAX_MARCADOR_LEN: Final = 120
MAX_LONGITUD_CAMPO: Final = 1024
MAX_VALOR_EXTRA: Final = 200
CLAVES_CUENTA: Final = frozenset({"id", "usuario", "variable_contrasena", "variable_mfa", "correo"})
CLAVES_FORMULARIO: Final = frozenset(
    {
        "id",
        "tipo",
        "ruta",
        "campos",
        "longitudes",
        "extra",
        "csrf",
        "mfa",
        "respuesta",
        "campos_personalizados",
        "metodo",
    }
)
CLAVES_CAMPO: Final = frozenset(
    {
        "id",
        "nombre",
        "etiqueta",
        "tipo",
        "obligatorio",
        "activo",
        "orden",
        "predeterminado",
        "longitud_minima",
        "longitud_maxima",
        "minimo",
        "maximo",
        "fecha_minima",
        "fecha_maxima",
        "opciones",
    }
)
CLAVES_LIMITES: Final = frozenset(
    {"max_solicitudes", "max_cuentas", "concurrencia", "pausa_ms", "timeout_s", "max_intentos"}
)


def leer_json(
    path: Path, versiones: frozenset[int] = frozenset({VERSION_ESQUEMA})
) -> Mapping[str, Any] | None:
    """Objeto JSON del archivo, o None si no existe. Rechaza archivos grandes y mal formados."""
    if not path.exists():
        return None
    try:
        if path.stat().st_size > MAX_ARCHIVO_BYTES:
            raise ValidationError(f"{path.name}: el archivo supera {MAX_ARCHIVO_BYTES} bytes")
        datos: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"{path.name}: el archivo no es JSON válido") from exc
    if not isinstance(datos, dict) or datos.get("version") not in versiones:
        opciones = " o ".join(str(v) for v in sorted(versiones))
        raise ValidationError(f'{path.name}: se espera un objeto con "version": {opciones}')
    return datos


def validar_version_formularios(datos: Mapping[str, Any]) -> None:
    """La versión de un documento de formularios debe ser una de las que admite el motor."""
    if datos.get("version") not in VERSIONES_FORMULARIOS:
        opciones = " o ".join(str(v) for v in sorted(VERSIONES_FORMULARIOS))
        raise ValidationError(f'{ARCHIVO_FORMULARIOS}: se espera "version": {opciones}')


def cargar_formularios(directorio: Path) -> dict[str, Formulario]:
    datos = leer_json(directorio / ARCHIVO_FORMULARIOS, VERSIONES_FORMULARIOS)
    if datos is None:
        return {}
    return formularios_desde_datos(datos)


def formularios_desde_datos(datos: Mapping[str, Any]) -> dict[str, Formulario]:
    """Formularios de un documento ya leído. Es el mismo camino que usa el motor al cargar el archivo."""
    _solo_claves(datos, frozenset({"version", "formularios"}), ARCHIVO_FORMULARIOS)
    validar_version_formularios(datos)
    lista = _lista(datos.get("formularios"), "formularios", 0, 50)
    version = datos.get("version")
    resultado: dict[str, Formulario] = {}
    for indice, bruto in enumerate(lista):
        formulario = _formulario(bruto, f"formularios[{indice}]")
        if formulario.id in resultado:
            raise ValidationError(f"formularios: identificador repetido en '{formulario.id}'")
        if version == VERSION_ESQUEMA and usa_funciones_v2(formulario):
            raise ValidationError(
                f"formularios[{indice}]: usa campos personalizados o el método GET, que requieren "
                f'"version": {VERSION_FORMULARIOS_AMPLIADA}'
            )
        resultado[formulario.id] = formulario
    return resultado


def usa_funciones_v2(formulario: Formulario) -> bool:
    return bool(formulario.campos_personalizados) or formulario.metodo != "POST"


def version_necesaria(formularios: Mapping[str, Formulario]) -> int:
    """La versión mínima que puede leer estos formularios: 2 solo si usan funciones nuevas."""
    return (
        VERSION_FORMULARIOS_AMPLIADA
        if any(usa_funciones_v2(f) for f in formularios.values())
        else VERSION_ESQUEMA
    )


def formulario_desde_datos(bruto: object, ruta: str) -> Formulario:
    """Un único formulario con las mismas reglas que el archivo. `ruta` identifica el error."""
    return _formulario(bruto, ruta)


def cargar_cuentas(directorio: Path) -> dict[str, CuentaSintetica]:
    datos = leer_json(directorio / ARCHIVO_CUENTAS)
    if datos is None:
        return {}
    _solo_claves(datos, frozenset({"version", "cuentas"}), ARCHIVO_CUENTAS)
    lista = _lista(datos.get("cuentas"), "cuentas", 0, LIMITES_MAXIMOS.max_cuentas)
    cuentas: dict[str, CuentaSintetica] = {}
    usuarios: set[str] = set()
    for indice, bruto in enumerate(lista):
        cuenta = _cuenta(bruto, f"cuentas[{indice}]")
        if cuenta.id in cuentas or cuenta.usuario in usuarios:
            raise ValidationError(f"cuentas: identificador o usuario repetido en '{cuenta.id}'")
        cuentas[cuenta.id] = cuenta
        usuarios.add(cuenta.usuario)
    return cuentas


def cargar_limites(directorio: Path) -> Limites:
    datos = leer_json(directorio / ARCHIVO_LIMITES)
    if datos is None:
        return Limites()
    _solo_claves(datos, CLAVES_LIMITES | {"version"}, ARCHIVO_LIMITES)
    return Limites(
        max_solicitudes=_entero_en(
            datos,
            "max_solicitudes",
            LIMITES_MINIMOS.max_solicitudes,
            LIMITES_MAXIMOS.max_solicitudes,
            Limites().max_solicitudes,
        ),
        max_cuentas=_entero_en(
            datos,
            "max_cuentas",
            LIMITES_MINIMOS.max_cuentas,
            LIMITES_MAXIMOS.max_cuentas,
            Limites().max_cuentas,
        ),
        concurrencia=_entero_en(
            datos,
            "concurrencia",
            LIMITES_MINIMOS.concurrencia,
            LIMITES_MAXIMOS.concurrencia,
            Limites().concurrencia,
        ),
        pausa_ms=_entero_en(
            datos,
            "pausa_ms",
            LIMITES_MINIMOS.pausa_ms,
            LIMITES_MAXIMOS.pausa_ms,
            Limites().pausa_ms,
        ),
        timeout_s=_real_en(
            datos,
            "timeout_s",
            LIMITES_MINIMOS.timeout_s,
            LIMITES_MAXIMOS.timeout_s,
            Limites().timeout_s,
        ),
        max_intentos=_entero_en(
            datos,
            "max_intentos",
            LIMITES_MINIMOS.max_intentos,
            LIMITES_MAXIMOS.max_intentos,
            Limites().max_intentos,
        ),
    )


def _formulario(bruto: object, ruta: str) -> Formulario:
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, CLAVES_FORMULARIO, ruta)
    tipo = _tipo(objeto.get("tipo"), f"{ruta}.tipo")
    campos_bruto = _objeto(objeto.get("campos"), f"{ruta}.campos")
    _solo_claves(campos_bruto, frozenset({IDENTIDAD, CONTRASENA}), f"{ruta}.campos")
    campos = {
        rol: _texto(campos_bruto.get(rol), f"{ruta}.campos.{rol}", NOMBRE_CAMPO)
        for rol in (IDENTIDAD, CONTRASENA)
    }
    if len(set(campos.values())) != len(campos):
        raise ValidationError(f"{ruta}.campos: identidad y contraseña usan el mismo nombre")

    longitudes: dict[str, tuple[int, int]] = {}
    longitudes_bruto = _objeto(objeto.get("longitudes", {}), f"{ruta}.longitudes")
    _solo_claves(longitudes_bruto, frozenset({IDENTIDAD, CONTRASENA}), f"{ruta}.longitudes")
    for rol, par in longitudes_bruto.items():
        if not isinstance(par, list) or len(par) != 2:
            raise ValidationError(f"{ruta}.longitudes.{rol}: se espera [mínimo, máximo]")
        minimo = _entero_valor(par[0], f"{ruta}.longitudes.{rol}", 0, MAX_LONGITUD_CAMPO)
        maximo = _entero_valor(par[1], f"{ruta}.longitudes.{rol}", 0, MAX_LONGITUD_CAMPO)
        if minimo > maximo:
            raise ValidationError(f"{ruta}.longitudes.{rol}: el mínimo supera al máximo")
        longitudes[str(rol)] = (minimo, maximo)

    extra_bruto = _objeto(objeto.get("extra", {}), f"{ruta}.extra")
    extra: dict[str, str] = {}
    for nombre, valor in extra_bruto.items():
        campo = _texto(nombre, f"{ruta}.extra", NOMBRE_CAMPO)
        if campo in campos.values():
            raise ValidationError(f"{ruta}.extra: '{campo}' sobrescribe identidad o contraseña")
        if not isinstance(valor, str) or len(valor) > MAX_VALOR_EXTRA:
            raise ValidationError(f"{ruta}.extra.{campo}: se espera un texto corto")
        extra[campo] = valor

    csrf = _csrf(objeto.get("csrf"), f"{ruta}.csrf")
    mfa = _mfa(objeto.get("mfa"), f"{ruta}.mfa")
    if (tipo is TipoFormulario.USUARIO_CONTRASENA_MFA) != (mfa is not None):
        if mfa is None:
            raise ValidationError(f"{ruta}: el tipo usuario_contrasena_mfa exige el bloque mfa")
        raise ValidationError(
            f"{ruta}: el bloque mfa solo se admite con el tipo usuario_contrasena_mfa"
        )

    reservados = frozenset(
        {
            *campos.values(),
            *extra.keys(),
            *([csrf.campo] if csrf is not None else []),
            *([mfa.campo] if mfa is not None else []),
        }
    )
    personalizados = _campos_personalizados(
        objeto.get("campos_personalizados", []), f"{ruta}.campos_personalizados", reservados
    )
    metodo = objeto.get("metodo", "POST")
    if metodo not in METODOS_FORMULARIO:
        raise ValidationError(f"{ruta}.metodo: use POST o GET")

    formulario = Formulario(
        id=_texto(objeto.get("id"), f"{ruta}.id", IDENTIFICADOR),
        tipo=tipo,
        ruta=_ruta(objeto.get("ruta"), f"{ruta}.ruta"),
        campos=campos,
        longitudes=longitudes,
        extra=extra,
        reglas=_reglas(objeto.get("respuesta"), f"{ruta}.respuesta"),
        csrf=csrf,
        mfa=mfa,
        campos_personalizados=personalizados,
        metodo=str(metodo),
    )
    if formulario.metodo == "GET" and campos_sensibles(formulario):
        raise ValidationError(
            f"{ruta}.metodo: GET enviaría la contraseña en la URL; use POST, "
            "los formularios con credenciales no admiten GET"
        )
    return formulario


def _campos_personalizados(
    bruto: object, ruta: str, reservados: frozenset[str]
) -> tuple[CampoPersonalizado, ...]:
    lista = _lista(bruto, ruta, 0, MAX_CAMPOS_PERSONALIZADOS)
    campos = [_campo_personalizado(item, f"{ruta}[{indice}]") for indice, item in enumerate(lista)]
    if len({c.id for c in campos}) != len(campos):
        raise ValidationError(f"{ruta}: identificador de campo repetido")
    if len({c.nombre for c in campos}) != len(campos):
        raise ValidationError(f"{ruta}: nombre de campo repetido")
    if len({c.orden for c in campos}) != len(campos):
        raise ValidationError(f"{ruta}: dos campos tienen el mismo orden")
    for indice, campo in enumerate(campos):
        if campo.nombre in reservados:
            raise ValidationError(
                f"{ruta}[{indice}].nombre: ya se usa en identidad, contraseña, extra, csrf o mfa"
            )
    return tuple(sorted(campos, key=lambda c: c.orden))


def _campo_personalizado(bruto: object, ruta: str) -> CampoPersonalizado:
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, CLAVES_CAMPO, ruta)
    tipo = _tipo_campo(objeto.get("tipo"), f"{ruta}.tipo")
    _sin_claves_de_otro_tipo(objeto, tipo, ruta)
    campo = CampoPersonalizado(
        id=_texto(objeto.get("id"), f"{ruta}.id", IDENTIFICADOR),
        nombre=_texto(objeto.get("nombre"), f"{ruta}.nombre", NOMBRE_CAMPO),
        etiqueta=_etiqueta(objeto.get("etiqueta"), f"{ruta}.etiqueta"),
        tipo=tipo,
        obligatorio=_booleano(objeto.get("obligatorio"), f"{ruta}.obligatorio"),
        activo=_booleano(objeto.get("activo", True), f"{ruta}.activo"),
        orden=_entero_valor(objeto.get("orden"), f"{ruta}.orden", 0, MAX_ORDEN),
        predeterminado=_predeterminado(objeto.get("predeterminado"), f"{ruta}.predeterminado"),
        longitud_minima=_opcional_entero(objeto, "longitud_minima", ruta, MAX_TEXTO_CAMPO),
        longitud_maxima=_opcional_entero(objeto, "longitud_maxima", ruta, MAX_TEXTO_CAMPO),
        minimo=_opcional_decimal(objeto, "minimo", ruta),
        maximo=_opcional_decimal(objeto, "maximo", ruta),
        fecha_minima=_opcional_fecha(objeto, "fecha_minima", ruta),
        fecha_maxima=_opcional_fecha(objeto, "fecha_maxima", ruta),
        opciones=_opciones(objeto.get("opciones"), f"{ruta}.opciones", tipo),
    )
    errores = errores_de_definicion(campo)
    if errores:
        raise ValidationError(f"{ruta}: {errores[0]}")
    return campo


def _sin_claves_de_otro_tipo(objeto: Mapping[str, Any], tipo: TipoCampo, ruta: str) -> None:
    """Cada tipo admite solo sus restricciones. Una clave de otro tipo es un error, no se ignora."""
    permitidas: dict[TipoCampo, frozenset[str]] = {
        TipoCampo.TEXTO: frozenset({"longitud_minima", "longitud_maxima"}),
        TipoCampo.CORREO: frozenset(),
        TipoCampo.NUMERO: frozenset({"minimo", "maximo"}),
        TipoCampo.SELECCION: frozenset({"opciones"}),
        TipoCampo.FECHA: frozenset({"fecha_minima", "fecha_maxima"}),
        TipoCampo.BOOLEANO: frozenset(),
    }
    restricciones = {
        "longitud_minima",
        "longitud_maxima",
        "minimo",
        "maximo",
        "fecha_minima",
        "fecha_maxima",
        "opciones",
    }
    for clave in sorted(restricciones & set(objeto)):
        if clave not in permitidas[tipo]:
            raise ValidationError(f"{ruta}.{clave}: no se admite para el tipo {tipo.value}")


def _tipo_campo(valor: object, ruta: str) -> TipoCampo:
    try:
        return TipoCampo(str(valor))
    except ValueError as exc:
        opciones = ", ".join(sorted(t.value for t in TipoCampo))
        raise ValidationError(f"{ruta}: tipo no válido; use uno de: {opciones}") from exc


def _booleano(valor: object, ruta: str) -> bool:
    if not isinstance(valor, bool):
        raise ValidationError(f"{ruta}: se espera true o false")
    return valor


def _etiqueta(valor: object, ruta: str) -> str:
    """Texto visible. Puede contener cualquier carácter imprimible: se trata como dato, no como HTML."""
    if not isinstance(valor, str) or not 1 <= len(valor) <= MAX_ETIQUETA:
        raise ValidationError(f"{ruta}: se espera un texto de 1 a {MAX_ETIQUETA} caracteres")
    if any(ord(c) < 32 or ord(c) == 127 for c in valor):
        raise ValidationError(f"{ruta}: la etiqueta no admite caracteres de control")
    return valor


def _predeterminado(valor: object, ruta: str) -> str | None:
    if valor is None:
        return None
    if not isinstance(valor, str) or len(valor) > MAX_TEXTO_CAMPO:
        raise ValidationError(f"{ruta}: se espera un texto de hasta {MAX_TEXTO_CAMPO} caracteres")
    return valor


def _opcional_entero(objeto: Mapping[str, Any], clave: str, ruta: str, maximo: int) -> int | None:
    if objeto.get(clave) is None:
        return None
    return _entero_valor(objeto[clave], f"{ruta}.{clave}", 0, maximo)


def _opcional_decimal(objeto: Mapping[str, Any], clave: str, ruta: str) -> Decimal | None:
    valor = objeto.get(clave)
    if valor is None:
        return None
    if isinstance(valor, bool) or not isinstance(valor, (str, int)):
        raise ValidationError(f"{ruta}.{clave}: se espera un número escrito como texto")
    texto = str(valor)
    if NUMERO_DECIMAL.fullmatch(texto) is None:
        raise ValidationError(f"{ruta}.{clave}: se espera un número escrito como texto")
    return Decimal(texto)


def _opcional_fecha(objeto: Mapping[str, Any], clave: str, ruta: str) -> date | None:
    valor = objeto.get(clave)
    if valor is None:
        return None
    if not isinstance(valor, str) or FECHA_ISO.fullmatch(valor) is None:
        raise ValidationError(f"{ruta}.{clave}: se espera una fecha AAAA-MM-DD")
    try:
        return date.fromisoformat(valor)
    except ValueError as exc:
        raise ValidationError(f"{ruta}.{clave}: la fecha no existe") from exc


def _opciones(bruto: object, ruta: str, tipo: TipoCampo) -> tuple[Opcion, ...]:
    if tipo is not TipoCampo.SELECCION:
        return ()
    lista = _lista(bruto, ruta, 1, MAX_OPCIONES)
    opciones: list[Opcion] = []
    for indice, item in enumerate(lista):
        objeto = _objeto(item, f"{ruta}[{indice}]")
        _solo_claves(objeto, frozenset({"valor", "etiqueta"}), f"{ruta}[{indice}]")
        opciones.append(
            Opcion(
                valor=_texto(objeto.get("valor"), f"{ruta}[{indice}].valor", VALOR_OPCION),
                etiqueta=_etiqueta(objeto.get("etiqueta"), f"{ruta}[{indice}].etiqueta"),
            )
        )
    return tuple(opciones)


def _cuenta(bruto: object, ruta: str) -> CuentaSintetica:
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, CLAVES_CUENTA, ruta)
    variable_mfa = objeto.get("variable_mfa")
    correo = objeto.get("correo")
    return CuentaSintetica(
        id=_texto(objeto.get("id"), f"{ruta}.id", IDENTIFICADOR),
        usuario=_texto(objeto.get("usuario"), f"{ruta}.usuario", USUARIO_SINTETICO),
        variable_contrasena=_texto(
            objeto.get("variable_contrasena"), f"{ruta}.variable_contrasena", VARIABLE_ENTORNO
        ),
        variable_mfa=(
            None
            if variable_mfa is None
            else _texto(variable_mfa, f"{ruta}.variable_mfa", VARIABLE_ENTORNO)
        ),
        correo=None if correo is None else _texto(correo, f"{ruta}.correo", CORREO_SINTETICO),
    )


def _reglas(bruto: object, ruta: str) -> ReglasRespuesta:
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, frozenset({"exito", "fallo", "bloqueo", "ruta_login"}), ruta)
    return ReglasRespuesta(
        exito=_marcadores(objeto.get("exito"), f"{ruta}.exito", minimo=1),
        fallo=_marcadores(objeto.get("fallo"), f"{ruta}.fallo", minimo=1),
        bloqueo=_marcadores(objeto.get("bloqueo", []), f"{ruta}.bloqueo", minimo=0),
        ruta_login=_ruta(objeto.get("ruta_login"), f"{ruta}.ruta_login"),
    )


def _csrf(bruto: object, ruta: str) -> Csrf | None:
    if bruto is None:
        return None
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, frozenset({"campo", "pagina"}), ruta)
    return Csrf(
        campo=_texto(objeto.get("campo"), f"{ruta}.campo", NOMBRE_CAMPO),
        pagina=_ruta(objeto.get("pagina"), f"{ruta}.pagina"),
    )


def _mfa(bruto: object, ruta: str) -> Mfa | None:
    if bruto is None:
        return None
    objeto = _objeto(bruto, ruta)
    _solo_claves(objeto, frozenset({"campo", "ruta", "marcador"}), ruta)
    marcadores = _marcadores([objeto.get("marcador")], f"{ruta}.marcador", minimo=1)
    return Mfa(
        campo=_texto(objeto.get("campo"), f"{ruta}.campo", NOMBRE_CAMPO),
        ruta=_ruta(objeto.get("ruta"), f"{ruta}.ruta"),
        marcador=marcadores[0],
    )


def _tipo(valor: object, ruta: str) -> TipoFormulario:
    try:
        return TipoFormulario(str(valor))
    except ValueError as exc:
        opciones = ", ".join(sorted(t.value for t in TipoFormulario))
        raise ValidationError(f"{ruta}: tipo no válido; use uno de: {opciones}") from exc


def _marcadores(valor: object, ruta: str, *, minimo: int) -> tuple[str, ...]:
    lista = _lista(valor, ruta, minimo, MAX_MARCADORES)
    marcadores: list[str] = []
    for item in lista:
        if not isinstance(item, str) or not 1 <= len(item) <= MAX_MARCADOR_LEN:
            raise ValidationError(
                f"{ruta}: cada marcador debe tener entre 1 y {MAX_MARCADOR_LEN} caracteres"
            )
        marcadores.append(item)
    return tuple(marcadores)


def _lista(valor: object, ruta: str, minimo: int, maximo: int) -> list[Any]:
    if not isinstance(valor, list) or not minimo <= len(valor) <= maximo:
        raise ValidationError(f"{ruta}: se espera una lista de {minimo} a {maximo} elementos")
    return valor


def _objeto(valor: object, ruta: str) -> Mapping[str, Any]:
    if not isinstance(valor, dict):
        raise ValidationError(f"{ruta}: se espera un objeto")
    return valor


def _solo_claves(
    objeto: Mapping[str, Any], permitidas: frozenset[str] | Sequence[str], ruta: str
) -> None:
    desconocidas = sorted(set(objeto) - set(permitidas))
    if desconocidas:
        raise ValidationError(f"{ruta}: claves no admitidas: {', '.join(map(str, desconocidas))}")


def _ruta(valor: object, ruta: str) -> str:
    """Ruta de un formulario: sin consulta, fragmento ni segmento con forma de secreto.

    El mensaje no repite el valor: una ruta rechazada puede contener el secreto que se intentó guardar.
    """
    if not isinstance(valor, str) or RUTA.fullmatch(valor) is None:
        raise ValidationError(f"{ruta}: valor no válido")
    if tiene_forma_de_secreto(valor):
        raise ValidationError(f"{ruta}: la ruta tiene un segmento con forma de secreto")
    return valor


def _texto(valor: object, ruta: str, patron: re.Pattern[str]) -> str:
    if not isinstance(valor, str) or patron.fullmatch(valor) is None:
        raise ValidationError(f"{ruta}: valor no válido")
    return valor


def _entero_valor(valor: object, ruta: str, minimo: int, maximo: int) -> int:
    if isinstance(valor, bool) or not isinstance(valor, int) or not minimo <= valor <= maximo:
        raise ValidationError(f"{ruta}: se espera un entero entre {minimo} y {maximo}")
    return valor


def _entero_en(datos: Mapping[str, Any], clave: str, minimo: int, maximo: int, defecto: int) -> int:
    if clave not in datos:
        return defecto
    return _entero_valor(datos[clave], f"limites.json.{clave}", minimo, maximo)


def _real_en(
    datos: Mapping[str, Any], clave: str, minimo: float, maximo: float, defecto: float
) -> float:
    if clave not in datos:
        return defecto
    valor = datos[clave]
    if (
        isinstance(valor, bool)
        or not isinstance(valor, (int, float))
        or not minimo <= valor <= maximo
    ):
        raise ValidationError(
            f"limites.json.{clave}: se espera un número entre {minimo} y {maximo}"
        )
    return float(valor)
