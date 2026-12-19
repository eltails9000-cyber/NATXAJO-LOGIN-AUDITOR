"""Editor de formularios de prueba: crea o edita un formulario de config/pruebas/formularios.json.

- La validación usa el mismo parser que el motor (`formulario_desde_datos`). Lo que se guarda puede
  cargarse después: el archivo completo se vuelve a validar antes de escribirlo.
- Los formularios que no se editan se conservan tal cual estaban en el archivo.
- Los campos personalizados y el método GET son de la versión 2 del archivo. Un archivo que no los usa
  se escribe en versión 1, igual que antes; una versión nueva solo se escribe cuando hace falta, y
  nunca baja la versión que ya tenía el archivo.
- No hay operación para eliminar formularios.
- Antes de reemplazar el archivo se guarda una copia con fecha. La escritura es atómica. Justo antes
  de reemplazarlo se comprueba que el archivo no ha cambiado desde que se leyó. Esto reduce la
  ventana de carrera; no es un bloqueo entre procesos.
- La vista previa no envía ninguna petición. Describe la estructura de la solicitud sin contraseñas
  y cuenta los casos que genera cada suite.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import atomic_write_bytes, sha256_bytes
from natxajo_auditor.pruebas.campos import (
    texto_decimal,
    valor_base,
)
from natxajo_auditor.pruebas.esquema import (
    ARCHIVO_FORMULARIOS,
    MAX_ARCHIVO_BYTES,
    VERSION_ESQUEMA,
    VERSION_FORMULARIOS_AMPLIADA,
    formulario_desde_datos,
    formularios_desde_datos,
    usa_funciones_v2,
)
from natxajo_auditor.pruebas.matrices import generar_casos
from natxajo_auditor.pruebas.modelo import (
    SUITES,
    CampoPersonalizado,
    Credencial,
    Formulario,
)

MODOS: Final = ("crear", "editar")
# Credencial ficticia solo para contar casos. Nunca se envía ni aparece en la salida.
_USUARIO_VISTA: Final = "prueba-vista"
_CONTRASENA_VISTA: Final = "vista-sin-envio"


@dataclass(frozen=True)
class Guardado:
    formulario_id: str
    accion: str
    respaldo: str | None
    huella_anterior: str
    huella_nueva: str


def a_datos(formulario: Formulario) -> dict[str, Any]:
    """Forma JSON de un formulario, la misma que acepta el parser."""
    datos: dict[str, Any] = {
        "id": formulario.id,
        "tipo": formulario.tipo.value,
        "ruta": formulario.ruta,
        "campos": dict(formulario.campos),
        "longitudes": {rol: list(par) for rol, par in formulario.longitudes.items()},
        "extra": dict(formulario.extra),
    }
    if formulario.csrf is not None:
        datos["csrf"] = {"campo": formulario.csrf.campo, "pagina": formulario.csrf.pagina}
    if formulario.mfa is not None:
        datos["mfa"] = {
            "campo": formulario.mfa.campo,
            "ruta": formulario.mfa.ruta,
            "marcador": formulario.mfa.marcador,
        }
    datos["respuesta"] = {
        "exito": list(formulario.reglas.exito),
        "fallo": list(formulario.reglas.fallo),
        "bloqueo": list(formulario.reglas.bloqueo),
        "ruta_login": formulario.reglas.ruta_login,
    }
    if formulario.campos_personalizados:
        datos["campos_personalizados"] = [
            a_datos_campo(campo) for campo in formulario.campos_personalizados
        ]
    if formulario.metodo != "POST":
        datos["metodo"] = formulario.metodo
    return datos


def a_datos_campo(campo: CampoPersonalizado) -> dict[str, Any]:
    """Forma JSON de un campo personalizado. Solo se escriben las restricciones de su tipo."""
    datos: dict[str, Any] = {
        "id": campo.id,
        "nombre": campo.nombre,
        "etiqueta": campo.etiqueta,
        "tipo": campo.tipo.value,
        "obligatorio": campo.obligatorio,
        "activo": campo.activo,
        "orden": campo.orden,
    }
    if campo.predeterminado is not None:
        datos["predeterminado"] = campo.predeterminado
    if campo.longitud_minima is not None:
        datos["longitud_minima"] = campo.longitud_minima
    if campo.longitud_maxima is not None:
        datos["longitud_maxima"] = campo.longitud_maxima
    if campo.minimo is not None:
        datos["minimo"] = texto_decimal(campo.minimo)
    if campo.maximo is not None:
        datos["maximo"] = texto_decimal(campo.maximo)
    if campo.fecha_minima is not None:
        datos["fecha_minima"] = campo.fecha_minima.isoformat()
    if campo.fecha_maxima is not None:
        datos["fecha_maxima"] = campo.fecha_maxima.isoformat()
    if campo.opciones:
        datos["opciones"] = [{"valor": o.valor, "etiqueta": o.etiqueta} for o in campo.opciones]
    return datos


def previsualizar(formulario: Formulario) -> dict[str, Any]:
    """Estructura de la solicitud y número de casos por suite. No hay ninguna conexión."""
    cuenta = Credencial(usuario=_USUARIO_VISTA, contrasena=_CONTRASENA_VISTA)
    casos = {suite: len(generar_casos(suite, formulario, [("vista", cuenta)])) for suite in SUITES}
    campos: dict[str, str] = {
        formulario.campos["identidad"]: "<identidad de la cuenta sintética>",
        formulario.campos["contrasena"]: "<contraseña de la variable de entorno>",
    }
    campos.update(formulario.extra)
    # Línea base de los campos personalizados: son valores de prueba o predeterminados, no secretos.
    for campo in formulario.campos_personalizados:
        if campo.activo:
            valor = valor_base(campo)
            if valor is not None:
                campos[campo.nombre] = valor
    solicitud: dict[str, Any] = {
        "metodo": formulario.metodo,
        "ruta": formulario.ruta,
        "campos": campos,
    }
    if formulario.csrf is not None:
        solicitud["token_csrf"] = {
            "campo": formulario.csrf.campo,
            "obtenido_de": formulario.csrf.pagina,
        }
    if formulario.mfa is not None:
        solicitud["segundo_factor"] = {"campo": formulario.mfa.campo, "ruta": formulario.mfa.ruta}
    return {
        "formulario": formulario.id,
        "tipo": formulario.tipo.value,
        "sin_envio": True,
        "solicitud": solicitud,
        "respuesta": {
            "exito": list(formulario.reglas.exito),
            "fallo": list(formulario.reglas.fallo),
            "bloqueo": list(formulario.reglas.bloqueo),
            "ruta_login": formulario.reglas.ruta_login,
        },
        "casos_por_suite": casos,
    }


def guardar(carpeta: Path, datos: Mapping[str, object], modo: str) -> Guardado:
    """Crea o edita un formulario en `carpeta/formularios.json`. Lanza ValidationError si no procede."""
    if modo not in MODOS:
        raise ValidationError("modo no válido: use crear o editar")
    ruta = carpeta / ARCHIVO_FORMULARIOS
    if ruta.is_symlink():
        raise ValidationError(f"{ARCHIVO_FORMULARIOS} no puede ser un enlace simbólico")
    anterior = _leer_bytes(ruta)
    lista = _formularios_actuales(anterior)
    nuevo = formulario_desde_datos(datos, "formulario")
    posicion = _posicion(lista, nuevo.id)
    if modo == "crear" and posicion is not None:
        raise ValidationError(f"ya existe un formulario con el identificador '{nuevo.id}'")
    if modo == "editar" and posicion is None:
        raise ValidationError(f"no existe el formulario '{nuevo.id}' que se quiere editar")
    if posicion is None:
        lista.append(a_datos(nuevo))
    else:
        lista[posicion] = a_datos(nuevo)
    documento = {"version": _version_documento(anterior, nuevo, lista), "formularios": lista}
    contenido = (json.dumps(documento, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(contenido) > MAX_ARCHIVO_BYTES:
        raise ValidationError("el archivo de formularios superaría el tamaño permitido")
    # Lo que se escribe debe poder cargarse con el mismo camino que usa el motor.
    formularios_desde_datos(json.loads(contenido))

    respaldo: str | None = None
    if anterior is not None:
        respaldo = _nombre_respaldo(carpeta)
        atomic_write_bytes(carpeta / respaldo, anterior)
    if _leer_bytes(ruta) != anterior:
        raise ValidationError(
            f"{ARCHIVO_FORMULARIOS} cambió durante la edición; vuelva a intentarlo"
        )
    atomic_write_bytes(ruta, contenido)
    return Guardado(
        formulario_id=nuevo.id,
        accion="creado" if posicion is None else "actualizado",
        respaldo=respaldo,
        huella_anterior="" if anterior is None else sha256_bytes(anterior),
        huella_nueva=sha256_bytes(contenido),
    )


def deshacer(carpeta: Path, guardado: Guardado) -> None:
    """Revierte un guardado: devuelve el archivo a su contenido anterior y borra la copia que ese guardado
    creó. Lo usa el servicio cuando el evento de auditoría no se puede registrar: un cambio sin rastro no
    debe quedar en el archivo de formularios."""
    ruta = carpeta / ARCHIVO_FORMULARIOS
    if guardado.respaldo is None:
        # No había archivo antes del guardado: se vuelve a no tener archivo.
        ruta.unlink(missing_ok=True)
        return
    copia = carpeta / guardado.respaldo
    atomic_write_bytes(ruta, copia.read_bytes())
    copia.unlink(missing_ok=True)


def _version_documento(anterior: bytes | None, nuevo: Formulario, lista: list[Any]) -> int:
    """La versión mínima que necesita el documento, sin bajar la que ya tenía el archivo."""
    actual = VERSION_ESQUEMA
    if anterior is not None:
        datos = json.loads(anterior.decode("utf-8"))
        actual = int(datos.get("version", VERSION_ESQUEMA))
    necesita_v2 = usa_funciones_v2(nuevo) or any(_entrada_usa_v2(e) for e in lista)
    necesaria = VERSION_FORMULARIOS_AMPLIADA if necesita_v2 else VERSION_ESQUEMA
    return max(actual, necesaria)


def _entrada_usa_v2(entrada: object) -> bool:
    if not isinstance(entrada, dict):
        return False
    return bool(entrada.get("campos_personalizados")) or entrada.get("metodo", "POST") != "POST"


def _leer_bytes(ruta: Path) -> bytes | None:
    if not ruta.is_file():
        return None
    if ruta.stat().st_size > MAX_ARCHIVO_BYTES:
        raise ValidationError(f"{ARCHIVO_FORMULARIOS} supera el tamaño permitido")
    return ruta.read_bytes()


def _formularios_actuales(contenido: bytes | None) -> list[Any]:
    """Entradas del archivo actual, sin interpretar. Un archivo inválido no se toca."""
    if contenido is None:
        return []
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError(f"{ARCHIVO_FORMULARIOS} no es JSON válido; no se modifica") from None
    if not isinstance(datos, dict):
        raise ValidationError(f"{ARCHIVO_FORMULARIOS} debe contener un objeto; no se modifica")
    formularios_desde_datos(datos)
    lista = datos.get("formularios", [])
    if not isinstance(lista, list):
        raise ValidationError(f"{ARCHIVO_FORMULARIOS}: formularios debe ser una lista")
    return list(lista)


def _posicion(lista: list[Any], identificador: str) -> int | None:
    for indice, entrada in enumerate(lista):
        if isinstance(entrada, dict) and entrada.get("id") == identificador:
            return indice
    return None


def _nombre_respaldo(carpeta: Path) -> str:
    marca = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    base = f"{ARCHIVO_FORMULARIOS}.{marca}.bak"
    nombre = base
    contador = 1
    while (carpeta / nombre).exists():
        nombre = f"{base}.{contador}"
        contador += 1
    return nombre
