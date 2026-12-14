"""Modelo del motor de pruebas HTTP: resultados, formularios, límites y catálogo de pruebas.

Las credenciales viven solo en memoria durante una ejecución. Los tipos marcan con `repr=False`
los campos secretos para que no aparezcan en trazas ni en registros.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from enum import StrEnum
from typing import Final

from natxajo_auditor.core.secretos import tiene_forma_de_secreto

IDENTIFICADOR: Final = re.compile(r"[a-z][a-z0-9-]{0,39}")
NOMBRE_CAMPO: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}")
RUTA: Final = re.compile(r"/[A-Za-z0-9_./-]{0,199}")


def ruta_admisible(valor: str) -> bool:
    """Ruta de la forma /a/b, sin consulta ni fragmento, y sin ningún segmento con forma de secreto.

    Un token en la ruta (por ejemplo /sesion/<valor>) pasa el patrón RUTA, así que la comprobación
    de forma es la que impide guardarlo en formularios.json o enviarlo como destino de una prueba.
    """
    return RUTA.fullmatch(valor) is not None and not tiene_forma_de_secreto(valor)


USUARIO_SINTETICO: Final = re.compile(r"(?:prueba|sintetica)-[a-z0-9][a-z0-9-]{0,30}")
CORREO_SINTETICO: Final = re.compile(
    r"[a-z0-9][a-z0-9._-]{0,40}@(?:example\.(?:com|org|net)|[a-z0-9-]+\.(?:invalid|test))"
)
VARIABLE_ENTORNO: Final = re.compile(r"NATXAJO_PRUEBA_[A-Z0-9_]{1,50}")
# Límites de los campos personalizados. Acotan la matriz: el número de casos crece linealmente.
MAX_CAMPOS_PERSONALIZADOS: Final = 20
MAX_OPCIONES: Final = 50
MAX_TEXTO_CAMPO: Final = 1000
MAX_ETIQUETA: Final = 80
METODOS_FORMULARIO: Final = ("POST", "GET")

# Roles lógicos de los campos. El nombre real del campo en cada formulario se declara en su esquema.
IDENTIDAD: Final = "identidad"
CONTRASENA: Final = "contrasena"


# Respuesta observada tras clasificarla. Es lo que el servidor hizo, no el resultado de la prueba.
class Observado(StrEnum):
    ACEPTADA = "aceptada"
    RECHAZADA = "rechazada"
    BLOQUEADA = "bloqueada"
    INCONSISTENTE = "inconsistente"
    ERROR = "error"


# Resultado de la prueba. BLOCKED: un control del servidor bloqueó la solicitud. ERROR: fallo técnico.
class Resultado(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class TipoFormulario(StrEnum):
    USUARIO_CONTRASENA = "usuario_contrasena"
    CORREO_CONTRASENA = "correo_contrasena"
    NOMBRE_USUARIO_CONTRASENA = "nombre_usuario_contrasena"
    IDENTIFICADOR_CONTRASENA = "identificador_contrasena"
    USUARIO_CONTRASENA_MFA = "usuario_contrasena_mfa"


@dataclass(frozen=True)
class Limites:
    """Límites de una ejecución. Los valores se validan contra LIMITES_MAXIMOS y LIMITES_MINIMOS."""

    max_solicitudes: int = 100
    max_cuentas: int = 10
    concurrencia: int = 1
    pausa_ms: int = 0
    timeout_s: float = 5.0
    max_intentos: int = 6


LIMITES_MAXIMOS: Final = Limites(
    max_solicitudes=500,
    max_cuentas=50,
    concurrencia=4,
    pausa_ms=5000,
    timeout_s=30.0,
    max_intentos=10,
)
LIMITES_MINIMOS: Final = Limites(
    max_solicitudes=1,
    max_cuentas=1,
    concurrencia=1,
    pausa_ms=0,
    timeout_s=0.5,
    max_intentos=1,
)


@dataclass(frozen=True)
class CuentaSintetica:
    """Cuenta de prueba declarada en configuración. La contraseña se lee del entorno, no se guarda."""

    id: str
    usuario: str
    variable_contrasena: str
    variable_mfa: str | None = None
    correo: str | None = None


@dataclass(frozen=True)
class Credencial:
    usuario: str
    contrasena: str = field(repr=False)
    correo: str | None = None
    codigo_mfa: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Csrf:
    campo: str
    pagina: str


@dataclass(frozen=True)
class Mfa:
    campo: str
    ruta: str
    marcador: str


@dataclass(frozen=True)
class ReglasRespuesta:
    """Marcadores que el formulario usa para interpretar la respuesta del servidor."""

    exito: tuple[str, ...]
    fallo: tuple[str, ...]
    bloqueo: tuple[str, ...]
    ruta_login: str


class TipoCampo(StrEnum):
    """Tipo de dato de un campo personalizado. Cada tipo tiene su propia validación."""

    TEXTO = "texto"
    CORREO = "correo"
    NUMERO = "numero"
    SELECCION = "seleccion"
    FECHA = "fecha"
    BOOLEANO = "booleano"


@dataclass(frozen=True)
class Opcion:
    """Opción de un campo de selección: el valor que se envía y la etiqueta que se muestra."""

    valor: str
    etiqueta: str


@dataclass(frozen=True)
class CampoPersonalizado:
    """Campo definido por el administrador. Solo las restricciones de su tipo tienen valor.

    Los valores llegan a la solicitud como texto: números en notación decimal, fechas ISO
    (AAAA-MM-DD), booleanos como «true» o «false» y selecciones por su valor.
    """

    id: str
    nombre: str
    etiqueta: str
    tipo: TipoCampo
    obligatorio: bool
    activo: bool
    orden: int
    predeterminado: str | None = None
    longitud_minima: int | None = None
    longitud_maxima: int | None = None
    minimo: Decimal | None = None
    maximo: Decimal | None = None
    fecha_minima: date | None = None
    fecha_maxima: date | None = None
    opciones: tuple[Opcion, ...] = ()


@dataclass(frozen=True)
class Formulario:
    id: str
    tipo: TipoFormulario
    ruta: str
    campos: Mapping[str, str]
    longitudes: Mapping[str, tuple[int, int]]
    extra: Mapping[str, str]
    reglas: ReglasRespuesta
    csrf: Csrf | None = None
    mfa: Mfa | None = None
    campos_personalizados: tuple[CampoPersonalizado, ...] = ()
    metodo: str = "POST"


@dataclass(frozen=True)
class Caso:
    """Una solicitud de formulario con su resultado esperado. La contraseña solo vive en memoria.

    `valores_personalizados` asigna a cada campo activo su valor en texto, `None` si se omite o
    `""` si se envía vacío. Si es `None` (no declarado), la solicitud usa la línea base del formulario.
    """

    id: str
    formulario: Formulario
    esperado: Observado
    cuenta: str | None
    identidad: str | None
    contrasena: str | None = field(default=None, repr=False)
    valores_personalizados: Mapping[str, str | None] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class ResultadoCaso:
    posicion: int
    caso_id: str
    formulario_id: str
    tipo: str
    cuenta: str | None
    resultado: Resultado
    esperado: str
    observado: str
    codigo_http: int | None
    duracion_ms: int | None
    motivo: str


SUITES: Final[Mapping[str, str]] = {
    "validation": "Campos vacíos, omitidos o formulario vacío: el servidor debe rechazar la solicitud.",
    "format": "Longitudes mínimas y máximas, caracteres especiales y formato de correo inválido.",
    "credentials": "Credencial sintética válida, contraseña incorrecta y cuenta inexistente.",
    "synthetic-accounts": "Cada cuenta sintética: credencial válida y contraseña incorrecta.",
    "login-validation": "Agrupa las suites validation y format.",
    "custom-fields": "Campos personalizados: obligatorios, opcionales, tipos, límites y opciones.",
}

PROCEDURES: Final[Mapping[str, str]] = {
    "rate-limit": "Intentos incorrectos sobre una cuenta sintética hasta observar bloqueo, con tope.",
    "csrf": "Envío sin token, con token incorrecto y con token válido.",
    "mfa": "Primer factor, código incorrecto y código de prueba válido.",
    "sessions": "Atributos HttpOnly, Secure y SameSite de las cookies de sesión.",
    "response-check": "Diferencias de respuesta entre una cuenta existente y una inexistente.",
    "security-headers": "CSP, nosniff, protección frente a encuadre, Referrer-Policy y HSTS.",
    "tls": "Certificado verificado, protocolo TLS admitido y días hasta su caducidad.",
    "timing": "Tiempo mediano de respuesta: cuenta existente frente a inexistente, con cinco muestras.",
}


def campos_sensibles(formulario: Formulario) -> tuple[str, ...]:
    """Nombres reales de los campos que son credenciales: la contraseña y, si existe, el código MFA.

    Son los que nunca deben ir en la URL: con GET quedarían en los registros del objetivo y en el historial
    del navegador. La contraseña está en todos los tipos de formulario, así que un formulario GET con
    credenciales no puede enviarse.
    """
    nombres = [formulario.campos[CONTRASENA]]
    if formulario.mfa is not None:
        nombres.append(formulario.mfa.campo)
    return tuple(nombres)
