"""Petición HTTP interactiva: comprobación del objetivo, confirmación manual y envío POST.

Usa el mismo cliente que el motor de pruebas (ClienteHttp), con las mismas reglas de destino registrado,
política de direcciones, DNS fijado y verificación TLS. No hay un segundo cliente HTTP.

Garantías:
- Ningún POST se envía sin una confirmación explícita. Cancelar no envía nada y descarta los valores.
- Antes del POST, el servidor se comprueba con GET sin campos: ningún valor viaja en la URL.
- Los valores marcados como sensibles se redactan en la respuesta que se muestra.
- La auditoría registra cada paso con identificadores y códigos, nunca valores de campos.
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Final

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.pruebas.cliente import (
    TIPO_FORMULARIO,
    TIPO_JSON,
    TIPOS_CUERPO,
    ClienteHttp,
    Sesion,
)
from natxajo_auditor.pruebas.modelo import ruta_admisible
from natxajo_auditor.pruebas.objetivos import Origen

MAX_CAMPOS: Final = 20
MAX_VALOR: Final = 500
INTENTOS_POR_DEFECTO: Final = 20
MAX_INTENTOS: Final = 20
INTERVALO_POR_DEFECTO_S: Final = 2.0
INTERVALO_S: Final = (0.5, 10.0)
TIEMPO_POR_DEFECTO_S: Final = 10.0
TIEMPO_S: Final = (1.0, 30.0)
VISTA_BYTES: Final = 4_096
COMPLETA_BYTES: Final = 65_536
NOMBRE_CAMPO: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")
REDACCION: Final = "[redactado]"
MINIMO_SECRETO: Final = 3
# Códigos del servidor que indican que hay un servidor respondiendo: no se reintenta contra ellos.
DISPONIBLE: Final = "disponible"
NO_DISPONIBLE: Final = "no_disponible"


@dataclass(frozen=True)
class CampoPeticion:
    nombre: str
    valor: str = field(repr=False)
    sensible: bool


@dataclass(frozen=True)
class Peticion:
    origen: Origen
    ruta: str
    tipo_cuerpo: str
    campos: tuple[CampoPeticion, ...]
    intentos: int
    intervalo_s: float
    tiempo_s: float


@dataclass(frozen=True)
class Comprobacion:
    intento: int
    codigo: int
    descripcion: str
    duracion_ms: int
    error: str | None

    def como_dato(self) -> dict[str, object]:
        return {
            "intento": self.intento,
            "codigo": self.codigo,
            "descripcion": self.descripcion,
            "duracion_ms": self.duracion_ms,
            "error": self.error,
        }


@dataclass(frozen=True)
class RespuestaMostrada:
    codigo: int
    descripcion: str
    tipo_contenido: str | None
    duracion_ms: int
    ubicacion: str | None
    cabeceras: tuple[tuple[str, str], ...]
    cuerpo: str = field(repr=False)
    truncado: bool
    error: str | None

    def como_dato(self, *, completa: bool = False) -> dict[str, object]:
        return {
            "codigo": self.codigo,
            "descripcion": self.descripcion,
            "tipo_contenido": self.tipo_contenido,
            "duracion_ms": self.duracion_ms,
            "ubicacion": self.ubicacion,
            "cabeceras": [list(par) for par in self.cabeceras],
            "cuerpo": self.cuerpo,
            "truncado": self.truncado,
            "error": self.error,
            "completa": completa,
        }


def validar_campos(crudos: Sequence[Mapping[str, object]]) -> tuple[CampoPeticion, ...]:
    """Valida los campos sin repetir nunca un valor en los mensajes de error."""
    if len(crudos) > MAX_CAMPOS:
        raise ValidationError(f"la petición admite como máximo {MAX_CAMPOS} campos")
    vistos: set[str] = set()
    campos: list[CampoPeticion] = []
    for indice, crudo in enumerate(crudos, start=1):
        nombre = crudo.get("nombre")
        valor = crudo.get("valor", "")
        sensible = crudo.get("sensible", False)
        if not isinstance(nombre, str) or NOMBRE_CAMPO.fullmatch(nombre) is None:
            raise ValidationError(f"campo {indice}: el nombre no es válido")
        if nombre in vistos:
            raise ValidationError(f"el campo «{nombre}» está repetido")
        if not isinstance(valor, str):
            raise ValidationError(f"el campo «{nombre}» debe ser texto")
        if len(valor) > MAX_VALOR:
            raise ValidationError(f"el campo «{nombre}» supera {MAX_VALOR} caracteres")
        if not isinstance(sensible, bool):
            raise ValidationError(f"el campo «{nombre}»: «sensible» debe ser verdadero o falso")
        vistos.add(nombre)
        campos.append(CampoPeticion(nombre=nombre, valor=valor, sensible=sensible))
    return tuple(campos)


def validar_peticion(
    origen: Origen,
    *,
    ruta: str,
    tipo_cuerpo: str,
    campos: Sequence[Mapping[str, object]],
    intentos: int,
    intervalo_s: float,
    tiempo_s: float,
) -> Peticion:
    if not ruta_admisible(ruta):
        raise ValidationError(
            "la ruta debe empezar por / y no puede llevar consulta, fragmento ni un segmento con forma de secreto"
        )
    if tipo_cuerpo not in TIPOS_CUERPO:
        raise ValidationError(f"tipo de contenido no admitido; use {TIPO_FORMULARIO} o {TIPO_JSON}")
    if not 1 <= intentos <= MAX_INTENTOS:
        raise ValidationError(f"los intentos de comprobación deben estar entre 1 y {MAX_INTENTOS}")
    if not INTERVALO_S[0] <= intervalo_s <= INTERVALO_S[1]:
        raise ValidationError(
            f"el intervalo debe estar entre {INTERVALO_S[0]} y {INTERVALO_S[1]} segundos"
        )
    if not TIEMPO_S[0] <= tiempo_s <= TIEMPO_S[1]:
        raise ValidationError(
            f"el tiempo máximo debe estar entre {TIEMPO_S[0]} y {TIEMPO_S[1]} segundos"
        )
    return Peticion(
        origen=origen,
        ruta=ruta,
        tipo_cuerpo=tipo_cuerpo,
        campos=validar_campos(campos),
        intentos=intentos,
        intervalo_s=intervalo_s,
        tiempo_s=tiempo_s,
    )


def descripcion_codigo(codigo: int) -> str:
    if codigo == 0:
        return "sin respuesta"
    try:
        return HTTPStatus(codigo).phrase
    except ValueError:
        return "código no estándar"


def redactar(texto: str, secretos: Sequence[str]) -> str:
    """Sustituye cada valor sensible que aparezca en el texto. Los más largos van primero."""
    for secreto in sorted({s for s in secretos if len(s) >= MINIMO_SECRETO}, key=len, reverse=True):
        texto = texto.replace(secreto, REDACCION)
    return texto


def _acotar(texto: str, limite: int) -> tuple[str, bool]:
    datos = texto.encode("utf-8")
    if len(datos) <= limite:
        return texto, False
    return datos[:limite].decode("utf-8", errors="ignore"), True


class SesionInteractiva:
    """Una petición en curso: comprobar el servidor, enviar tras confirmación o cancelar.

    No tiene estado compartido entre hilos: la usa un único trabajo. Los valores de los campos se guardan
    solo mientras la petición espera una decisión; cancelar o enviar los descarta.
    """

    def __init__(
        self,
        peticion: Peticion,
        cliente: ClienteHttp,
        registrar: Callable[[str, dict[str, object]], None],
        *,
        revalidar: Callable[[], None] | None = None,
    ) -> None:
        self.id = str(uuid.uuid4())
        # Antes de cada petición al servidor, confirma que el trabajo sigue autorizado. None fuera de un trabajo.
        self._revalidar = revalidar
        # La petición sin valores: solo nombres y marcas. Los valores viven únicamente en _campos hasta enviar o cancelar.
        self._peticion = dataclasses.replace(
            peticion,
            campos=tuple(CampoPeticion(c.nombre, "", c.sensible) for c in peticion.campos),
        )
        self._cliente = cliente
        self._registrar = registrar
        self._campos: tuple[CampoPeticion, ...] | None = peticion.campos
        self.comprobaciones: list[Comprobacion] = []
        self.disponible: bool | None = None
        self.respuesta: RespuestaMostrada | None = None
        self._completa: str | None = None
        self.estado = "creada"

    @property
    def peticion(self) -> Peticion:
        return self._peticion

    def campos_para_mostrar(self) -> list[dict[str, object]]:
        """Solo nombres y si son sensibles: nunca valores."""
        campos = self._campos if self._campos is not None else self._peticion.campos
        return [{"nombre": c.nombre, "sensible": c.sensible} for c in campos]

    def _revalidar_o_cancelar(self) -> None:
        """Si la autoridad del trabajo ya no vale, descarta los valores y cancela antes de salir hacia el servidor."""
        if self._revalidar is None:
            return
        try:
            self._revalidar()
        except AuthorizationError:
            self.cancelar("autorizacion_revocada")
            raise

    def comprobar(
        self, espera: Callable[[float], bool], progreso: Callable[[Comprobacion], None]
    ) -> bool:
        """GET sin campos, con reintentos. Un código HTTP de cliente (4xx) ya indica un servidor en marcha: no se
        reintenta. Los errores de conexión y los 5xx sí se reintentan hasta agotar los intentos.

        `espera(segundos)` devuelve True si hay que detener la comprobación (cancelación).
        """
        self.estado = "comprobando"
        for intento in range(1, self._peticion.intentos + 1):
            self._revalidar_o_cancelar()
            respuesta = self._cliente.enviar("GET", self._peticion.ruta, None, Sesion())
            comprobacion = Comprobacion(
                intento=intento,
                codigo=respuesta.codigo,
                descripcion=descripcion_codigo(respuesta.codigo),
                duracion_ms=respuesta.duracion_ms,
                error=respuesta.error,
            )
            self.comprobaciones.append(comprobacion)
            progreso(comprobacion)
            if respuesta.error is None and 0 < respuesta.codigo < 500:
                self.disponible = True
                break
            if intento < self._peticion.intentos and espera(self._peticion.intervalo_s):
                self.disponible = False
                # Cancelar registra el motivo y descarta los valores, igual que una cancelación tras la comprobación.
                self.cancelar("cancelada_durante_comprobacion")
                break
        else:
            self.disponible = False
        self._registrar(
            "pruebas.interactiva_disponibilidad",
            {
                "sesion": self.id,
                "intentos": len(self.comprobaciones),
                "disponible": self.disponible,
                "ultimo_codigo": self.comprobaciones[-1].codigo if self.comprobaciones else 0,
            },
        )
        if self.disponible is False and self.estado != "cancelada":
            self.estado = NO_DISPONIBLE
            self._campos = None  # Sin envío no hay nada que conservar.
        elif self.disponible:
            self.estado = DISPONIBLE
        return bool(self.disponible)

    def enviar(self) -> RespuestaMostrada:
        """POST con los campos y el tipo de contenido elegidos. Solo se llama tras la confirmación."""
        if self._campos is None or self.disponible is not True:
            raise ValidationError("la petición no está confirmada o el servidor no está disponible")
        self._revalidar_o_cancelar()
        campos = self._campos
        self.estado = "enviando"
        valores = {c.nombre: c.valor for c in campos}
        secretos = [c.valor for c in campos if c.sensible]
        try:
            respuesta = self._cliente.enviar(
                "POST",
                self._peticion.ruta,
                valores,
                Sesion(),
                tipo_cuerpo=self._peticion.tipo_cuerpo,
            )
        finally:
            # Los valores no se conservan después del envío, también si la petición falla.
            self._campos = None
            valores.clear()
        cuerpo = redactar(respuesta.cuerpo, secretos)
        ubicacion = None if respuesta.ubicacion is None else redactar(respuesta.ubicacion, secretos)
        cabeceras = tuple(
            (nombre, redactar(valor, secretos)) for nombre, valor in respuesta.seguridad
        )
        self._completa, _ = _acotar(cuerpo, COMPLETA_BYTES)
        vista, truncado = _acotar(cuerpo, VISTA_BYTES)
        self.respuesta = RespuestaMostrada(
            codigo=respuesta.codigo,
            descripcion=descripcion_codigo(respuesta.codigo),
            tipo_contenido=respuesta.tipo_contenido,
            duracion_ms=respuesta.duracion_ms,
            ubicacion=ubicacion,
            cabeceras=cabeceras,
            cuerpo=vista,
            truncado=truncado,
            error=respuesta.error,
        )
        self.estado = "completada" if respuesta.error is None else "error_de_envio"
        self._registrar(
            "pruebas.interactiva_enviada",
            {
                "sesion": self.id,
                "metodo": "POST",
                "confirmacion": "confirmada",
                "codigo": respuesta.codigo,
                "duracion_ms": respuesta.duracion_ms,
                "resultado": "respuesta" if respuesta.error is None else "error",
            },
        )
        return self.respuesta

    def cuerpo_completo(self) -> str | None:
        """Cuerpo redactado hasta COMPLETA_BYTES. Solo se entrega bajo solicitud expresa del usuario."""
        return self._completa

    def cancelar(self, motivo: str) -> None:
        """Descarta los valores y registra la cancelación. No envía nada."""
        self._campos = None
        self.estado = "cancelada"
        self._registrar(
            "pruebas.interactiva_cancelada",
            {"sesion": self.id, "motivo": motivo},
        )
