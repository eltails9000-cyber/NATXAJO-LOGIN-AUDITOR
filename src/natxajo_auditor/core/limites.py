"""Límites de frecuencia de las peticiones de la interfaz (AUT-016 y AUT-017).

Son independientes del bloqueo de cuenta de security/accounts.py. El bloqueo cuenta fallos de
contraseña; este módulo cuenta intentos y peticiones, acierten o no. Ninguno lee ni escribe el
contador del otro: un rechazo por frecuencia no suma un fallo de contraseña, y un bloqueo no cambia
cuántos intentos se admiten.

Reglas (decididas y aprobadas):
- Inicio de sesión: por nombre de usuario normalizado, exista o no la cuenta, y en total.
- Peticiones anónimas (sin sesión, fuera del inicio): solo un total propio. No hay identidad que
  contar, y un servidor local no distingue clientes por IP.
- Peticiones autenticadas /api/*: por usuario ya identificado, y en total propio.
- Sondeos de progreso (SONDEOS): por usuario y en total propios. No consumen la cuota de peticiones
  autenticadas ni la anónima, así que una vista de progreso no puede agotar el resto de la API.
  Tienen sus propios límites para que el sondeo siga protegido frente a la saturación.
- Los tres ámbitos anónimo, autenticado y sondeos son independientes: agotar uno no afecta a los
  demás.
- El límite por usuario nunca se calcula solo por IP, porque todos los clientes locales llegan
  desde 127.0.0.1.

Ventana deslizante de un minuto. Cada registro guarda los instantes de las peticiones admitidas en
ese minuto. Se prefiere a una ventana fija porque esta permitiría el doble de tráfico alrededor del
cambio de minuto, y porque así Retry-After es exacto. Las peticiones rechazadas no se registran:
quien insiste no alarga su propia espera.

Memoria acotada: cada registro guarda como mucho su límite de instantes, los registros caducados se
descartan en cada consulta y su número tiene tope (MAX_CLAVES). Si el tope se alcanzara con
registros vigentes, se deniega (fallo cerrado).

Concurrencia: el estado se lee y se escribe con un cerrojo, para que dos peticiones simultáneas no
superen un límite leyendo el mismo número de instantes.

Auditoría: cada rechazo indica si es el primero de su ventana (`primero_en_ventana`). Un rechazo por
usuario se cuenta por usuario y ámbito. Un rechazo global (el total del ámbito o el tope de claves)
se cuenta solo por ámbito, con `usuario` nulo, y así no se audita una vez por petición aunque la
saturación dure minutos. Quien llama audita solo ese caso, y por usuario solo para cuentas
existentes: la auditoría no crece con cada rechazo ni con nombres inventados.
"""

from __future__ import annotations

import math
import threading
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final

from natxajo_auditor.core.utilities import Clock

VENTANA: Final = timedelta(minutes=1)
MAX_CLAVES: Final = 2048

AMBITO_INICIO: Final = "inicio"
AMBITO_ANONIMO: Final = "anonimo"
AMBITO_PETICIONES: Final = "peticiones"
AMBITO_SONDEOS: Final = "sondeos"
# Recuperación de contraseña: solicitar y completar comparten ámbito. Por cuenta, 5 por minuto frena el
# tanteo del código; en total, 30 por minuto frena el barrido de cuentas. El código tiene 128 bits y cada
# solicitud admite 5 intentos, así que un uso legítimo no se acerca a estos límites.
AMBITO_RECUPERACION: Final = "recuperacion"
LIMITE_RECUPERACION_USUARIO: Final = 5
LIMITE_RECUPERACION_TOTAL: Final = 30

# Aprobados: inicio de sesión y peticiones autenticadas. No se reducen.
LIMITE_INICIO_USUARIO: Final = 10
LIMITE_INICIO_TOTAL: Final = 60
LIMITE_USUARIO: Final = 60
LIMITE_TOTAL: Final = 600

# Aprobados por el responsable tras medir en Chromium (una vista de ejecución hace ~118
# peticiones/min; una interactiva, ~84/min):
# - Anónimo: 30 en total. Una carga de la pantalla de acceso hace una petición.
# - Sondeos por usuario: 480. Cubre cuatro vistas de ejecución de una misma cuenta (~474/min).
# - Sondeos en total: 1200. Cubre unas diez vistas de ejecución a la vez en el proceso.
LIMITE_ANONIMO_TOTAL: Final = 30
LIMITE_SONDEO_USUARIO: Final = 480
LIMITE_SONDEO_TOTAL: Final = 1200

MENSAJE_FRECUENCIA: Final = (
    "Demasiadas solicitudes en poco tiempo. Espere unos segundos y vuelva a intentarlo."
)

_Clave = tuple[str, str | None]


def normalizar_usuario(usuario: str) -> str:
    """Nombre con el que se cuentan los intentos: sin espacios alrededor y en minúsculas."""
    return usuario.strip().lower()


@dataclass(frozen=True)
class Rechazo:
    """Petición rechazada. `retry_after` son segundos, como mínimo 1.

    `usuario` es None cuando el límite superado es el total del ámbito.
    """

    retry_after: int
    ambito: str
    usuario: str | None
    primero_en_ventana: bool


@dataclass
class _Registro:
    instantes: deque[datetime] = field(default_factory=deque)
    ultimo_aviso: datetime | None = None


class LimitadorSolicitudes:
    def __init__(self, reloj: Clock, *, max_claves: int = MAX_CLAVES) -> None:
        self._reloj = reloj
        self._max_claves = max_claves
        self._cerrojo = threading.Lock()
        self._registros: OrderedDict[_Clave, _Registro] = OrderedDict()
        # Último aviso de rechazo global por ámbito. Hay cuatro ámbitos fijos: tamaño acotado.
        self._avisos_globales: dict[str, datetime] = {}

    def admitir(
        self,
        ambito: str,
        usuario: str | None,
        *,
        por_usuario: int | None,
        total: int,
    ) -> Rechazo | None:
        """Cuenta una petición. Devuelve el rechazo, o None si la petición se admite.

        Sin `usuario` o sin `por_usuario` solo se aplica el límite total del ámbito.
        """
        clave_total: _Clave = (ambito, None)
        clave_usuario: _Clave | None = (
            (ambito, usuario) if usuario is not None and por_usuario is not None else None
        )
        with self._cerrojo:
            ahora = self._reloj()
            self._purgar(ahora)
            nuevas = [
                clave
                for clave in (clave_total, clave_usuario)
                if clave is not None and clave not in self._registros
            ]
            if len(self._registros) + len(nuevas) > self._max_claves:
                # Fallo cerrado: sin sitio donde medir, no se admite la petición.
                return Rechazo(
                    retry_after=1,
                    ambito=ambito,
                    usuario=None,
                    primero_en_ventana=self._primero_global(ambito, ahora),
                )
            espera_usuario = (
                self._espera(clave_usuario, por_usuario, ahora)
                if clave_usuario is not None and por_usuario is not None
                else None
            )
            espera_total = self._espera(clave_total, total, ahora)
            if espera_usuario is None and espera_total is None:
                for clave in (clave_total, clave_usuario):
                    if clave is not None:
                        self._registro(clave).instantes.append(ahora)
                return None
            esperas = [espera for espera in (espera_usuario, espera_total) if espera is not None]
            retry = max(1, math.ceil(max(esperas).total_seconds()))
            if espera_usuario is None or clave_usuario is None:
                return Rechazo(
                    retry_after=retry,
                    ambito=ambito,
                    usuario=None,
                    primero_en_ventana=self._primero_global(ambito, ahora),
                )
            registro = self._registro(clave_usuario)
            primero = registro.ultimo_aviso is None or ahora - registro.ultimo_aviso >= VENTANA
            if primero:
                registro.ultimo_aviso = ahora
            return Rechazo(
                retry_after=retry,
                ambito=ambito,
                usuario=usuario,
                primero_en_ventana=primero,
            )

    def _primero_global(self, ambito: str, ahora: datetime) -> bool:
        """Indica si este rechazo global es el primero de su ámbito en la ventana, y lo anota."""
        aviso = self._avisos_globales.get(ambito)
        primero = aviso is None or ahora - aviso >= VENTANA
        if primero:
            self._avisos_globales[ambito] = ahora
        return primero

    def _registro(self, clave: _Clave) -> _Registro:
        registro = self._registros.get(clave)
        if registro is None:
            registro = _Registro()
            self._registros[clave] = registro
        self._registros.move_to_end(clave)
        return registro

    def _espera(self, clave: _Clave | None, limite: int, ahora: datetime) -> timedelta | None:
        """Tiempo hasta que la clave admita otra petición, o None si ya la admite."""
        if clave is None:
            return None
        registro = self._registros.get(clave)
        if registro is None:
            return None
        _recortar(registro, ahora)
        if len(registro.instantes) < limite:
            return None
        # Para admitir otra petición tiene que salir la (n - limite + 1)-ésima más antigua.
        return registro.instantes[len(registro.instantes) - limite] + VENTANA - ahora

    def _purgar(self, ahora: datetime) -> None:
        for clave in list(self._registros):
            registro = self._registros[clave]
            _recortar(registro, ahora)
            aviso_caducado = (
                registro.ultimo_aviso is None or ahora - registro.ultimo_aviso >= VENTANA
            )
            if not registro.instantes and aviso_caducado:
                del self._registros[clave]


def _recortar(registro: _Registro, ahora: datetime) -> None:
    while registro.instantes and ahora - registro.instantes[0] >= VENTANA:
        registro.instantes.popleft()
