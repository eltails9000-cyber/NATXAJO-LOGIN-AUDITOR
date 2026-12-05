"""Diagnóstico de solo lectura del panel: alertas de gravedad alta y sesiones activas.

Lee la base de datos en modo solo lectura y muestra:
- las últimas 50 alertas de gravedad alta de audit_events, su total y sus conteos por tipo;
- las sesiones que no están revocadas, marcadas como vigentes o caducadas según las reglas de
  security/sessions.py (15 min de inactividad, caducidad absoluta de 8 h y 3 por cuenta).

No migra, no escribe, no crea archivos y no usa Database ni Kernel. No muestra payloads completos,
nombres de usuario (solo un hash truncado), tokens, hashes de contraseña ni códigos de instalación.
Requiere Python 3.11 o posterior y solo la biblioteca estándar.

Uso, desde la carpeta del proyecto:
    python scripts/diagnostico_panel_solo_lectura.py
    python scripts/diagnostico_panel_solo_lectura.py --base RUTA_DEL_ARCHIVO_DE_LA_BASE
"""

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

RAIZ: Final = Path(__file__).resolve().parent.parent
BASE_POR_DEFECTO: Final = RAIZ / "storage" / "natxajo.db"
LIMITE_ALERTAS: Final = 50
INACTIVIDAD_MAXIMA: Final = timedelta(minutes=15)
CADUCIDAD_ABSOLUTA: Final = timedelta(hours=8)
SESIONES_MAXIMAS_POR_CUENTA: Final = 3
VIGENTE: Final = "vigente"

# Mismo conjunto que HIGH_SEVERITY_EVENTS (interfaces/gui/readmodels.py), con el resultado de cada
# tipo: rechazo esperado (denegación o rechazo), bloqueo (cuarentena o bloqueo) o error (fallo).
RESULTADO_POR_TIPO: Final = MappingProxyType(
    {
        "operation.denied": "rechazo esperado",
        "plugin.rejected": "rechazo esperado",
        "installation.code_rejected": "rechazo esperado",
        "plugin.quarantined": "bloqueo",
        "plugin.publisher_revoked": "bloqueo",
        "account.login_blocked": "bloqueo",
        "report.failed": "error",
    }
)

# Únicas claves del payload que se muestran. Las demás (usuarios, rutas, texto libre) se omiten.
CLAVES_PAYLOAD_PERMITIDAS: Final = ("format", "intentos", "permission", "version")
_VALOR_SEGURO: Final = re.compile(r"[A-Za-z0-9_.\-]{1,40}")

_COLUMNAS_NECESARIAS: Final = MappingProxyType(
    {
        "audit_events": frozenset(
            {"id", "event_id", "event_type", "category", "payload", "created_at"}
        ),
        "sessions": frozenset(
            {"id", "username", "created_at", "last_activity", "expires_at", "revoked_at"}
        ),
    }
)


class EsquemaInesperado(Exception):
    """La base se puede abrir, pero no tiene las tablas o columnas que el diagnóstico necesita."""


@dataclass(frozen=True)
class Alerta:
    event_id: str | None
    creado: str
    tipo: str
    categoria: str
    componente: str
    resultado: str
    accion: str
    datos: tuple[str, ...]


@dataclass(frozen=True)
class SesionActiva:
    sesion: int
    cuenta: str
    creada: str
    ultima_actividad: str
    expira: str
    estado: str

    @property
    def vigente(self) -> bool:
        return self.estado == VIGENTE


@dataclass
class Diagnostico:
    momento: str
    total_alertas: int
    por_tipo: dict[str, int]
    alertas: list[Alerta]
    sesiones: list[SesionActiva]
    cuentas_sobre_limite: list[str]


def cuenta_truncada(usuario: str) -> str:
    """Hash truncado del identificador de cuenta. Sirve para correlacionar sin mostrar el nombre."""
    return hashlib.sha256(usuario.encode("utf-8")).hexdigest()[:8]


def estado_de_sesion(ultima_actividad: str, expira: str, ahora: datetime) -> str:
    """Vigente si no ha caducado por inactividad ni por caducidad absoluta, con las mismas reglas
    que security/sessions.py. La caducidad absoluta es la fecha expires_at que guarda la aplicación.
    """
    ultima = _instante(ultima_actividad)
    vencimiento = _instante(expira)
    if ultima is None or vencimiento is None:
        return "caducada: fecha no válida"
    if ahora >= vencimiento:
        return "caducada: pasó la caducidad absoluta"
    if ahora - ultima > INACTIVIDAD_MAXIMA:
        return "caducada: más de 15 min sin actividad"
    return VIGENTE


def abrir_solo_lectura(ruta: Path) -> sqlite3.Connection:
    """Abre la base en modo solo lectura. La URI mode=ro impide escribir y query_only lo refuerza."""
    conexion = sqlite3.connect(f"{ruta.resolve().as_uri()}?mode=ro", uri=True)
    try:
        conexion.execute("PRAGMA query_only = ON")
    except sqlite3.Error:
        conexion.close()
        raise
    return conexion


def diagnosticar(conexion: sqlite3.Connection, ahora: datetime) -> Diagnostico:
    _comprobar_esquema(conexion)
    total, por_tipo, alertas = _leer_alertas(conexion)
    sesiones = _leer_sesiones(conexion, ahora)
    vigentes = Counter(sesion.cuenta for sesion in sesiones if sesion.vigente)
    return Diagnostico(
        momento=ahora.isoformat(timespec="seconds"),
        total_alertas=total,
        por_tipo=por_tipo,
        alertas=alertas,
        sesiones=sesiones,
        cuentas_sobre_limite=sorted(
            cuenta for cuenta, n in vigentes.items() if n > SESIONES_MAXIMAS_POR_CUENTA
        ),
    )


def formatear(diagnostico: Diagnostico, base: str) -> list[str]:
    alertas = diagnostico.alertas
    sesiones = diagnostico.sesiones
    lineas = [
        "DIAGNÓSTICO DEL PANEL (solo lectura)",
        f"Base de datos: {base}",
        f"Momento de la consulta (UTC): {diagnostico.momento}",
        "",
        (
            f"ALERTAS DE GRAVEDAD ALTA: {diagnostico.total_alertas} en total; "
            f"se muestran las últimas {len(alertas)}."
        ),
    ]
    if not alertas:
        lineas.append("  No hay alertas de gravedad alta.")
    for numero, alerta in enumerate(alertas, start=1):
        identificador = alerta.event_id or "(sin identificador)"
        lineas.append(f"{numero}. {alerta.creado}  event_id={identificador}")
        lineas.append(
            f"   tipo={alerta.tipo}  categoría={alerta.categoria}  componente={alerta.componente}"
        )
        detalle = f"   resultado={alerta.resultado}  acción={alerta.accion}"
        if alerta.datos:
            detalle += "  datos permitidos: " + ", ".join(alerta.datos)
        lineas.append(detalle)

    lineas += ["", f"SESIONES ACTIVAS (sin revocar): {len(sesiones)}"]
    if not sesiones:
        lineas.append("  No hay sesiones sin revocar.")
    for numero, sesion in enumerate(sesiones, start=1):
        lineas.append(
            f"{numero}. sesión={sesion.sesion}  cuenta={sesion.cuenta}  creada={sesion.creada}"
        )
        lineas.append(f"   última actividad={sesion.ultima_actividad}  expira={sesion.expira}")
        lineas.append(f"   estado: {sesion.estado}")

    vigentes = sum(1 for sesion in sesiones if sesion.vigente)
    caducadas = len(sesiones) - vigentes
    lineas += ["", "RESUMEN", f"  Alertas de gravedad alta: {diagnostico.total_alertas}"]
    for tipo in sorted(RESULTADO_POR_TIPO):
        lineas.append(f"    {tipo}: {diagnostico.por_tipo.get(tipo, 0)}")
    lineas += [
        f"  Alertas mostradas: {len(alertas)}",
        f"  Sesiones sin revocar: {len(sesiones)} (vigentes: {vigentes}, caducadas: {caducadas})",
        f"  Sesiones expiradas que siguen marcadas como activas: {caducadas}",
    ]
    if caducadas:
        lineas.append(
            "  AVISO: hay sesiones caducadas sin revocar; "
            "la aplicación las revoca al intentar usarlas."
        )
    cuentas = diagnostico.cuentas_sobre_limite
    if cuentas:
        lineas.append(
            f"  AVISO: cuentas con más de {SESIONES_MAXIMAS_POR_CUENTA} sesiones vigentes "
            f"(hash de cuenta): {', '.join(cuentas)}"
        )
    else:
        lineas.append(f"  Cuentas con más de {SESIONES_MAXIMAS_POR_CUENTA} sesiones vigentes: 0")
    return lineas


def _instante(texto: str) -> datetime | None:
    try:
        momento = datetime.fromisoformat(texto)
    except ValueError:
        return None
    return momento if momento.tzinfo is not None else momento.replace(tzinfo=UTC)


def _comprobar_esquema(conexion: sqlite3.Connection) -> None:
    for tabla, necesarias in _COLUMNAS_NECESARIAS.items():
        presentes = {str(fila[1]) for fila in conexion.execute(f"PRAGMA table_info({tabla})")}
        if not presentes:
            raise EsquemaInesperado(f"falta la tabla {tabla}")
        faltan = sorted(necesarias - presentes)
        if faltan:
            raise EsquemaInesperado(f"la tabla {tabla} no tiene las columnas: {', '.join(faltan)}")


def _leer_alertas(conexion: sqlite3.Connection) -> tuple[int, dict[str, int], list[Alerta]]:
    tipos = sorted(RESULTADO_POR_TIPO)
    marcas = ", ".join("?" for _ in tipos)
    total = conexion.execute(
        f"SELECT COUNT(*) FROM audit_events WHERE event_type IN ({marcas})", tipos
    ).fetchone()[0]
    por_tipo = {
        str(tipo): int(n)
        for tipo, n in conexion.execute(
            f"SELECT event_type, COUNT(*) FROM audit_events WHERE event_type IN ({marcas}) "
            "GROUP BY event_type",
            tipos,
        )
    }
    filas = conexion.execute(
        "SELECT event_id, event_type, category, created_at, payload FROM audit_events "
        f"WHERE event_type IN ({marcas}) ORDER BY id DESC LIMIT ?",
        (*tipos, LIMITE_ALERTAS),
    ).fetchall()
    return int(total), por_tipo, [_alerta(fila) for fila in filas]


def _alerta(fila: tuple[Any, ...]) -> Alerta:
    event_id, tipo, categoria, creado, payload = fila
    componente, _, accion = str(tipo).partition(".")
    return Alerta(
        event_id=None if event_id is None else str(event_id),
        creado=str(creado),
        tipo=str(tipo),
        categoria=str(categoria),
        componente=componente,
        resultado=RESULTADO_POR_TIPO[str(tipo)],
        accion=accion,
        datos=_datos_seguros(payload),
    )


def _datos_seguros(payload: object) -> tuple[str, ...]:
    """Solo claves de la lista blanca y solo valores cortos, sin espacios ni texto libre."""
    try:
        carga = json.loads(str(payload))
    except ValueError:
        return ()
    if not isinstance(carga, dict):
        return ()
    datos: list[str] = []
    for clave in CLAVES_PAYLOAD_PERMITIDAS:
        valor = _valor_seguro(carga.get(clave))
        if valor is not None:
            datos.append(f"{clave}={valor}")
    return tuple(datos)


def _valor_seguro(valor: object) -> str | None:
    if isinstance(valor, bool):
        return None
    if isinstance(valor, int):
        return str(valor)
    if isinstance(valor, str) and _VALOR_SEGURO.fullmatch(valor):
        return valor
    return None


def _leer_sesiones(conexion: sqlite3.Connection, ahora: datetime) -> list[SesionActiva]:
    # Solo se leen las columnas necesarias: nunca token_hash.
    filas = conexion.execute(
        "SELECT id, username, created_at, last_activity, expires_at FROM sessions "
        "WHERE revoked_at IS NULL ORDER BY id DESC"
    ).fetchall()
    return [
        SesionActiva(
            sesion=int(sesion_id),
            cuenta=cuenta_truncada(str(usuario)),
            creada=str(creada),
            ultima_actividad=str(ultima),
            expira=str(expira),
            estado=estado_de_sesion(str(ultima), str(expira), ahora),
        )
        for sesion_id, usuario, creada, ultima, expira in filas
    ]


def _ruta_mostrable(ruta: Path) -> str:
    """Ruta relativa al proyecto si está dentro; si no, solo el nombre (sin la carpeta del usuario)."""
    try:
        return str(ruta.resolve().relative_to(RAIZ))
    except ValueError:
        return ruta.name


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Diagnóstico de solo lectura del panel: alertas de gravedad alta y sesiones."
    )
    parser.add_argument(
        "--base",
        metavar="RUTA",
        help="archivo de la base de datos (por defecto storage/natxajo.db de este proyecto)",
    )
    argumentos = parser.parse_args(argv)
    ruta = Path(argumentos.base).expanduser() if argumentos.base else BASE_POR_DEFECTO
    if not ruta.is_file():
        print(
            f"No se encuentra la base de datos: {_ruta_mostrable(ruta)}. No se ha creado nada.",
            file=sys.stderr,
        )
        return 1
    try:
        conexion = abrir_solo_lectura(ruta)
    except sqlite3.Error as exc:
        print(f"No se pudo abrir la base en modo solo lectura: {exc}", file=sys.stderr)
        return 1
    try:
        diagnostico = diagnosticar(conexion, datetime.now(UTC))
    except (sqlite3.Error, EsquemaInesperado) as exc:
        print(f"No se pudo leer la base: {exc}", file=sys.stderr)
        return 1
    finally:
        conexion.close()
    for linea in formatear(diagnostico, _ruta_mostrable(ruta)):
        print(linea)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
