"""Recuperación de contraseña sin correo verificado: la autoriza un administrador.

La plataforma no tiene correo verificado por cuenta ni un canal seguro para entregar secretos, así que
no puede recuperar una contraseña sin una persona de confianza. El flujo tiene tres pasos:

1. Solicitud pública (`solicitar`). Cualquiera escribe un nombre de cuenta. La respuesta es la misma
   exista la cuenta o no, así que no revela qué cuentas hay. Si la cuenta puede recuperarse, se registra
   una solicitud pendiente. Una cuenta tiene como máximo una solicitud abierta y MAX_REQUESTS_PER_DAY
   solicitudes en 24 horas.
2. Aprobación (`aprobar`). Un administrador con permiso de cuenta sobre la empresa afectada la aprueba,
   con confirmación y reautenticación reciente (lo exige el guardián del servicio). Recibe un código de un
   solo uso, de 128 bits, que se muestra una vez. Solo se guarda su hash PBKDF2. La caducidad del código
   la elige quien aprueba, entre MIN_CODE_MINUTES y MAX_CODE_MINUTES. Nadie puede aprobar la recuperación
   de su propia cuenta.
3. Completar (`completar`). Quien tiene el nombre de cuenta y el código elige una contraseña nueva. En
   una sola transacción se cambia la contraseña, se cierran todas las sesiones de la cuenta, se quita el
   bloqueo por intentos fallidos y el código queda consumido.

Límites: la solicitud pendiente caduca a los PENDING_TTL. El código caduca según la aprobación. Tras
MAX_CODE_ATTEMPTS códigos incorrectos la solicitud se bloquea y hay que aprobar otra. Cualquier fallo al
completar devuelve el mismo mensaje, exista o no la solicitud, así que tampoco revela cuentas.

Las fechas se comparan como texto ISO en UTC (ver `to_iso`). La auditoría registra quién aprobó y para
qué cuenta, nunca el código ni su hash.
"""

from __future__ import annotations

import secrets
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import Clock, to_iso
from natxajo_auditor.security.accounts import ACTIVE, AccountStore, nombre_canonico
from natxajo_auditor.security.passwords import hash_password, verify_password
from natxajo_auditor.security.sessions import SessionStore
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

PENDING_TTL = timedelta(hours=24)
DAY = timedelta(hours=24)
MIN_CODE_MINUTES = 5
MAX_CODE_MINUTES = 60
DEFAULT_CODE_MINUTES = 15
MAX_CODE_ATTEMPTS = 5
MAX_REQUESTS_PER_DAY = 3
CODE_BYTES = 16

PENDIENTE = "pendiente"
APROBADA = "aprobada"
USADA = "usada"
BLOQUEADA = "bloqueada"
CADUCADA = "caducada"
RECHAZADA = "rechazada"
ABIERTAS = (PENDIENTE, APROBADA)

# Mensaje único para todo fallo al completar: no revela si la cuenta o la solicitud existen.
GENERIC_FAILURE = "el código de recuperación no es válido o ha caducado"
RECOVERY_NOT_AVAILABLE = (
    "la solicitud de recuperación no existe o no está disponible para esta cuenta"
)
SELF_APPROVAL = "no puede aprobar la recuperación de su propia cuenta"
_DUMMY_CODE = "codigo-ficticio-para-igualar-tiempos"


@dataclass(frozen=True)
class RecoveryRequest:
    """Vista de una solicitud sin ningún secreto."""

    id: str
    username: str
    company_id: str
    status: str
    requested_at: str
    request_expires_at: str
    approved_by: str | None
    approved_at: str | None
    code_expires_at: str | None
    failed_attempts: int
    decided_by: str | None
    closed_at: str | None


@dataclass(frozen=True)
class IssuedCode:
    """Código recién emitido. Se devuelve una sola vez a quien aprueba y no se guarda en claro."""

    solicitud: str
    username: str
    codigo: str = field(repr=False)
    vence_en: datetime


@dataclass(frozen=True)
class _Registro:
    """Fila completa, con el hash del código. Solo vive dentro de este módulo."""

    id: str
    username: str
    company_id: str
    status: str
    request_expires_at: str
    code_hash: str | None
    code_expires_at: str | None
    failed_attempts: int


_COLUMNAS = (
    "id, username, company_id, status, request_expires_at, code_hash, code_expires_at, "
    "code_failed_attempts"
)


def _registro(fila: tuple[Any, ...]) -> _Registro:
    """Convierte una fila de _COLUMNAS. El orden de columnas está fijado arriba."""
    return _Registro(
        id=str(fila[0]),
        username=str(fila[1]),
        company_id=str(fila[2]),
        status=str(fila[3]),
        request_expires_at=str(fila[4]),
        code_hash=None if fila[5] is None else str(fila[5]),
        code_expires_at=None if fila[6] is None else str(fila[6]),
        failed_attempts=int(fila[7]),
    )


_VISTA = (
    "id, username, company_id, status, requested_at, request_expires_at, approved_by, approved_at, "
    "code_expires_at, code_failed_attempts, decided_by, closed_at"
)


def _vista(fila: tuple[Any, ...]) -> RecoveryRequest:
    def texto(valor: object) -> str | None:
        return None if valor is None else str(valor)

    return RecoveryRequest(
        id=str(fila[0]),
        username=str(fila[1]),
        company_id=str(fila[2]),
        status=str(fila[3]),
        requested_at=str(fila[4]),
        request_expires_at=str(fila[5]),
        approved_by=texto(fila[6]),
        approved_at=texto(fila[7]),
        code_expires_at=texto(fila[8]),
        failed_attempts=int(fila[9]),
        decided_by=texto(fila[10]),
        closed_at=texto(fila[11]),
    )


class RecoveryStore:
    def __init__(
        self,
        database: Database,
        audit: AuditLog,
        clock: Clock,
        iterations: int,
        accounts: AccountStore,
        sessions: SessionStore,
        *,
        al_completar: Callable[[sqlite3.Connection, str], None] | None = None,
    ) -> None:
        """`al_completar` se ejecuta en la transacción que cambia la contraseña, con la cuenta recuperada."""
        self._database = database
        self._audit = audit
        self._clock = clock
        self._iterations = iterations
        self._accounts = accounts
        self._sessions = sessions
        self._al_completar = al_completar
        self._dummy_hash: str | None = None

    # --- solicitud pública -----------------------------------------------------------------------

    def solicitar(self, username: str) -> None:
        """Registra una solicitud si la cuenta puede recuperarse. No devuelve nada que la distinga."""
        now = self._clock()
        canonical = nombre_canonico(username)
        with self._database.transaction() as connection:
            cuenta = None
            if canonical is not None:
                cuenta = connection.execute(
                    "SELECT company_id, status FROM accounts WHERE username = ?", (canonical,)
                ).fetchone()
            if canonical is None or cuenta is None or str(cuenta[1]) != ACTIVE:
                # Sin nombre de cuenta en la auditoría: el nombre pedido puede no existir.
                self._audit.record(
                    "recovery.request_ignored",
                    {"motivo": "cuenta_no_elegible"},
                    connection=connection,
                )
                return
            company = str(cuenta[0])
            self._cerrar_caducadas(connection, canonical, now)
            abiertas = connection.execute(
                "SELECT COUNT(*) FROM account_recovery_requests "
                "WHERE username = ? AND status IN (?, ?)",
                (canonical, PENDIENTE, APROBADA),
            ).fetchone()
            if int(abiertas[0]) > 0:
                self._audit.record(
                    "recovery.request_ignored",
                    {"username": canonical, "motivo": "solicitud_abierta"},
                    connection=connection,
                )
                return
            recientes = connection.execute(
                "SELECT COUNT(*) FROM account_recovery_requests "
                "WHERE username = ? AND requested_at > ?",
                (canonical, to_iso(now - DAY)),
            ).fetchone()
            if int(recientes[0]) >= MAX_REQUESTS_PER_DAY:
                self._audit.record(
                    "recovery.request_ignored",
                    {"username": canonical, "motivo": "limite_diario"},
                    connection=connection,
                )
                return
            solicitud = str(uuid.uuid4())
            connection.execute(
                "INSERT INTO account_recovery_requests "
                "(id, username, company_id, status, requested_at, request_expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (solicitud, canonical, company, PENDIENTE, to_iso(now), to_iso(now + PENDING_TTL)),
            )
            self._audit.record(
                "recovery.requested",
                {"solicitud": solicitud, "username": canonical},
                connection=connection,
                company_id=company,
            )

    # --- decisiones de un administrador ---------------------------------------------------------

    def aprobar(self, actor: str, solicitud: str, minutos: int) -> IssuedCode:
        """Aprueba una solicitud pendiente y devuelve su código. El guardián ya comprobó permiso,
        ámbito, confirmación y reautenticación."""
        if not MIN_CODE_MINUTES <= minutos <= MAX_CODE_MINUTES:
            raise ValidationError(
                f"la caducidad del código debe estar entre {MIN_CODE_MINUTES} y "
                f"{MAX_CODE_MINUTES} minutos"
            )
        now = self._clock()
        codigo = secrets.token_urlsafe(CODE_BYTES)
        # El hash se calcula fuera de la transacción: es lento y no necesita el bloqueo de escritura.
        hashed = hash_password(codigo, self._iterations)
        vence = now + timedelta(minutes=minutos)
        with self._database.transaction() as connection:
            registro = self._leer(connection, "id = ?", (solicitud,))
            if registro is None:
                raise ValidationError(RECOVERY_NOT_AVAILABLE)
            if registro.username == actor:
                raise AuthorizationError(SELF_APPROVAL)
            if registro.status != PENDIENTE:
                raise ValidationError("la solicitud no está pendiente")
            if _instante(registro.request_expires_at) <= now:
                raise ValidationError("la solicitud ha caducado: el usuario debe volver a pedirla")
            cursor = connection.execute(
                "UPDATE account_recovery_requests SET status = ?, approved_by = ?, approved_at = ?, "
                "code_hash = ?, code_expires_at = ?, code_failed_attempts = 0 "
                "WHERE id = ? AND status = ?",
                (APROBADA, actor, to_iso(now), hashed, to_iso(vence), solicitud, PENDIENTE),
            )
            if cursor.rowcount != 1:
                raise ValidationError("la solicitud ya no está pendiente")
            self._audit.record(
                "recovery.approved",
                {
                    "solicitud": solicitud,
                    "username": registro.username,
                    "aprobada_por": actor,
                    "minutos": minutos,
                },
                connection=connection,
                company_id=registro.company_id,
            )
        return IssuedCode(solicitud, registro.username, codigo, vence)

    def rechazar(self, actor: str, solicitud: str) -> None:
        """Cierra una solicitud abierta sin entregar código, o revoca el código de una aprobada."""
        now = self._clock()
        with self._database.transaction() as connection:
            registro = self._leer(connection, "id = ?", (solicitud,))
            if registro is None:
                raise ValidationError(RECOVERY_NOT_AVAILABLE)
            if registro.status not in ABIERTAS:
                raise ValidationError("la solicitud ya está cerrada")
            cursor = connection.execute(
                "UPDATE account_recovery_requests SET status = ?, decided_by = ?, decided_at = ?, "
                "closed_at = ?, code_hash = NULL, code_expires_at = NULL "
                "WHERE id = ? AND status IN (?, ?)",
                (RECHAZADA, actor, to_iso(now), to_iso(now), solicitud, PENDIENTE, APROBADA),
            )
            if cursor.rowcount != 1:
                raise ValidationError("la solicitud ya está cerrada")
            self._audit.record(
                "recovery.rejected",
                {"solicitud": solicitud, "username": registro.username, "decidida_por": actor},
                connection=connection,
                company_id=registro.company_id,
            )

    # --- completar con el código ------------------------------------------------------------------

    def completar(self, username: str, codigo: str, nueva: str) -> None:
        """Cambia la contraseña con un código aprobado. Un solo uso. Todo fallo devuelve el mismo error."""
        now = self._clock()
        canonical = nombre_canonico(username)
        fallo = False
        with self._database.transaction() as connection:
            registro = None
            if canonical is not None:
                registro = self._leer(
                    connection, "username = ? AND status = ?", (canonical, APROBADA)
                )
            if registro is None or registro.code_hash is None or registro.code_expires_at is None:
                # Mismo coste que una comprobación real, para no revelar si hay una solicitud.
                verify_password(codigo, self._dummy())
                fallo = True
            elif _instante(registro.code_expires_at) <= now:
                self._cerrar(connection, registro, CADUCADA, now, registro.failed_attempts)
                self._audit.record(
                    "recovery.expired",
                    {"solicitud": registro.id, "username": registro.username},
                    connection=connection,
                    company_id=registro.company_id,
                )
                fallo = True
            elif not verify_password(codigo, registro.code_hash):
                intentos = registro.failed_attempts + 1
                if intentos >= MAX_CODE_ATTEMPTS:
                    self._cerrar(connection, registro, BLOQUEADA, now, intentos)
                    self._audit.record(
                        "recovery.blocked",
                        {"solicitud": registro.id, "username": registro.username},
                        connection=connection,
                        company_id=registro.company_id,
                    )
                else:
                    connection.execute(
                        "UPDATE account_recovery_requests SET code_failed_attempts = ? "
                        "WHERE id = ? AND status = ?",
                        (intentos, registro.id, APROBADA),
                    )
                    self._audit.record(
                        "recovery.code_rejected",
                        {
                            "solicitud": registro.id,
                            "username": registro.username,
                            "intentos": intentos,
                        },
                        connection=connection,
                        company_id=registro.company_id,
                    )
                fallo = True
            elif not self._cuenta_habilitada(connection, registro.username):
                fallo = True
            else:
                # Dentro de la transacción: si la política rechaza la contraseña nueva, se revierte
                # todo y el código sigue vigente, como en el instalador.
                self._accounts.change_password(registro.username, nueva, connection=connection)
                connection.execute(
                    "UPDATE accounts SET failed_attempts = 0, locked_until = NULL, "
                    "updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                    (registro.username,),
                )
                self._sessions.close_all(registro.username, connection=connection)
                if self._al_completar is not None:
                    self._al_completar(connection, registro.username)
                cursor = connection.execute(
                    "UPDATE account_recovery_requests SET status = ?, code_hash = NULL, "
                    "code_expires_at = NULL, used_at = ?, closed_at = ? WHERE id = ? AND status = ?",
                    (USADA, to_iso(now), to_iso(now), registro.id, APROBADA),
                )
                if cursor.rowcount != 1:
                    raise ValidationError("la solicitud ya no está disponible")
                self._audit.record(
                    "recovery.completed",
                    {"solicitud": registro.id, "username": registro.username},
                    connection=connection,
                    company_id=registro.company_id,
                )
        # Los fallos se lanzan fuera de la transacción: así el contador de intentos queda guardado.
        if fallo:
            raise AuthorizationError(GENERIC_FAILURE)

    def cerrar_abiertas_en(self, connection: sqlite3.Connection, username: str) -> None:
        """Cierra las solicitudes abiertas de una cuenta que se recuperó por otra vía. Un código ya emitido no
        debe servir después para cambiar otra vez la contraseña."""
        now = self._clock()
        for registro in list(self._filas_abiertas_de(connection, username)):
            connection.execute(
                "UPDATE account_recovery_requests SET status = ?, decided_by = ?, decided_at = ?, "
                "closed_at = ?, code_hash = NULL, code_expires_at = NULL WHERE id = ?",
                (RECHAZADA, username, to_iso(now), to_iso(now), registro.id),
            )
            self._audit.record(
                "recovery.rejected",
                {"solicitud": registro.id, "username": username, "decidida_por": username},
                connection=connection,
                company_id=registro.company_id,
            )

    # --- lecturas ---------------------------------------------------------------------------------

    def pendientes(self, company_id: str | None) -> list[RecoveryRequest]:
        """Solicitudes que todavía pueden tramitarse: aprobadas, o pendientes dentro de su plazo.
        Con company_id, solo las de esa empresa."""
        ahora = to_iso(self._clock())
        sql = (
            f"SELECT {_VISTA} FROM account_recovery_requests WHERE "
            "(status = ? OR (status = ? AND request_expires_at > ?))"
        )
        params: tuple[Any, ...] = (APROBADA, PENDIENTE, ahora)
        if company_id is not None:
            sql += " AND company_id = ?"
            params += (company_id,)
        sql += " ORDER BY requested_at, id"
        return [_vista(fila) for fila in self._database.fetchall(sql, params)]

    def find(self, solicitud: str) -> RecoveryRequest | None:
        filas = self._database.fetchall(
            f"SELECT {_VISTA} FROM account_recovery_requests WHERE id = ?", (solicitud,)
        )
        return _vista(filas[0]) if filas else None

    # --- internos ---------------------------------------------------------------------------------

    def _leer(
        self, connection: sqlite3.Connection, where: str, params: tuple[Any, ...]
    ) -> _Registro | None:
        fila = connection.execute(
            f"SELECT {_COLUMNAS} FROM account_recovery_requests WHERE {where}", params
        ).fetchone()
        return None if fila is None else _registro(fila)

    def _cerrar(
        self,
        connection: sqlite3.Connection,
        registro: _Registro,
        estado: str,
        now: datetime,
        intentos: int,
    ) -> None:
        connection.execute(
            "UPDATE account_recovery_requests SET status = ?, code_hash = NULL, code_expires_at = NULL, "
            "code_failed_attempts = ?, closed_at = ? WHERE id = ? AND status IN (?, ?)",
            (estado, intentos, to_iso(now), registro.id, PENDIENTE, APROBADA),
        )

    def _cerrar_caducadas(
        self, connection: sqlite3.Connection, username: str, now: datetime
    ) -> None:
        """Cierra como caducadas las solicitudes pendientes que ya pasaron su plazo."""
        for fila in self._filas_abiertas_de(connection, username):
            if fila.status == PENDIENTE and _instante(fila.request_expires_at) <= now:
                self._cerrar(connection, fila, CADUCADA, now, fila.failed_attempts)
                self._audit.record(
                    "recovery.expired",
                    {"solicitud": fila.id, "username": username},
                    connection=connection,
                    company_id=fila.company_id,
                )

    def _filas_abiertas_de(
        self, connection: sqlite3.Connection, username: str
    ) -> Iterator[_Registro]:
        filas = connection.execute(
            f"SELECT {_COLUMNAS} FROM account_recovery_requests WHERE username = ? AND status IN (?, ?)",
            (username, PENDIENTE, APROBADA),
        ).fetchall()
        for fila in filas:
            yield _registro(fila)

    def _cuenta_habilitada(self, connection: sqlite3.Connection, username: str) -> bool:
        fila = connection.execute(
            "SELECT status FROM accounts WHERE username = ?", (username,)
        ).fetchone()
        return fila is not None and str(fila[0]) == ACTIVE

    def _dummy(self) -> str:
        if self._dummy_hash is None:
            self._dummy_hash = hash_password(_DUMMY_CODE, self._iterations)
        return self._dummy_hash


def _instante(texto: str) -> datetime:
    # Las fechas las escribe este módulo con to_iso, así que siempre son válidas.
    return datetime.fromisoformat(texto)
