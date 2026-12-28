"""Clave de recuperación: la salida de un administrador que olvida su contraseña y no tiene a otro que la autorice.

1. Generar (`generar`). El administrador, con la sesión abierta y reautenticado (lo exige el guardián del
   servicio), obtiene una clave de 160 bits. Se entrega una sola vez y se guarda fuera de la base, que solo
   conserva su hash PBKDF2. Una cuenta tiene como máximo una clave activa: generar otra anula la anterior.
2. Usar (`usar`). Sin sesión, con el nombre de cuenta, la clave y una contraseña nueva. En una sola transacción
   se cambia la contraseña, se cierran todas las sesiones, se quita el bloqueo de la cuenta, se cierran sus
   solicitudes de recuperación abiertas y la clave queda consumida.

Es una credencial de su cuenta, no un acceso general: no abre sesión, no sirve para otra cuenta y deja de valer
si la cuenta se deshabilita o pierde el permiso de administrar cuentas.

Límites: caduca en la fecha elegida al generarla. MAX_ATTEMPTS fallos seguidos la bloquean durante LOCKOUT, y no
para siempre: si no, cualquiera con acceso al equipo podría destruir la única salida del administrador. Con 160
bits, adivinarla no es viable. Todo fallo devuelve el mismo mensaje; el motivo queda en la auditoría, que nunca
contiene la clave ni su hash.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final

from natxajo_auditor.core.clave_recuperacion import generar_clave, normalizar_clave
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import Clock, from_iso, to_iso
from natxajo_auditor.security.accounts import ACTIVE, AccountStore, nombre_canonico
from natxajo_auditor.security.passwords import hash_password, verify_password
from natxajo_auditor.security.sessions import SessionStore
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

MIN_DAYS: Final = 30
MAX_DAYS: Final = 1825
DEFAULT_DAYS: Final = 365
WARNING_WINDOW: Final = timedelta(days=30)
MAX_ATTEMPTS: Final = 5
LOCKOUT: Final = timedelta(minutes=15)

ACTIVA: Final = "activa"
USADA: Final = "usada"
REVOCADA: Final = "revocada"
CADUCADA: Final = "caducada"

# Motivos de cierre y de rechazo. Van a la auditoría, nunca a quien intenta usar la clave.
SUSTITUIDA: Final = "sustituida"
PEDIDA_POR_SU_TITULAR: Final = "pedida_por_su_titular"
CONTRASENA_CAMBIADA_POR_OTRO: Final = "contrasena_cambiada_por_otra_cuenta"

KEY_REFUSED: Final = (
    "la clave de recuperación no es válida para esta cuenta, ha caducado o está bloqueada. "
    "Tras 5 fallos hay que esperar 15 minutos"
)
_DUMMY_KEY = "clave-ficticia-para-igualar-tiempos"


@dataclass(frozen=True)
class IssuedKey:
    """Clave recién generada. Se devuelve una sola vez y no se guarda en claro."""

    id: str
    username: str
    clave: str = field(repr=False)
    vence_en: datetime


@dataclass(frozen=True)
class KeyStatus:
    """Clave activa de una cuenta, sin ningún secreto."""

    id: str
    username: str
    creada: datetime
    vence_en: datetime
    vigente: bool
    vence_pronto: bool


@dataclass(frozen=True)
class _Registro:
    id: str
    username: str
    key_hash: str = field(repr=False)
    created_at: datetime
    expires_at: datetime
    failed_attempts: int
    locked_until: datetime | None


class RecoveryKeyStore:
    def __init__(
        self,
        database: Database,
        audit: AuditLog,
        clock: Clock,
        iterations: int,
        accounts: AccountStore,
        sessions: SessionStore,
        *,
        puede_recuperarse: Callable[[str], bool],
        cerrar_solicitudes: Callable[[sqlite3.Connection, str], None],
    ) -> None:
        """`puede_recuperarse` dice si la cuenta sigue administrando cuentas. `cerrar_solicitudes` cierra sus
        solicitudes de recuperación abiertas dentro de la transacción que recibe."""
        self._database = database
        self._audit = audit
        self._clock = clock
        self._iterations = iterations
        self._accounts = accounts
        self._sessions = sessions
        self._puede_recuperarse = puede_recuperarse
        self._cerrar_solicitudes = cerrar_solicitudes
        self._dummy_hash: str | None = None

    # --- con la sesión del titular ------------------------------------------------------------------

    def generar(self, username: str, dias: int) -> IssuedKey:
        """Genera la clave de la cuenta y anula la anterior. El guardián ya comprobó permiso, confirmación y
        reautenticación, y la cuenta es siempre la de la sesión."""
        if not MIN_DAYS <= dias <= MAX_DAYS:
            raise ValidationError(
                f"la vigencia de la clave debe estar entre {MIN_DAYS} y {MAX_DAYS} días"
            )
        clave = generar_clave()
        # El hash se calcula fuera de la transacción: es lento y no necesita el bloqueo de escritura.
        hashed = hash_password(normalizar_clave(clave), self._iterations)
        now = self._clock().replace(microsecond=0)
        vence = now + timedelta(days=dias)
        identificador = str(uuid.uuid4())
        with self._database.transaction() as connection:
            self.revocar_en(connection, username, SUSTITUIDA, actor=username)
            connection.execute(
                "INSERT INTO account_recovery_keys (id, username, status, key_hash, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (identificador, username, ACTIVA, hashed, to_iso(now), to_iso(vence)),
            )
            self._audit.record(
                "recovery_key.issued",
                {"username": username, "identificador": identificador, "vence_en": to_iso(vence)},
                connection=connection,
                actor=username,
            )
        return IssuedKey(identificador, username, clave, vence)

    def comprobar(self, username: str, clave: str) -> bool:
        """Dice si la clave serviría ahora, sin gastarla. Sirve para ensayar la recuperación."""
        presentada = normalizar_clave(clave)
        with self._database.transaction() as connection:
            registro = self._activa(connection, username)
            now = self._clock()
            valida = (
                registro is not None
                and registro.expires_at > now
                and (registro.locked_until is None or registro.locked_until <= now)
                and verify_password(presentada, registro.key_hash)
            )
            self._audit.record(
                "recovery_key.checked",
                {"username": username, "valida": valida},
                connection=connection,
                actor=username,
            )
        return valida

    def revocar(self, username: str) -> None:
        with self._database.transaction() as connection:
            if not self.revocar_en(connection, username, PEDIDA_POR_SU_TITULAR, actor=username):
                raise ValidationError("no hay ninguna clave de recuperación activa")

    def estado(self, username: str) -> KeyStatus | None:
        """Clave activa de la cuenta, aunque haya caducado y todavía no se haya cerrado."""
        registro = self._activa(self._database.connection, username)
        if registro is None:
            return None
        now = self._clock()
        return KeyStatus(
            id=registro.id,
            username=registro.username,
            creada=registro.created_at,
            vence_en=registro.expires_at,
            vigente=registro.expires_at > now,
            vence_pronto=registro.expires_at <= now + WARNING_WINDOW,
        )

    def revocar_en(
        self, connection: sqlite3.Connection, username: str, motivo: str, *, actor: str | None
    ) -> bool:
        """Anula la clave activa dentro de la transacción de quien llama. Devuelve si había una."""
        registro = self._activa(connection, username)
        if registro is None:
            return False
        self._cerrar(connection, registro, REVOCADA, motivo)
        self._audit.record(
            "recovery_key.revoked",
            {"username": username, "identificador": registro.id, "motivo": motivo},
            connection=connection,
            actor=actor,
        )
        return True

    # --- sin sesión -----------------------------------------------------------------------------------

    def usar(self, username: str, clave: str, nueva: str) -> None:
        """Cambia la contraseña con la clave. Un solo uso. Todo fallo de la clave devuelve el mismo error."""
        presentada = normalizar_clave(clave)
        canonical = nombre_canonico(username)
        now = self._clock()
        with self._database.transaction() as connection:
            motivo = self._usar_en(connection, canonical, presentada, nueva, now)
        # Se lanza fuera de la transacción: así el contador de intentos y su auditoría quedan guardados.
        if motivo is not None:
            raise AuthorizationError(KEY_REFUSED)

    def _usar_en(
        self,
        connection: sqlite3.Connection,
        username: str | None,
        presentada: str,
        nueva: str,
        now: datetime,
    ) -> str | None:
        """Devuelve el motivo del rechazo, o None si la recuperación se completó."""
        registro = None if username is None else self._activa(connection, username)
        # La clave se verifica siempre, con el mismo coste, para no revelar si la cuenta existe o tiene clave.
        correcta = verify_password(
            presentada, self._dummy() if registro is None else registro.key_hash
        )
        if username is None or not self._existe(connection, username):
            # Sin nombre en la auditoría: lo escrito puede no ser una cuenta.
            return self._rechazar(connection, None, "cuenta_no_elegible")
        if registro is None:
            return self._rechazar(connection, username, "sin_registro_activo")
        if registro.expires_at <= now:
            self._cerrar(connection, registro, CADUCADA, CADUCADA)
            self._audit.record(
                "recovery_key.expired",
                {"username": username, "identificador": registro.id},
                connection=connection,
            )
            return CADUCADA
        if registro.locked_until is not None and registro.locked_until > now:
            return self._rechazar(connection, username, "bloqueada")
        if not correcta:
            return self._contar_fallo(connection, registro, now)
        if not self._habilitada(connection, username) or not self._puede_recuperarse(username):
            return self._rechazar(connection, username, "cuenta_no_habilitada")
        # Si la política rechaza la contraseña nueva, se revierte todo y la clave sigue sirviendo.
        self._accounts.change_password(username, nueva, connection=connection)
        connection.execute(
            "UPDATE accounts SET failed_attempts = 0, locked_until = NULL, "
            "updated_at = CURRENT_TIMESTAMP WHERE username = ?",
            (username,),
        )
        self._sessions.close_all(username, connection=connection)
        self._cerrar_solicitudes(connection, username)
        self._cerrar(connection, registro, USADA, USADA)
        self._audit.record(
            "recovery_key.used",
            {"username": username, "identificador": registro.id},
            connection=connection,
        )
        return None

    # --- internos ---------------------------------------------------------------------------------------

    def _contar_fallo(
        self, connection: sqlite3.Connection, registro: _Registro, now: datetime
    ) -> str:
        intentos = registro.failed_attempts + 1
        bloquea = intentos >= MAX_ATTEMPTS
        connection.execute(
            "UPDATE account_recovery_keys SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (
                0 if bloquea else intentos,
                to_iso(now + LOCKOUT) if bloquea else None,
                registro.id,
            ),
        )
        return self._rechazar(
            connection, registro.username, "bloqueo_iniciado" if bloquea else "incorrecta"
        )

    def _rechazar(self, connection: sqlite3.Connection, username: str | None, motivo: str) -> str:
        payload = {"motivo": motivo}
        if username is not None:
            payload["username"] = username
        self._audit.record("recovery_key.rejected", payload, connection=connection)
        return motivo

    def _cerrar(
        self, connection: sqlite3.Connection, registro: _Registro, estado: str, motivo: str
    ) -> None:
        cursor = connection.execute(
            "UPDATE account_recovery_keys SET status = ?, key_hash = NULL, locked_until = NULL, "
            "closed_at = ?, close_reason = ? WHERE id = ? AND status = ?",
            (estado, to_iso(self._clock()), motivo, registro.id, ACTIVA),
        )
        if cursor.rowcount != 1:
            raise ValidationError("la clave de recuperación ya no está activa")

    def _activa(self, connection: sqlite3.Connection, username: str) -> _Registro | None:
        fila = connection.execute(
            "SELECT id, username, key_hash, created_at, expires_at, failed_attempts, locked_until "
            "FROM account_recovery_keys WHERE username = ? AND status = ?",
            (username, ACTIVA),
        ).fetchone()
        if fila is None:
            return None
        return _Registro(
            id=str(fila[0]),
            username=str(fila[1]),
            key_hash=str(fila[2]),
            created_at=datetime.fromisoformat(str(fila[3])),
            expires_at=datetime.fromisoformat(str(fila[4])),
            failed_attempts=int(fila[5]),
            locked_until=from_iso(None if fila[6] is None else str(fila[6])),
        )

    def _existe(self, connection: sqlite3.Connection, username: str) -> bool:
        fila = connection.execute(
            "SELECT 1 FROM accounts WHERE username = ?", (username,)
        ).fetchone()
        return fila is not None

    def _habilitada(self, connection: sqlite3.Connection, username: str) -> bool:
        fila = connection.execute(
            "SELECT status FROM accounts WHERE username = ?", (username,)
        ).fetchone()
        return fila is not None and str(fila[0]) == ACTIVE

    def _dummy(self) -> str:
        if self._dummy_hash is None:
            self._dummy_hash = hash_password(_DUMMY_KEY, self._iterations)
        return self._dummy_hash
