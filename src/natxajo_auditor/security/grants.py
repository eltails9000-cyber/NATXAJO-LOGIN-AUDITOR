"""Permisos temporales: solicitud, aprobación, rechazo y revocación.

Reglas:
- Una solicitud no concede nada hasta que se aprueba.
- Nadie aprueba su propia solicitud.
- Quien aprueba debe tener el permiso de aprobar y también el permiso que aprueba (anti-escalada).
- Ninguna gestión cruza empresas: quien solicita, aprueba, rechaza o revoca debe poder actuar sobre
  la empresa de la cuenta afectada. La empresa `plataforma` puede actuar sobre todas.
- Un permiso temporal caduca a los minutos indicados. Los minutos están acotados a MAX_GRANT_MINUTES.
- Un permiso activo cuyo plazo ha pasado se muestra como `expired`. Ese estado se calcula al leer:
  ninguna consulta escribe en la base. Revocar exige que el plazo siga vigente en la propia
  escritura.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from natxajo_auditor.core.contracts import (
    APPROVE_PERMISSION,
    GRANT_NOT_AVAILABLE,
    REVOKE_PERMISSION,
    SCOPE_DENIED,
)
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.permissions import Permission, parse_permission
from natxajo_auditor.core.utilities import Clock, from_iso, to_iso
from natxajo_auditor.core.validation import require_text
from natxajo_auditor.security.tenancy import company_allows
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

MAX_GRANT_MINUTES = 240
PENDING = "pending"
ACTIVE = "active"
REJECTED = "rejected"
REVOKED = "revoked"
# Estado calculado al leer. No se almacena: la base conserva `active` hasta que algo lo cambie.
EXPIRED = "expired"

Can = Callable[[str, str], bool]


@dataclass(frozen=True)
class GrantRecord:
    grant_id: int
    username: str
    permission: str
    minutes: int
    reason: str
    requested_by: str
    approved_by: str | None
    # Estado efectivo al leer: `expired` si está activo y su plazo ya pasó. Ver _estado_efectivo.
    status: str
    expires_at: datetime | None
    # Estado tal como está en la base. Sirve para distinguirlo del efectivo.
    estado_almacenado: str


class GrantStore:
    def __init__(self, database: Database, audit: AuditLog, clock: Clock) -> None:
        self._database = database
        self._audit = audit
        self._clock = clock

    def request(
        self, requester: str, username: str, permission: str, minutes: int, reason: str
    ) -> int:
        target = parse_permission(permission, source="permiso temporal")
        if not 1 <= minutes <= MAX_GRANT_MINUTES:
            raise ValidationError(f"la duración debe estar entre 1 y {MAX_GRANT_MINUTES} minutos")
        reason = require_text(reason, "motivo", "permiso temporal")
        target_company = self._target_company(username)
        self._require_scope(requester, target_company)
        with self._database.transaction() as connection:
            cursor = connection.execute(
                "INSERT INTO permission_grants (username, permission, minutes, reason, "
                "requested_by, status) VALUES (?, ?, ?, ?, ?, ?)",
                (username, str(target), minutes, reason, requester, PENDING),
            )
            grant_id = int(cursor.lastrowid or 0)
            self._audit.record(
                "grant.requested",
                {"grant": grant_id, "username": username, "permission": str(target)},
                connection=connection,
                company_id=target_company,
                actor=requester,
            )
        return grant_id

    def approve(self, approver: str, grant_id: int, can: Can) -> GrantRecord:
        record = self._record_for_decision(grant_id)
        target_company = self._target_company(record.username)
        self._require_decision_scope(approver, target_company)
        self._require_pending(record)
        if approver == record.requested_by:
            raise AuthorizationError("no puede aprobar su propia solicitud")
        if not can(approver, APPROVE_PERMISSION):
            raise AuthorizationError("no tiene permiso para aprobar solicitudes")
        if not can(approver, record.permission):
            raise AuthorizationError(
                f"no puede aprobar un permiso que no posee: {record.permission}"
            )
        expires = self._clock() + timedelta(minutes=record.minutes)
        with self._database.transaction() as connection:
            # La condición de estado va en la propia escritura: si otra operación ya resolvió la
            # solicitud, no se escribe nada y la transacción se revierte.
            cursor = connection.execute(
                "UPDATE permission_grants SET status = ?, approved_by = ?, expires_at = ?, "
                "updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ?",
                (ACTIVE, approver, to_iso(expires), grant_id, PENDING),
            )
            if cursor.rowcount != 1:
                raise ValidationError(f"la solicitud {grant_id} ya no está pendiente")
            self._audit.record(
                "grant.approved",
                {"grant": grant_id, "approver": approver, "permission": record.permission},
                connection=connection,
                company_id=target_company,
                actor=approver,
            )
        return self.get(grant_id)

    def reject(self, actor: str, grant_id: int, can: Can) -> GrantRecord:
        """Rechaza una solicitud. Quien la hizo puede retirarla sin más permisos."""
        record = self._record_for_decision(grant_id)
        target_company = self._target_company(record.username)
        self._require_decision_scope(actor, target_company)
        self._require_pending(record)
        if actor != record.requested_by and not can(actor, APPROVE_PERMISSION):
            raise AuthorizationError("no tiene permiso para rechazar solicitudes")
        self._set_status(grant_id, PENDING, REJECTED, actor, "grant.rejected", target_company)
        return self.get(grant_id)

    def revoke(self, actor: str, grant_id: int, can: Can) -> GrantRecord:
        """Revoca un permiso activo y vigente. Uno vencido ya no tiene efecto que revocar."""
        record = self._record_for_decision(grant_id)
        target_company = self._target_company(record.username)
        self._require_decision_scope(actor, target_company)
        if record.status != ACTIVE:
            raise ValidationError("solo se puede revocar un permiso activo y vigente")
        if not can(actor, REVOKE_PERMISSION):
            raise AuthorizationError("no tiene permiso para revocar permisos temporales")
        # El plazo se comprueba también en la escritura: si venció tras la lectura, no se revoca.
        self._set_status(
            grant_id,
            ACTIVE,
            REVOKED,
            actor,
            "grant.revoked",
            target_company,
            vigente_en=to_iso(self._clock()),
        )
        return self.get(grant_id)

    def get(self, grant_id: int) -> GrantRecord:
        record = self.find(grant_id)
        if record is None:
            raise ValidationError(f"solicitud de permiso no existe: {grant_id}")
        return record

    def find(self, grant_id: int) -> GrantRecord | None:
        """Solicitud, o None si no existe. Solo lee: quien decide la trata como no disponible."""
        rows = self._database.fetchall(_SELECT + " WHERE id = ?", (grant_id,))
        return _to_record(rows[0], self._clock()) if rows else None

    def list_grants(self, company_id: str | None = None) -> list[GrantRecord]:
        """Solicitudes ordenadas por identificador. Con company_id, solo las de esa empresa."""
        if company_id is None:
            rows = self._database.fetchall(_SELECT + " ORDER BY id")
        else:
            rows = self._database.fetchall(
                _SELECT + " WHERE username IN "
                "(SELECT username FROM accounts WHERE company_id = ?) ORDER BY id",
                (company_id,),
            )
        now = self._clock()
        return [_to_record(row, now) for row in rows]

    def active_permissions(self, username: str) -> list[Permission]:
        """Permisos temporales activos y no caducados de una cuenta."""
        now = self._clock()
        rows = self._database.fetchall(
            "SELECT permission, expires_at FROM permission_grants "
            "WHERE username = ? AND status = ?",
            (username, ACTIVE),
        )
        result: list[Permission] = []
        for permission, expires_text in rows:
            expires = from_iso(None if expires_text is None else str(expires_text))
            if expires is not None and expires > now:
                result.append(parse_permission(str(permission), source="permiso temporal"))
        return result

    def _require_pending(self, record: GrantRecord) -> None:
        if record.status != PENDING:
            raise ValidationError(f"la solicitud {record.grant_id} ya no está pendiente")

    def _record_for_decision(self, grant_id: int) -> GrantRecord:
        """Solicitud sobre la que decidir. Si no existe, la respuesta es la de una solicitud ajena."""
        record = self.find(grant_id)
        if record is None:
            raise AuthorizationError(GRANT_NOT_AVAILABLE)
        return record

    def _require_decision_scope(self, actor: str, company_id: str) -> None:
        """Como _require_scope, con la misma respuesta que una solicitud inexistente."""
        actor_company = self._company_of(actor)
        if actor_company is None or not company_allows(actor_company, company_id):
            raise AuthorizationError(GRANT_NOT_AVAILABLE)

    def _require_scope(self, actor: str, company_id: str) -> None:
        """El actor debe poder actuar sobre la empresa. Una cuenta inexistente no puede."""
        actor_company = self._company_of(actor)
        if actor_company is None or not company_allows(actor_company, company_id):
            raise AuthorizationError(SCOPE_DENIED)

    def _target_company(self, username: str) -> str:
        company = self._company_of(username)
        if company is None:
            raise ValidationError(f"la cuenta no existe: {username}")
        return company

    def _company_of(self, username: str) -> str | None:
        rows = self._database.fetchall(
            "SELECT company_id FROM accounts WHERE username = ?", (username,)
        )
        return str(rows[0][0]) if rows else None

    def _set_status(
        self,
        grant_id: int,
        expected: str,
        status: str,
        actor: str,
        event: str,
        company_id: str,
        *,
        vigente_en: str | None = None,
    ) -> None:
        """Cambia el estado solo si la solicitud sigue en `expected`. Si no, se revierte todo.

        Con `vigente_en` (instante ISO), exige además que el plazo no haya pasado
        a esa hora. Así el cambio no depende de una lectura anterior al vencimiento.
        """
        condicion = "" if vigente_en is None else " AND expires_at > ?"
        parametros: tuple[str | int, ...] = (status, grant_id, expected)
        if vigente_en is not None:
            parametros = (*parametros, vigente_en)
        with self._database.transaction() as connection:
            cursor = connection.execute(
                "UPDATE permission_grants SET status = ?, updated_at = CURRENT_TIMESTAMP "
                "WHERE id = ? AND status = ?" + condicion,
                parametros,
            )
            if cursor.rowcount != 1:
                raise ValidationError(
                    f"la solicitud {grant_id} cambió de estado; repita la operación"
                )
            self._audit.record(
                event,
                {"grant": grant_id, "actor": actor},
                connection=connection,
                company_id=company_id,
                actor=actor,
            )


_SELECT = (
    "SELECT id, username, permission, minutes, reason, requested_by, approved_by, status, "
    "expires_at FROM permission_grants"
)


def _to_record(row: tuple[object, ...], now: datetime) -> GrantRecord:
    approved = row[6]
    expires_text = row[8]
    expires = from_iso(None if expires_text is None else str(expires_text))
    almacenado = str(row[7])
    return GrantRecord(
        grant_id=int(str(row[0])),
        username=str(row[1]),
        permission=str(row[2]),
        minutes=int(str(row[3])),
        reason=str(row[4]),
        requested_by=str(row[5]),
        approved_by=None if approved is None else str(approved),
        status=_estado_efectivo(almacenado, expires, now),
        expires_at=expires,
        estado_almacenado=almacenado,
    )


def _estado_efectivo(almacenado: str, expires: datetime | None, now: datetime) -> str:
    """Estado que ve quien consulta. Un permiso activo cuyo plazo ha pasado figura como vencido.

    Se calcula al leer y no se escribe. Un permiso activo sin plazo no es vigente, igual que en
    `active_permissions`.
    """
    if almacenado == ACTIVE and (expires is None or expires <= now):
        return EXPIRED
    return almacenado
