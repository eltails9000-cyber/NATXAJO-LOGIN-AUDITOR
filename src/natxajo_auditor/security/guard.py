"""Guardián de operaciones: ninguna acción de la plataforma se ejecuta sin pasar por aquí.

Para cada operación comprueba, en este orden:
1. La autoridad es válida. Con una sesión: la sesión no ha caducado y se renueva por esta acción del
   usuario. Con una credencial de trabajo: la credencial sigue vigente y la cuenta está habilitada. Las
   credenciales de trabajo no usan ni renuevan la sesión (ver `credenciales.py`).
2. La cuenta tiene el permiso requerido. Con credencial, el permiso también debe estar en la credencial.
3. El actor puede actuar sobre la empresa indicada. Sin empresa indicada, la operación es de
   plataforma y solo la cuenta de la plataforma la ejecuta.
4. Si la operación es crítica: el usuario la ha confirmado y ha reautenticado la sesión hace poco. En una
   credencial de trabajo, esto se comprobó al emitirla, cuando la sesión de su dueño aún estaba viva.

La empresa del actor se lee de su cuenta en la base de datos, nunca de la entrada del usuario.
Las denegaciones, las ejecuciones y los fallos de una operación autorizada quedan en la auditoría
(`operation.denied`, `operation.executed` y `operation.failed`). La auditoría no guarda contraseñas
ni fichas de sesión, y de un fallo registra solo el tipo de error.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import TypeVar

from natxajo_auditor.core import credenciales
from natxajo_auditor.core.contracts import (
    APPROVE_PERMISSION,
    CLEANUP_PERMISSION,
    CONFIGURATION_RESTORE_PERMISSION,
    EVENT_REQUEUE_PERMISSION,
    HTTP_FORM_PERMISSION,
    HTTP_RUN_PERMISSION,
    HTTP_TARGET_PERMISSION,
    PLUGIN_QUARANTINE_RELEASE_PERMISSION,
    PLUGIN_VERSION_PERMISSION,
    REVOKE_PERMISSION,
    SCOPE_DENIED,
)
from natxajo_auditor.core.credenciales import Autoridad, CredencialTrabajo
from natxajo_auditor.core.exceptions import AuthorizationError
from natxajo_auditor.security.accounts import ACTIVE, Account, AccountStore
from natxajo_auditor.security.authorization import Authorizer
from natxajo_auditor.security.sessions import Session, SessionStore
from natxajo_auditor.security.tenancy import Actor, may_act_on
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

T = TypeVar("T")
LOG = logging.getLogger(__name__)

CRITICAL_PERMISSIONS: frozenset[str] = frozenset(
    {
        "versiones:nucleo:version:ejecutar",
        "modulos:nucleo:modulo:ejecutar",
        "seguridad:nucleo:cuenta:administrar",
        "seguridad:nucleo:empresa:administrar",
        # Aprobar y revocar permisos temporales: exigen confirmación y reautenticación reciente.
        APPROVE_PERMISSION,
        REVOKE_PERMISSION,
        "almacenamiento:nucleo:copia:restaurar",
        # Confianza global: editores de confianza y decisiones de revisión de terceros.
        "plugins:nucleo:editor:administrar",
        "plugins:nucleo:revision:administrar",
        # Borra archivos temporales del disco: destructiva, exige confirmación y reautenticación.
        CLEANUP_PERMISSION,
        # Vuelve a entregar un evento fallido: exige confirmación y reautenticación.
        EVENT_REQUEUE_PERMISSION,
        # Sustituye la configuración de todo el sistema: exige confirmación y reautenticación.
        CONFIGURATION_RESTORE_PERMISSION,
        # Cambian qué versión de un plugin puede habilitarse: exigen confirmación y reautenticación.
        PLUGIN_VERSION_PERMISSION,
        PLUGIN_QUARANTINE_RELEASE_PERMISSION,
        # Pruebas activas contra un servidor autorizado: exigen confirmación y reautenticación.
        HTTP_TARGET_PERMISSION,
        HTTP_FORM_PERMISSION,
        HTTP_RUN_PERMISSION,
    }
)


def _may_run_in(actor: Actor, company_id: str | None) -> bool:
    """Una operación sin empresa indicada es de plataforma: no se ejecuta por omisión.

    Así un llamador que olvida pasar la empresa no concede a una cuenta de empresa las
    operaciones de infraestructura (versiones, módulos, plugins, copias).
    """
    if company_id is None:
        return actor.is_platform
    return may_act_on(actor, company_id)


class OperationGuard:
    def __init__(
        self,
        sessions: SessionStore,
        authorizer: Authorizer,
        audit: AuditLog,
        accounts: AccountStore,
        database: Database,
    ) -> None:
        self._sessions = sessions
        self._authorizer = authorizer
        self._audit = audit
        self._accounts = accounts
        self._database = database

    def actor_for(self, token: str) -> Actor:
        """Actor de una sesión válida. La empresa sale de la cuenta."""
        session = self._sessions.validate(token)
        return self._actor(session.username, session.session_id)

    def username_for(self, token: Autoridad) -> str:
        """Cuenta de una sesión válida o de una credencial de trabajo vigente. Sin autoridad no hay actor."""
        if isinstance(token, CredencialTrabajo):
            return self._cuenta_habilitada(token).username
        return self._sessions.validate(token).username

    def check_scope(self, token: str, company_id: str, permission: str) -> Actor:
        """Comprueba que la sesión puede actuar sobre la empresa indicada. Audita la denegación."""
        actor = self.actor_for(token)
        if not may_act_on(actor, company_id):
            self._record_denied(actor, permission, SCOPE_DENIED, company_id)
            error = AuthorizationError(SCOPE_DENIED)
            _mark(error)
            raise error
        return actor

    def check_authority(self, token: str, permission: str, *, confirmed: bool = False) -> Actor:
        """Comprueba sesión, permiso, confirmación y reautenticación, sin el ámbito.

        Sirve para decidir sobre un registro que todavía no se ha leído. Así la respuesta a una
        cuenta sin autoridad no depende de si el registro existe ni de su empresa. El ámbito se
        comprueba después con `check_scope`. Una denegación queda auditada.
        """
        session = self._sessions.validate(token)
        actor = self._actor(session.username, session.session_id)
        self._authorize(
            session, actor, permission, confirmed=confirmed, company_id=None, ambito=False
        )
        return actor

    def record_denied(
        self, token: str, permission: str, reason: str, target: str | None = None
    ) -> None:
        """Audita una denegación con su motivo real. La respuesta al llamador la da quien llama."""
        actor = self.actor_for(token)
        self._record_denied(actor, permission, reason, target)

    def run(
        self,
        token: Autoridad,
        permission: str,
        operation: Callable[[], T],
        *,
        confirmed: bool = False,
        company_id: str | None = None,
    ) -> T:
        """Ejecuta operation si la autoridad la permite. Registra denegación, éxito o fallo.

        Con una sesión, la comprobación valida y renueva la sesión. Con una credencial de trabajo, se
        revalida la credencial sin tocar la sesión.

        Un error al escribir en la auditoría no oculta el resultado de la operación: si la
        operación ya se ejecutó, se devuelve su resultado y el fallo del registro se anota en el
        log del proceso. Si la operación falla, se relanza su excepción original.
        """
        if isinstance(token, CredencialTrabajo):
            actor = self._autorizar_credencial(
                token, permission, confirmed=confirmed, company_id=company_id
            )
        else:
            session = self._sessions.validate(token)
            actor = self._actor(session.username, session.session_id)
            self._authorize(session, actor, permission, confirmed=confirmed, company_id=company_id)
        critical = permission in CRITICAL_PERMISSIONS
        try:
            result = operation()
        except BaseException as exc:
            if not _is_marked(exc):
                self._note_failure(actor, permission, critical, company_id, exc)
                _mark(exc)
            raise
        self._note_success(actor, permission, critical, company_id)
        return result

    def check(
        self,
        token: Autoridad,
        permission: str,
        *,
        confirmed: bool = False,
        company_id: str | None = None,
    ) -> None:
        """Comprueba la autoridad, permiso, ámbito, confirmación y reautenticación sin ejecutar nada.

        Usa exactamente las mismas reglas que `run`. Una denegación queda registrada; una
        comprobación correcta no escribe en la auditoría, porque no hay operación que registrar.
        """
        if isinstance(token, CredencialTrabajo):
            self._autorizar_credencial(
                token, permission, confirmed=confirmed, company_id=company_id
            )
            return
        session = self._sessions.validate(token)
        actor = self._actor(session.username, session.session_id)
        self._authorize(session, actor, permission, confirmed=confirmed, company_id=company_id)

    def emitir_credencial(
        self,
        token: str,
        *,
        trabajo_id: str,
        permisos: frozenset[str],
        confirmed: bool,
        duracion_s: float | None = None,
    ) -> CredencialTrabajo:
        """Autoriza un trabajo con la sesión de quien lo inicia. Es una acción del usuario, así que renueva la sesión.

        Cada permiso se comprueba con las reglas de una operación de plataforma: permiso, ámbito,
        confirmación y, si es crítico, reautenticación reciente. Si algo falla, no hay trabajo. La credencial
        no sale del proceso: ninguna respuesta ni registro la contiene.
        """
        session = self._sessions.validate(token)
        actor = self._actor(session.username, session.session_id)
        for permiso in sorted(permisos):
            self._authorize(session, actor, permiso, confirmed=confirmed, company_id=None)
        duracion = credenciales.DURACION_CREDENCIAL_TRABAJO_S if duracion_s is None else duracion_s
        credencial = CredencialTrabajo(
            cuenta=actor.username,
            empresa=actor.company_id,
            trabajo_id=trabajo_id,
            permisos=frozenset(permisos),
            vence_en=time.monotonic() + duracion,
        )
        self._audit.record(
            "trabajo.credencial_emitida",
            {
                "username": actor.username,
                "trabajo": trabajo_id,
                "permisos": " ".join(sorted(permisos)),
            },
            company_id=actor.company_id,
        )
        return credencial

    def revalidar(self, credencial: CredencialTrabajo, permission: str) -> None:
        """Comprueba antes de cada petición que la credencial del trabajo sigue autorizada.

        No pide confirmación: la dio quien inició el trabajo, y la reautenticación se comprobó entonces.
        """
        self._autorizar_credencial(credencial, permission, confirmed=True, company_id=None)

    def _cuenta_habilitada(self, credencial: CredencialTrabajo) -> Account:
        """Vigencia de la credencial y cuenta habilitada. No usa la sesión ni la renueva."""
        motivo = credencial.motivo_de_invalidez()
        if motivo is not None:
            raise AuthorizationError(motivo)
        cuenta = self._accounts.find(credencial.cuenta)
        if cuenta is None or cuenta.status != ACTIVE:
            raise AuthorizationError("la cuenta del trabajo está deshabilitada")
        return cuenta

    def _autorizar_credencial(
        self,
        credencial: CredencialTrabajo,
        permission: str,
        *,
        confirmed: bool,
        company_id: str | None,
    ) -> Actor:
        """Revalida una credencial de trabajo con las reglas de `run`, sin usar la sesión.

        Usa la empresa y los permisos actuales de la cuenta, no los del momento de emitir la credencial.
        Todas las comprobaciones leen un único estado confirmado. La denegación se audita fuera de esa
        lectura, con la cuenta del trabajo. Si la auditoría falla, se lanza igualmente el mismo
        AuthorizationError: el fallo queda en el log y anotado en la excepción, sin afirmar que la
        denegación quedó registrada.
        """
        actor = Actor(username=credencial.cuenta, company_id=credencial.empresa, session_id=None)
        try:
            with self._database.lectura():
                cuenta = self._cuenta_habilitada(credencial)
                actor = Actor(
                    username=cuenta.username, company_id=cuenta.company_id, session_id=None
                )
                if permission not in credencial.permisos:
                    raise AuthorizationError(
                        f"la credencial del trabajo no incluye el permiso: {permission}"
                    )
                self._authorizer.require(actor.username, permission)
                if not _may_run_in(actor, company_id):
                    raise AuthorizationError(SCOPE_DENIED)
                if permission in CRITICAL_PERMISSIONS and not confirmed:
                    raise AuthorizationError("operación crítica: se requiere confirmación")
        except AuthorizationError as exc:
            self._registrar_denegacion(actor, permission, str(exc), company_id, exc)
            raise
        return actor

    def _registrar_denegacion(
        self,
        actor: Actor,
        permission: str,
        reason: str,
        target: str | None,
        error: AuthorizationError,
    ) -> None:
        """Audita una denegación. Si la auditoría falla, la excepción de autorización no cambia."""
        try:
            self._record_denied(actor, permission, reason, target)
        except Exception as fallo:
            # El motivo de la denegación se conserva siempre: la excepción original sigue siendo la que se lanza.
            LOG.exception(
                "Denegación NO registrada en la auditoría: permiso %s, cuenta %s, motivo: %s",
                permission,
                actor.username,
                reason,
            )
            error.add_note(f"La denegación no quedó registrada en la auditoría: {fallo}")
            return
        _mark(error)

    def _authorize(
        self,
        session: Session,
        actor: Actor,
        permission: str,
        *,
        confirmed: bool,
        company_id: str | None,
        ambito: bool = True,
    ) -> None:
        critical = permission in CRITICAL_PERMISSIONS
        try:
            self._authorizer.require(actor.username, permission)
            if ambito and not _may_run_in(actor, company_id):
                raise AuthorizationError(SCOPE_DENIED)
            if critical and not confirmed:
                raise AuthorizationError("operación crítica: se requiere confirmación")
            if critical and not self._sessions.recently_reauthenticated(session):
                raise AuthorizationError("operación crítica: reautentique la sesión")
        except AuthorizationError as exc:
            self._record_denied(actor, permission, str(exc), company_id)
            _mark(exc)
            raise

    def _actor(self, username: str, session_id: int | None) -> Actor:
        return Actor(
            username=username,
            company_id=self._accounts.company_of(username),
            session_id=session_id,
        )

    def _record_denied(
        self, actor: Actor, permission: str, reason: str, target: str | None
    ) -> None:
        payload: dict[str, str] = {
            "username": actor.username,
            "permission": permission,
            "reason": reason,
        }
        if target is not None and target != actor.company_id:
            payload["empresa_destino"] = target
        self._audit.record("operation.denied", payload, company_id=actor.company_id)

    def _note_success(
        self,
        actor: Actor,
        permission: str,
        critical: bool,
        company_id: str | None,
    ) -> None:
        try:
            self._audit.record(
                "operation.executed",
                {"username": actor.username, "permission": permission, "critical": critical},
                company_id=company_id or actor.company_id,
            )
        # La operación ya se hizo: un fallo del registro se anota, pero no oculta su resultado.
        except Exception:
            LOG.exception("No se pudo registrar la ejecución de %s", permission)

    def _note_failure(
        self,
        actor: Actor,
        permission: str,
        critical: bool,
        company_id: str | None,
        error: BaseException,
    ) -> None:
        """Registra el fallo sin el texto del error: solo su tipo. Así no se copian rutas,
        consultas ni datos que el error pudiera llevar dentro."""
        try:
            self._audit.record(
                "operation.failed",
                {
                    "username": actor.username,
                    "permission": permission,
                    "critical": critical,
                    "error": type(error).__name__,
                },
                company_id=company_id or actor.company_id,
            )
        # El error original es el que debe llegar al llamador: el del registro solo se anota.
        except Exception:
            LOG.exception("No se pudo registrar el fallo de %s", permission)


_MARK = "_natxajo_registrado"


def _mark(error: BaseException) -> None:
    """Marca una excepción ya registrada como denegación o fallo. Una operación anidada que
    relanza el mismo error no lo registra dos veces."""
    setattr(error, _MARK, True)


def _is_marked(error: BaseException) -> bool:
    return bool(getattr(error, _MARK, False))
