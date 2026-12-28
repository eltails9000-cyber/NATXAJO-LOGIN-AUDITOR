"""Servicio de seguridad: agrupa empresas, cuentas, roles, permisos temporales, sesiones,
instalación y el guardián.

Es el único punto que usan el kernel y la terminal. Las piezas internas no se exponen a la
interfaz directamente, salvo lo que la terminal necesita para presentar el menú.

`create_account` y `set_roles` son vías internas de confianza: no comprueban quién las pide. La
terminal crea cuentas solo después de que el guardián haya validado la operación y su ámbito. Para
cambiar roles desde fuera del proceso, usar `change_roles`, que sí pasa por el guardián.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from typing import TypeVar

from natxajo_auditor.core.contracts import (
    ACCOUNT_ADMIN_PERMISSION,
    ACCOUNT_READ_PERMISSION,
    APPROVE_PERMISSION,
    GRANT_NOT_AVAILABLE,
    PLATFORM_COMPANY,
    REVOKE_PERMISSION,
)
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import Clock
from natxajo_auditor.security.accounts import DISABLED, Account, AccountStore
from natxajo_auditor.security.authorization import Authorizer
from natxajo_auditor.security.clave_recuperacion import (
    CONTRASENA_CAMBIADA_POR_OTRO,
    IssuedKey,
    KeyStatus,
    RecoveryKeyStore,
)
from natxajo_auditor.security.companies import CompanyStore
from natxajo_auditor.security.grants import GrantRecord, GrantStore
from natxajo_auditor.security.guard import OperationGuard
from natxajo_auditor.security.installer import Installer
from natxajo_auditor.security.recuperacion import (
    RECOVERY_NOT_AVAILABLE,
    IssuedCode,
    RecoveryRequest,
    RecoveryStore,
)
from natxajo_auditor.security.roles import RoleStore
from natxajo_auditor.security.sessions import SessionStore
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

T = TypeVar("T")


class SecurityService:
    def __init__(
        self,
        database: Database,
        audit: AuditLog,
        clock: Clock,
        password_iterations: int,
    ) -> None:
        self._database = database
        self.roles = RoleStore(database)
        self.accounts = AccountStore(database, audit, clock, password_iterations)
        self.companies = CompanyStore(database, audit)
        self.grants = GrantStore(database, audit, clock)
        self.sessions = SessionStore(database, audit, clock)
        self.authorizer = Authorizer(database, self.roles, self.grants)
        self.guard = OperationGuard(self.sessions, self.authorizer, audit, self.accounts, database)
        self.installer = Installer(database, audit, clock, password_iterations, self.accounts)
        self.recovery = RecoveryStore(
            database,
            audit,
            clock,
            password_iterations,
            self.accounts,
            self.sessions,
            al_completar=lambda conexion, cuenta: self._anular_clave(conexion, cuenta, None),
        )
        self.recovery_keys = RecoveryKeyStore(
            database,
            audit,
            clock,
            password_iterations,
            self.accounts,
            self.sessions,
            puede_recuperarse=self._administra_cuentas,
            cerrar_solicitudes=self.recovery.cerrar_abiertas_en,
        )
        self.roles.ensure_builtins()

    def has_accounts(self) -> bool:
        return self.accounts.count() > 0

    def create_account(
        self,
        username: str,
        password: str,
        roles: Iterable[str],
        company_id: str = PLATFORM_COMPANY,
    ) -> Account:
        """Alta de cuenta en una empresa. Solo tras completar la instalación inicial."""
        return self.accounts.create(username, password, roles, company_id)

    def change_roles(
        self,
        token: str,
        username: str,
        roles: Iterable[str],
        *,
        confirmed: bool,
    ) -> None:
        """Sustituye los roles de una cuenta a través del guardián.

        Es de plataforma: una cuenta de empresa no concede roles, ni siquiera dentro de su empresa.
        Es crítica: exige confirmación y reautenticación reciente. Asignar `administrador` queda
        limitado a la plataforma por ese mismo control.
        """
        role_names = tuple(roles)

        def operation() -> None:
            actor = self.guard.username_for(token)
            self.accounts.set_roles(username, role_names, actor=actor)

        self.guard.run(
            token,
            ACCOUNT_ADMIN_PERMISSION,
            operation,
            confirmed=confirmed,
            company_id=None,
        )

    def change_password(
        self,
        token: str,
        username: str,
        new_password: str,
        *,
        confirmed: bool,
    ) -> None:
        """Cambia la contraseña de una cuenta y cierra todas sus sesiones abiertas: quien tenía una sesión
        con la contraseña anterior debe volver a entrar. Es de plataforma y crítica: exige confirmación y
        reautenticación reciente, igual que cambiar roles.

        El cambio y el cierre de sesiones van en la misma transacción: o cambian los dos, o no cambia
        ninguno. No hay ningún instante en el que la contraseña nueva esté activa y la sesión anterior
        siga abierta."""

        def operation() -> None:
            actor = self.guard.username_for(token)
            with self._database.transaction() as conexion:
                self.accounts.change_password(
                    username, new_password, actor=actor, connection=conexion
                )
                self.sessions.close_all(username, connection=conexion)
                if username != actor:
                    self._anular_clave(conexion, username, actor)

        self.guard.run(
            token,
            ACCOUNT_ADMIN_PERMISSION,
            operation,
            confirmed=confirmed,
            company_id=None,
        )

    def change_own_password(
        self,
        token: str,
        current_password: str,
        new_password: str,
        *,
        confirmed: bool,
    ) -> None:
        """Cambia la contraseña de la propia cuenta: la de la sesión, y ninguna otra.

        Modelo de permisos: no recibe ninguna cuenta destino, así que no puede cambiar la de otra persona.
        No usa ACCOUNT_ADMIN_PERMISSION ni ningún permiso de rol: cambiar contraseñas ajenas sigue siendo
        solo para quien tiene ese permiso, en `change_password`. No se añade ningún permiso a los roles
        integrados, porque las bases existentes no reciben permisos nuevos al arrancar.

        Exige una sesión válida (una credencial de trabajo no sirve), confirmación y la contraseña actual.
        La contraseña actual pasa por el mismo contador de intentos que el inicio de sesión: quien robe una
        sesión no puede probar contraseñas sin límite. Después del cambio se cierran todas las sesiones de la
        cuenta, también esta: hay que volver a entrar con la contraseña nueva. El cambio, el cierre de
        sesiones y su auditoría van en una sola transacción.
        """
        username = self.guard.username_for(token)
        if not confirmed:
            raise AuthorizationError("operación crítica: se requiere confirmación")
        self.accounts.check_password(username, current_password)
        if new_password == current_password:
            raise ValidationError("la contraseña nueva debe ser distinta de la actual")
        with self._database.transaction() as conexion:
            self.accounts.change_password(
                username, new_password, actor=username, connection=conexion
            )
            self.sessions.close_all(username, connection=conexion)

    def approve_grant(self, token: str, grant_id: int, *, confirmed: bool) -> GrantRecord:
        """Aprueba un permiso temporal a través del guardián.

        Es crítica: exige confirmación y reautenticación reciente, igual que cambiar roles. El
        ámbito se comprueba sobre la empresa de la cuenta afectada, no sobre la del aprobador. Las
        reglas de GrantStore (no autoaprobarse, anti-escalado, transición atómica) siguen
        vigentes.
        """
        return self._decidir(
            token,
            APPROVE_PERMISSION,
            grant_id,
            confirmed=confirmed,
            operacion=lambda actor: self.grants.approve(
                actor, grant_id, self.authorizer.is_allowed
            ),
        )

    def revoke_grant(self, token: str, grant_id: int, *, confirmed: bool) -> GrantRecord:
        """Revoca un permiso temporal activo por el guardián. Mismas exigencias que aprobar."""
        return self._decidir(
            token,
            REVOKE_PERMISSION,
            grant_id,
            confirmed=confirmed,
            operacion=lambda actor: self.grants.revoke(actor, grant_id, self.authorizer.is_allowed),
        )

    def reject_grant(self, token: str, grant_id: int, *, confirmed: bool) -> GrantRecord:
        """Rechaza una solicitud pendiente o retira la propia. Todo pasa por el guardián.

        - Rechazar la solicitud de otra cuenta es una decisión de aprobación: exige
          APPROVE_PERMISSION, confirmación y reautenticación reciente, igual que aprobar.
        - Retirar la propia solicitud no exige permiso de aprobación, como dice GrantStore. Sí exige
          sesión válida y ámbito sobre la empresa de la cuenta afectada, y no pide confirmación ni
          reautenticación porque no concede nada.

        La bifurcación depende de `requested_by`, que no cambia después de crear la solicitud.
        """
        actor = self.guard.actor_for(token)
        registro = self.grants.find(grant_id)
        if registro is not None and registro.requested_by == actor.username:
            # Retirada: no concede nada, así que solo se comprueba el ámbito de la solicitud.
            self._empresa_de_solicitud(token, registro.permission, grant_id)
            return self.grants.reject(actor.username, grant_id, self.authorizer.is_allowed)
        return self._decidir(
            token,
            APPROVE_PERMISSION,
            grant_id,
            confirmed=confirmed,
            operacion=lambda cuenta: self.grants.reject(
                cuenta, grant_id, self.authorizer.is_allowed
            ),
        )

    def _decidir(
        self,
        token: str,
        permission: str,
        grant_id: int,
        *,
        confirmed: bool,
        operacion: Callable[[str], GrantRecord],
    ) -> GrantRecord:
        """Decide sobre una solicitud de otra cuenta, en este orden:

        1. Sesión, permiso, confirmación y reautenticación, sin ámbito. Su respuesta no depende de
           si la solicitud existe ni de su empresa.
        2. Empresa de la solicitud. Si no existe o queda fuera del ámbito, responde igual.
        3. La operación del almacén, con el guardián completo: la auditoría de éxito o de fallo
           queda como siempre.
        """
        actor = self.guard.actor_for(token)
        self.guard.check_authority(token, permission, confirmed=confirmed)
        company = self._empresa_de_solicitud(token, permission, grant_id)
        return self.guard.run(
            token,
            permission,
            lambda: operacion(actor.username),
            confirmed=confirmed,
            company_id=company,
        )

    # --- recuperación de contraseña ---------------------------------------------------------------

    def request_recovery(self, username: str) -> None:
        """Solicitud pública de recuperación. Responde igual exista o no la cuenta."""
        self.recovery.solicitar(username)

    def complete_recovery(self, username: str, codigo: str, nueva: str) -> None:
        """Cambia la contraseña sin sesión, pero solo con un código que un administrador emitió y que
        todavía no se ha usado ni caducado."""
        self.recovery.completar(username, codigo, nueva)

    def list_recoveries(self, token: str, *, company_id: str | None) -> list[RecoveryRequest]:
        """Solicitudes que aún pueden tramitarse. Con company_id, solo las de esa empresa: quien llama
        calcula el ámbito, igual que en el resto de listados."""
        return self.guard.run(
            token,
            ACCOUNT_READ_PERMISSION,
            lambda: self.recovery.pendientes(company_id),
            company_id=company_id,
        )

    def approve_recovery(
        self, token: str, solicitud: str, *, minutos: int, confirmed: bool
    ) -> IssuedCode:
        """Aprueba una recuperación y devuelve el código para entregarlo una sola vez. Es crítica:
        exige confirmación y reautenticación reciente, y la aprobación de la propia cuenta queda
        prohibida en RecoveryStore."""
        return self._decidir_recuperacion(
            token,
            ACCOUNT_ADMIN_PERMISSION,
            solicitud,
            confirmed=confirmed,
            operacion=lambda actor: self.recovery.aprobar(actor, solicitud, minutos),
        )

    def reject_recovery(self, token: str, solicitud: str, *, confirmed: bool) -> None:
        """Cierra una solicitud abierta, o revoca el código de una ya aprobada."""
        self._decidir_recuperacion(
            token,
            ACCOUNT_ADMIN_PERMISSION,
            solicitud,
            confirmed=confirmed,
            operacion=lambda actor: self.recovery.rechazar(actor, solicitud),
        )

    def _decidir_recuperacion(
        self,
        token: str,
        permission: str,
        solicitud: str,
        *,
        confirmed: bool,
        operacion: Callable[[str], T],
    ) -> T:
        """Mismo orden que `_decidir` de las solicitudes de permiso: primero autoridad sin ámbito, después
        empresa de la solicitud (la misma respuesta si no existe o es ajena) y por último el guardián completo."""
        actor = self.guard.actor_for(token)
        self.guard.check_authority(token, permission, confirmed=confirmed)
        company = self._empresa_de_recuperacion(token, permission, solicitud)
        return self.guard.run(
            token,
            permission,
            lambda: operacion(actor.username),
            confirmed=confirmed,
            company_id=company,
        )

    def _empresa_de_recuperacion(self, token: str, permission: str, solicitud: str) -> str:
        registro = self.recovery.find(solicitud)
        if registro is None:
            self.guard.record_denied(
                token, permission, f"solicitud de recuperación no existe: {solicitud}"
            )
            raise AuthorizationError(RECOVERY_NOT_AVAILABLE)
        try:
            self.guard.check_scope(token, registro.company_id, permission)
        except AuthorizationError:
            raise AuthorizationError(RECOVERY_NOT_AVAILABLE) from None
        return registro.company_id

    # --- clave de recuperación de un administrador ----------------------------------------------------

    def generate_recovery_key(self, token: str, *, dias: int, confirmed: bool) -> IssuedKey:
        """Genera la clave de recuperación de la propia cuenta y anula la anterior. No recibe ninguna cuenta: nadie
        genera la de otra persona. Es crítica y de plataforma: confirmación y reautenticación reciente."""
        return self._con_clave_propia(
            token, lambda cuenta: self.recovery_keys.generar(cuenta, dias), confirmed=confirmed
        )

    def check_recovery_key(self, token: str, clave: str, *, confirmed: bool) -> bool:
        """Dice si la clave de la propia cuenta serviría ahora, sin gastarla."""
        return self._con_clave_propia(
            token, lambda cuenta: self.recovery_keys.comprobar(cuenta, clave), confirmed=confirmed
        )

    def revoke_recovery_key(self, token: str, *, confirmed: bool) -> None:
        """Anula la clave de la propia cuenta."""
        self._con_clave_propia(token, self.recovery_keys.revocar, confirmed=confirmed)

    def recovery_key_status(self, token: str) -> KeyStatus | None:
        """Clave activa de la propia cuenta, sin ningún secreto."""
        return self.recovery_keys.estado(self.guard.username_for(token))

    def recovery_key_notice(self, token: str) -> str | None:
        """Aviso para quien administra cuentas en la plataforma y no tiene una clave que le sirva, o la tiene a
        punto de caducar. None si no hay nada que avisar."""
        actor = self.guard.actor_for(token)
        if not actor.is_platform or not self._administra_cuentas(actor.username):
            return None
        estado = self.recovery_keys.estado(actor.username)
        if estado is None or not estado.vigente:
            falta = "no tiene clave de recuperación" if estado is None else "su clave ha caducado"
            consecuencia = (
                "Es el único administrador: si olvida la contraseña, nadie podrá recuperar la cuenta."
                if self.accounts.is_only_platform_administrator(actor.username)
                else "Si olvida la contraseña, dependerá de otro administrador."
            )
            return f"{falta[0].upper()}{falta[1:]}. {consecuencia}"
        if estado.vence_pronto:
            return f"Su clave de recuperación caduca el {estado.vence_en.date().isoformat()}."
        return None

    def recover_with_key(self, username: str, clave: str, nueva: str) -> None:
        """Cambia la contraseña de un administrador con su clave de recuperación, sin sesión. Solo la ofrecen la
        terminal y la CLI, en el equipo donde está instalada la plataforma: la interfaz web no tiene esta ruta."""
        self.recovery_keys.usar(username, clave, nueva)

    def _con_clave_propia(self, token: str, operacion: Callable[[str], T], *, confirmed: bool) -> T:
        return self.guard.run(
            token,
            ACCOUNT_ADMIN_PERMISSION,
            lambda: operacion(self.guard.username_for(token)),
            confirmed=confirmed,
            company_id=None,
        )

    def _administra_cuentas(self, username: str) -> bool:
        return self.authorizer.is_allowed(username, ACCOUNT_ADMIN_PERMISSION)

    def _anular_clave(self, conexion: sqlite3.Connection, username: str, actor: str | None) -> None:
        """Otra cuenta ha cambiado la contraseña: puede ser la respuesta a un robo, y la clave que hubiera pudo
        generarla el intruso."""
        self.recovery_keys.revocar_en(conexion, username, CONTRASENA_CAMBIADA_POR_OTRO, actor=actor)

    def _empresa_de_solicitud(self, token: str, permission: str, grant_id: int) -> str:
        """Empresa de la solicitud si la cuenta puede verla.

        Si la solicitud no existe o queda fuera del ámbito, la respuesta es la misma. La auditoría
        conserva el motivo real: solicitud inexistente o empresa ajena.
        """
        registro = self.grants.find(grant_id)
        if registro is None:
            self.guard.record_denied(
                token, permission, f"solicitud de permiso no existe: {grant_id}"
            )
            raise AuthorizationError(GRANT_NOT_AVAILABLE)
        company = self.accounts.company_of(registro.username)
        try:
            self.guard.check_scope(token, company, permission)
        except AuthorizationError:
            raise AuthorizationError(GRANT_NOT_AVAILABLE) from None
        return company

    def login(self, username: str, password: str) -> str:
        account = self.accounts.check_password(username, password)
        return self.sessions.open(account.username)

    def logout(self, token: str) -> None:
        self.sessions.close(token)

    def reauthenticate(self, token: str, password: str) -> None:
        self.sessions.reauthenticate(token, password, self.accounts)

    def disable_account(self, username: str) -> None:
        """Deshabilita una cuenta y cierra todas sus sesiones."""
        self.accounts.set_status(username, DISABLED)
        self.sessions.close_all(username)
