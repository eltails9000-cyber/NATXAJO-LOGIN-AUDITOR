"""Seguridad: contraseñas, cuentas, roles, permisos temporales, sesiones y el guardián."""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import APPROVE_PERMISSION, GRANT_NOT_AVAILABLE, SCOPE_DENIED
from natxajo_auditor.core.exceptions import (
    AuthorizationError,
    NatxajoError,
    SessionError,
    ValidationError,
)
from natxajo_auditor.core.permissions import parse_permission
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, SERVICE_SECURITY, Kernel
from natxajo_auditor.security.accounts import ACTIVE
from natxajo_auditor.security.passwords import hash_password, validate_policy, verify_password
from natxajo_auditor.security.service import SecurityService
from natxajo_auditor.storage.database import Database
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

PASSWORD = "contraseña-de-prueba-1"
ALT_PASSWORD = "otra-contraseña-de-prueba"
SECOND_ADMIN = "admin_segundo"
APPROVER = "aprobador_prueba"
AUDITOR = "auditor_prueba"


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def secure(context: RuntimeContext, clock: FakeClock) -> Iterator[Kernel]:
    instance = Kernel(context, password_iterations=1_000, clock=clock)
    instance.start()
    yield instance
    instance.stop()


def _bootstrap(kernel: Kernel) -> None:
    install_administrator(kernel)


def _database(kernel: Kernel) -> Database:
    return kernel.services.get(SERVICE_DATABASE)  # type: ignore[no-any-return]


def _scripted(answers: Iterable[str]) -> Callable[[str], str]:
    iterator = iter(answers)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


# Contraseñas


def test_password_hash_verifies_and_is_not_stored_in_clear() -> None:
    stored = hash_password(PASSWORD, 1_000)
    assert PASSWORD not in stored
    assert verify_password(PASSWORD, stored)
    assert not verify_password(ALT_PASSWORD, stored)


def test_each_hash_uses_a_new_salt() -> None:
    assert hash_password(PASSWORD, 1_000) != hash_password(PASSWORD, 1_000)


@pytest.mark.parametrize("stored", ["", "basura", "pbkdf2_sha256$x$00$00", "otro$1000$00$00"])
def test_malformed_hashes_never_verify(stored: str) -> None:
    assert not verify_password(PASSWORD, stored)


def test_hash_refuses_too_few_iterations() -> None:
    with pytest.raises(ValueError):
        hash_password(PASSWORD, 10)


@pytest.mark.parametrize(
    ("password", "username"),
    [
        ("corta", "usuario_x"),
        ("aaaaaaaaaaaaaaaaaaaa", "usuario_x"),
        ("            ", "usuario_x"),
        ("admin_prueba", "admin_prueba"),
    ],
)
def test_password_policy_rejects_weak_passwords(password: str, username: str) -> None:
    with pytest.raises(ValidationError):
        validate_policy(password, username)


# Cuentas


def test_account_creation_validates_name_roles_and_duplicates(secure: Kernel) -> None:
    _bootstrap(secure)
    with pytest.raises(ValidationError, match="nombre de usuario no válido"):
        secure.security.create_account("No Valido", PASSWORD, ["auditor"])
    with pytest.raises(ValidationError, match="rol no existe: dios"):
        secure.security.create_account("usuario_uno", PASSWORD, ["dios"])
    with pytest.raises(ValidationError, match="al menos un rol"):
        secure.security.create_account("usuario_uno", PASSWORD, [])
    with pytest.raises(ValidationError, match="ya existe"):
        secure.security.create_account(ADMIN_USER, PASSWORD, ["auditor"])


def test_separation_of_duties_blocks_operator_and_auditor_together(secure: Kernel) -> None:
    _bootstrap(secure)
    with pytest.raises(ValidationError, match="separación de funciones"):
        secure.security.create_account("usuario_uno", PASSWORD, ["operador", "auditor"])
    secure.security.create_account("usuario_dos", PASSWORD, ["operador"])
    with pytest.raises(ValidationError, match="separación de funciones"):
        secure.security.accounts.set_roles("usuario_dos", ["operador", "auditor"])


def test_failed_logins_lock_the_account_until_the_lockout_expires(
    secure: Kernel, clock: FakeClock
) -> None:
    _bootstrap(secure)
    for _ in range(5):
        with pytest.raises(AuthorizationError, match="credenciales no válidas"):
            secure.security.login(ADMIN_USER, "contraseña-incorrecta")
    # Durante el bloqueo ni la contraseña correcta entra, y el mensaje no cambia.
    with pytest.raises(AuthorizationError, match="credenciales no válidas"):
        secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    clock.advance(timedelta(minutes=16))
    assert secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    assert len(secure.audit.events_of_type("account.login_failed")) == 5
    assert len(secure.audit.events_of_type("account.login_blocked")) == 1


def test_unknown_user_gets_the_same_message_as_a_wrong_password(secure: Kernel) -> None:
    _bootstrap(secure)
    with pytest.raises(AuthorizationError, match="credenciales no válidas"):
        secure.security.login("nadie_real", PASSWORD)


def test_locked_account_answers_exactly_like_an_unknown_user(secure: Kernel) -> None:
    _bootstrap(secure)
    secure.security.create_account("usuario_bloqueado", PASSWORD, ["operador"])
    for _ in range(5):
        with pytest.raises(AuthorizationError):
            secure.security.login("usuario_bloqueado", "contraseña-incorrecta")
    with pytest.raises(AuthorizationError) as locked:
        secure.security.login("usuario_bloqueado", PASSWORD)
    with pytest.raises(AuthorizationError) as unknown:
        secure.security.login("nadie_real", PASSWORD)
    assert str(locked.value) == str(unknown.value) == "credenciales no válidas"


def test_a_success_resets_the_failure_counter(secure: Kernel) -> None:
    _bootstrap(secure)
    for _ in range(4):
        with pytest.raises(AuthorizationError):
            secure.security.login(ADMIN_USER, "contraseña-incorrecta")
    secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    for _ in range(4):
        with pytest.raises(AuthorizationError):
            secure.security.login(ADMIN_USER, "contraseña-incorrecta")
    assert secure.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_disabled_account_cannot_log_in_and_loses_its_sessions(secure: Kernel) -> None:
    _bootstrap(secure)
    secure.security.create_account(SECOND_ADMIN, PASSWORD, ["administrador"])
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    secure.security.disable_account(ADMIN_USER)
    with pytest.raises(AuthorizationError, match="cuenta deshabilitada"):
        secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(SessionError):
        secure.security.sessions.validate(token)
    secure.security.accounts.set_status(ADMIN_USER, ACTIVE)
    assert secure.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_last_active_administrator_cannot_be_disabled_or_demoted(secure: Kernel) -> None:
    _bootstrap(secure)
    with pytest.raises(ValidationError, match="último administrador activo"):
        secure.security.disable_account(ADMIN_USER)
    with pytest.raises(ValidationError, match="último administrador activo"):
        secure.security.accounts.set_roles(ADMIN_USER, ["auditor"])
    secure.security.create_account(SECOND_ADMIN, PASSWORD, ["administrador"])
    secure.security.accounts.set_roles(ADMIN_USER, ["auditor"])
    assert secure.security.accounts.get(ADMIN_USER).roles == ("auditor",)
    with pytest.raises(ValidationError, match="último administrador activo"):
        secure.security.disable_account(SECOND_ADMIN)


# Sesiones


def test_session_token_is_stored_only_as_a_hash(secure: Kernel) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    rows = _database(secure).fetchall("SELECT token_hash FROM sessions")
    assert len(rows) == 1
    assert token not in str(rows)
    assert len(str(rows[0][0])) == 64


def test_idle_session_expires(secure: Kernel, clock: FakeClock) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    clock.advance(timedelta(minutes=16))
    with pytest.raises(SessionError, match="caducado"):
        secure.security.sessions.validate(token)


def test_activity_renews_the_idle_timeout(secure: Kernel, clock: FakeClock) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    clock.advance(timedelta(minutes=10))
    secure.security.sessions.validate(token)
    clock.advance(timedelta(minutes=10))
    assert secure.security.sessions.validate(token).username == ADMIN_USER


def test_absolute_timeout_expires_even_an_active_session(secure: Kernel, clock: FakeClock) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(SessionError):
        for _ in range(60):
            clock.advance(timedelta(minutes=10))
            secure.security.sessions.validate(token)


def test_logout_invalidates_the_token(secure: Kernel) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    secure.security.logout(token)
    with pytest.raises(SessionError):
        secure.security.sessions.validate(token)


def test_concurrent_sessions_are_limited(secure: Kernel) -> None:
    _bootstrap(secure)
    for _ in range(3):
        secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(AuthorizationError, match="máximo de 3 sesiones"):
        secure.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_reauthentication_is_recent_for_five_minutes(secure: Kernel, clock: FakeClock) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(AuthorizationError):
        secure.security.reauthenticate(token, "contraseña-incorrecta")
    secure.security.reauthenticate(token, ADMIN_PASSWORD)
    session = secure.security.sessions.validate(token)
    assert secure.security.sessions.recently_reauthenticated(session)
    clock.advance(timedelta(minutes=6))
    session = secure.security.sessions.validate(token)
    assert not secure.security.sessions.recently_reauthenticated(session)


# Roles y permisos


def test_builtin_roles_are_seeded(secure: Kernel) -> None:
    names = {role.name for role in secure.security.roles.all_roles() if role.builtin}
    assert names == {"administrador", "operador", "auditor"}


def test_custom_role_cannot_grant_more_than_its_creator_holds(secure: Kernel) -> None:
    _bootstrap(secure)
    actor = secure.security.authorizer.effective(ADMIN_USER)
    secure.security.roles.create_custom("lector", ["*:*:*:leer"], [], actor)
    auditor_only = frozenset({parse_permission("*:*:*:leer", allow_wildcards=True)})
    with pytest.raises(AuthorizationError, match="no puede conceder"):
        secure.security.roles.create_custom("escritor", ["*:*:*:escribir"], [], auditor_only)


def test_inheritance_is_limited_to_five_levels(secure: Kernel) -> None:
    _bootstrap(secure)
    actor = secure.security.authorizer.effective(ADMIN_USER)
    roles = secure.security.roles
    roles.create_custom("nivel_1", ["auditoria:nucleo:evento:leer"], [], actor)
    parent = "nivel_1"
    for level in range(2, 6):
        roles.create_custom(f"nivel_{level}", [], [parent], actor)
        parent = f"nivel_{level}"
    assert roles.depth("nivel_5") == 5
    with pytest.raises(ValidationError, match="profundidad máxima"):
        roles.create_custom("nivel_6", [], [parent], actor)


def test_unknown_parent_role_is_refused(secure: Kernel) -> None:
    _bootstrap(secure)
    actor = secure.security.authorizer.effective(ADMIN_USER)
    with pytest.raises(ValidationError, match="rol padre no existe"):
        secure.security.roles.create_custom("hijo", [], ["fantasma"], actor)


def test_child_role_inherits_permissions_of_its_ancestors(secure: Kernel) -> None:
    _bootstrap(secure)
    actor = secure.security.authorizer.effective(ADMIN_USER)
    secure.security.roles.create_custom("lector_extendido", [], ["auditor"], actor)
    secure.security.create_account("usuario_lector", PASSWORD, ["lector_extendido"])
    authorizer = secure.security.authorizer
    assert authorizer.is_allowed("usuario_lector", "auditoria:nucleo:evento:leer")
    assert not authorizer.is_allowed("usuario_lector", "auditoria:nucleo:evento:escribir")


def test_auditor_reads_but_cannot_execute(secure: Kernel) -> None:
    _bootstrap(secure)
    secure.security.create_account(AUDITOR, PASSWORD, ["auditor"])
    authorizer = secure.security.authorizer
    assert authorizer.is_allowed(AUDITOR, "versiones:nucleo:version:leer")
    assert not authorizer.is_allowed(AUDITOR, "versiones:nucleo:version:ejecutar")


def test_disabled_account_has_no_permissions(secure: Kernel) -> None:
    _bootstrap(secure)
    secure.security.create_account(SECOND_ADMIN, PASSWORD, ["administrador"])
    assert secure.security.authorizer.is_allowed(ADMIN_USER, "modulos:nucleo:modulo:ejecutar")
    secure.security.disable_account(ADMIN_USER)
    assert not secure.security.authorizer.is_allowed(ADMIN_USER, "modulos:nucleo:modulo:ejecutar")


# Permisos temporales


def _temporary_setup(kernel: Kernel) -> None:
    _bootstrap(kernel)
    kernel.security.create_account(SECOND_ADMIN, PASSWORD, ["administrador"])
    kernel.security.create_account(AUDITOR, PASSWORD, ["auditor"])
    actor = kernel.security.authorizer.effective(ADMIN_USER)
    kernel.security.roles.create_custom(
        "aprobador",
        ["seguridad:nucleo:permiso:aprobar"],
        [],
        actor,
    )
    kernel.security.create_account(APPROVER, PASSWORD, ["aprobador"])


def test_temporary_grant_needs_approval_and_expires(secure: Kernel, clock: FakeClock) -> None:
    _temporary_setup(secure)
    grants = secure.security.grants
    permission = "versiones:nucleo:version:ejecutar"
    grant_id = grants.request(ADMIN_USER, AUDITOR, permission, 30, "rotación de versión")
    assert not secure.security.authorizer.is_allowed(AUDITOR, permission)

    record = grants.approve(SECOND_ADMIN, grant_id, secure.security.authorizer.is_allowed)
    assert record.status == "active"
    assert secure.security.authorizer.is_allowed(AUDITOR, permission)

    clock.advance(timedelta(minutes=31))
    assert not secure.security.authorizer.is_allowed(AUDITOR, permission)


def test_nobody_approves_their_own_request(secure: Kernel) -> None:
    _temporary_setup(secure)
    grants = secure.security.grants
    grant_id = grants.request(SECOND_ADMIN, AUDITOR, "versiones:nucleo:version:ejecutar", 10, "x")
    with pytest.raises(AuthorizationError, match="propia solicitud"):
        grants.approve(SECOND_ADMIN, grant_id, secure.security.authorizer.is_allowed)


def test_approver_cannot_approve_a_permission_it_does_not_hold(secure: Kernel) -> None:
    _temporary_setup(secure)
    grants = secure.security.grants
    grant_id = grants.request(ADMIN_USER, AUDITOR, "modulos:nucleo:modulo:escribir", 10, "prueba")
    with pytest.raises(AuthorizationError, match="no puede aprobar un permiso que no posee"):
        grants.approve(APPROVER, grant_id, secure.security.authorizer.is_allowed)


def test_grant_can_be_rejected_and_revoked(secure: Kernel) -> None:
    _temporary_setup(secure)
    grants = secure.security.grants
    can = secure.security.authorizer.is_allowed
    permission = "versiones:nucleo:version:ejecutar"

    rejected = grants.request(ADMIN_USER, AUDITOR, permission, 10, "descartada")
    assert grants.reject(APPROVER, rejected, can).status == "rejected"

    granted = grants.request(ADMIN_USER, AUDITOR, permission, 10, "temporal")
    grants.approve(SECOND_ADMIN, granted, can)
    assert can(AUDITOR, permission)
    assert grants.revoke(ADMIN_USER, granted, can).status == "revoked"
    assert not can(AUDITOR, permission)


@pytest.mark.parametrize(
    ("permission", "minutes"),
    [
        ("versiones:nucleo:version:ejecutar", 0),
        ("versiones:nucleo:version:ejecutar", 241),
        ("*:*:*:leer", 10),
    ],
)
def test_grant_request_rejects_invalid_values(
    secure: Kernel, permission: str, minutes: int
) -> None:
    _temporary_setup(secure)
    with pytest.raises(ValidationError):
        secure.security.grants.request(ADMIN_USER, AUDITOR, permission, minutes, "motivo")


def test_grant_request_for_unknown_account_is_refused(secure: Kernel) -> None:
    _temporary_setup(secure)
    with pytest.raises(ValidationError, match="la cuenta no existe"):
        secure.security.grants.request(
            ADMIN_USER, "fantasma", "versiones:nucleo:version:ejecutar", 10, "x"
        )


# Guardián de operaciones


def test_guard_runs_allowed_operation_and_audits_it(secure: Kernel) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    result = secure.security.guard.run(token, "nucleo:plataforma:estado:leer", lambda: 42)
    assert result == 42
    executed = secure.audit.events_of_type("operation.executed")
    assert executed[-1]["payload"]["permission"] == "nucleo:plataforma:estado:leer"


def test_guard_denies_missing_permission_and_audits_it(secure: Kernel) -> None:
    _bootstrap(secure)
    secure.security.create_account(AUDITOR, PASSWORD, ["auditor"])
    token = secure.security.login(AUDITOR, PASSWORD)
    secure.security.reauthenticate(token, PASSWORD)
    with pytest.raises(AuthorizationError, match="sin permiso"):
        secure.security.guard.run(
            token, "versiones:nucleo:version:ejecutar", lambda: None, confirmed=True
        )
    assert secure.audit.events_of_type("operation.denied")


def test_critical_operation_needs_confirmation_and_recent_reauthentication(
    secure: Kernel, clock: FakeClock
) -> None:
    _bootstrap(secure)
    token = secure.security.login(ADMIN_USER, ADMIN_PASSWORD)
    critical = "modulos:nucleo:modulo:ejecutar"
    with pytest.raises(AuthorizationError, match="confirmación"):
        secure.security.guard.run(token, critical, lambda: "hecho")
    with pytest.raises(AuthorizationError, match="reautentique"):
        secure.security.guard.run(token, critical, lambda: "hecho", confirmed=True)
    secure.security.reauthenticate(token, ADMIN_PASSWORD)
    assert secure.security.guard.run(token, critical, lambda: "hecho", confirmed=True) == "hecho"
    clock.advance(timedelta(minutes=6))
    with pytest.raises(AuthorizationError, match="reautentique"):
        secure.security.guard.run(token, critical, lambda: "hecho", confirmed=True)


def test_guard_rejects_an_unknown_token(secure: Kernel) -> None:
    _bootstrap(secure)
    with pytest.raises(SessionError):
        secure.security.guard.run("ficha-falsa", "nucleo:plataforma:estado:leer", lambda: None)


# Integración


def test_kernel_registers_the_security_service(secure: Kernel) -> None:
    assert SERVICE_SECURITY in secure.services.names()
    assert secure.security.roles.exists("administrador")


def test_expired_session_returns_to_the_login_prompt(secure: Kernel, clock: FakeClock) -> None:
    _bootstrap(secure)
    answers = iter([ADMIN_USER, "2", ADMIN_USER, "0"])
    secrets = iter([ADMIN_PASSWORD, ADMIN_PASSWORD])

    def read(prompt: str) -> str:
        value = next(answers)
        if value == "2":
            clock.advance(timedelta(minutes=16))
        return value

    lines: list[str] = []
    code = run_terminal(
        secure,
        read=read,
        write=lines.append,
        read_secret=lambda prompt: next(secrets),
    )
    assert code == 0
    assert "La sesión ha caducado. Inicie sesión de nuevo." in lines


def test_terminal_creates_a_grant_request_with_no_special_permission(
    secure: Kernel, tmp_path: Path
) -> None:
    _temporary_setup(secure)
    secure.security.create_account("usuario_nuevo", PASSWORD, ["auditor"])
    lines: list[str] = []
    run_terminal(
        secure,
        read=_scripted(
            [AUDITOR, "15", "usuario_nuevo", "versiones:nucleo:version:leer", "30", "prueba", "0"]
        ),
        write=lines.append,
        read_secret=_scripted([PASSWORD]),
    )
    assert any(line.startswith("Solicitud ") for line in lines)
    assert len(secure.security.grants.list_grants()) == 1


# Permisos temporales: aprobar y revocar exigen confirmación y reautenticación reciente


def _sesion_reautenticada(kernel: Kernel, username: str, password: str) -> str:
    token = kernel.security.login(username, password)
    kernel.security.reauthenticate(token, password)
    return token


def _dos_empresas(kernel: Kernel) -> None:
    security = kernel.security
    security.companies.create("acme", "Acme S.A.")
    security.create_account("operador_acme", PASSWORD, ["operador"], "acme")
    security.create_account("admin_acme", PASSWORD, ["administrador"], "acme")
    security.companies.create("globex", "Globex S.A.")
    security.create_account("admin_globex", PASSWORD, ["administrador"], "globex")


def test_approving_needs_confirmation_and_recent_reauthentication(
    secure: Kernel, clock: FakeClock
) -> None:
    _temporary_setup(secure)
    security = secure.security
    permission = "versiones:nucleo:version:ejecutar"
    grant_id = security.grants.request(ADMIN_USER, AUDITOR, permission, 30, "rotación")
    token = security.login(SECOND_ADMIN, PASSWORD)
    with pytest.raises(AuthorizationError, match="confirmación"):
        security.approve_grant(token, grant_id, confirmed=False)
    with pytest.raises(AuthorizationError, match="reautentique"):
        security.approve_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"
    assert not security.authorizer.is_allowed(AUDITOR, permission)
    assert secure.audit.events_of_type("operation.denied")

    security.reauthenticate(token, PASSWORD)
    assert security.approve_grant(token, grant_id, confirmed=True).status == "active"
    assert security.authorizer.is_allowed(AUDITOR, permission)


def test_the_reauthentication_for_approving_expires(secure: Kernel, clock: FakeClock) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "rotación"
    )
    token = _sesion_reautenticada(secure, SECOND_ADMIN, PASSWORD)
    clock.advance(timedelta(minutes=6))
    with pytest.raises(AuthorizationError, match="reautentique"):
        security.approve_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_a_company_administrator_approves_inside_its_company(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "revisión"
    )
    token = _sesion_reautenticada(secure, "admin_acme", PASSWORD)
    assert security.approve_grant(token, grant_id, confirmed=True).status == "active"


def test_a_company_administrator_cannot_approve_another_company(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "revisión"
    )
    token = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.approve_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_nobody_approves_their_own_request_through_the_guard(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        SECOND_ADMIN, AUDITOR, "versiones:nucleo:version:ejecutar", 10, "propia"
    )
    token = _sesion_reautenticada(secure, SECOND_ADMIN, PASSWORD)
    with pytest.raises(AuthorizationError, match="propia solicitud"):
        security.approve_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_the_guard_keeps_the_anti_escalation_rule(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "modulos:nucleo:modulo:escribir", 10, "prueba"
    )
    token = _sesion_reautenticada(secure, APPROVER, PASSWORD)
    with pytest.raises(AuthorizationError, match="no puede aprobar un permiso que no posee"):
        security.approve_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_revoking_needs_confirmation_and_recent_reauthentication(
    secure: Kernel, clock: FakeClock
) -> None:
    _temporary_setup(secure)
    security = secure.security
    permission = "versiones:nucleo:version:ejecutar"
    grant_id = security.grants.request(ADMIN_USER, AUDITOR, permission, 30, "temporal")
    security.grants.approve(SECOND_ADMIN, grant_id, security.authorizer.is_allowed)
    token = security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(AuthorizationError, match="confirmación"):
        security.revoke_grant(token, grant_id, confirmed=False)
    with pytest.raises(AuthorizationError, match="reautentique"):
        security.revoke_grant(token, grant_id, confirmed=True)
    assert security.authorizer.is_allowed(AUDITOR, permission)

    security.reauthenticate(token, ADMIN_PASSWORD)
    assert security.revoke_grant(token, grant_id, confirmed=True).status == "revoked"
    assert not security.authorizer.is_allowed(AUDITOR, permission)


def test_revoking_needs_the_revoke_permission(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    permission = "versiones:nucleo:version:ejecutar"
    grant_id = security.grants.request(ADMIN_USER, AUDITOR, permission, 30, "temporal")
    security.grants.approve(SECOND_ADMIN, grant_id, security.authorizer.is_allowed)
    token = _sesion_reautenticada(secure, AUDITOR, PASSWORD)
    with pytest.raises(AuthorizationError, match="sin permiso"):
        security.revoke_grant(token, grant_id, confirmed=True)
    assert security.authorizer.is_allowed(AUDITOR, permission)


def test_revoking_refuses_a_grant_that_is_not_active(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 10, "pendiente"
    )
    token = _sesion_reautenticada(secure, ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(ValidationError, match="solo se puede revocar"):
        security.revoke_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_revoking_refuses_a_grant_of_another_company(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "revisión"
    )
    security.grants.approve(SECOND_ADMIN, grant_id, security.authorizer.is_allowed)
    token = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.revoke_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "active"


def test_the_terminal_approval_needs_recent_reauthentication(secure: Kernel) -> None:
    """La opción 16 de la terminal pasa por el guardián: sin reautenticar, no aprueba."""
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "terminal"
    )
    lines: list[str] = []
    run_terminal(
        secure,
        read=_scripted([SECOND_ADMIN, "16", "sí", str(grant_id), "a", "0"]),
        write=lines.append,
        read_secret=_scripted([PASSWORD]),
    )
    assert not any(line.startswith("Permiso aprobado") for line in lines)
    assert security.grants.get(grant_id).status == "pending"
    assert any(
        evento["payload"].get("permission") == APPROVE_PERMISSION
        for evento in secure.audit.events_of_type("operation.denied")
    )

    lines.clear()
    run_terminal(
        secure,
        read=_scripted([SECOND_ADMIN, "17", "16", "sí", str(grant_id), "a", "0"]),
        write=lines.append,
        read_secret=_scripted([PASSWORD, PASSWORD]),
    )
    assert any(line.startswith("Permiso aprobado") for line in lines)
    assert security.grants.get(grant_id).status == "active"


# Permisos temporales: un permiso vencido se muestra como vencido y la base no se escribe al leer


def _fila_de_permiso(kernel: Kernel, grant_id: int) -> list[tuple[object, ...]]:
    return [
        tuple(fila)
        for fila in _database(kernel).fetchall(
            "SELECT status, expires_at, updated_at FROM permission_grants WHERE id = ?", (grant_id,)
        )
    ]


def _permiso_aprobado(kernel: Kernel, minutes: int) -> int:
    _temporary_setup(kernel)
    grant_id = kernel.security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", minutes, "temporal"
    )
    kernel.security.grants.approve(SECOND_ADMIN, grant_id, kernel.security.authorizer.is_allowed)
    return grant_id


def test_an_expired_grant_is_shown_as_expired_and_reading_does_not_write(
    secure: Kernel, clock: FakeClock
) -> None:
    grant_id = _permiso_aprobado(secure, 10)
    grants = secure.security.grants
    permission = "versiones:nucleo:version:ejecutar"
    antes = _fila_de_permiso(secure, grant_id)
    clock.advance(timedelta(minutes=10))  # expires == now: ya no es vigente
    assert grants.get(grant_id).status == "expired"
    assert grants.get(grant_id).estado_almacenado == "active"
    vencidos = [g for g in grants.list_grants() if g.grant_id == grant_id]
    assert [g.status for g in vencidos] == ["expired"]
    assert not secure.security.authorizer.is_allowed(AUDITOR, permission)
    assert grants.active_permissions(AUDITOR) == []
    # Leer no cambia ni el estado ni la marca de última modificación.
    assert _fila_de_permiso(secure, grant_id) == antes
    assert _fila_de_permiso(secure, grant_id)[0][0] == "active"


def test_a_grant_still_in_force_is_shown_as_active_until_the_exact_instant(
    secure: Kernel, clock: FakeClock
) -> None:
    grant_id = _permiso_aprobado(secure, 10)
    grants = secure.security.grants
    permission = "versiones:nucleo:version:ejecutar"
    clock.advance(timedelta(minutes=9, seconds=59))
    assert grants.get(grant_id).status == "active"
    assert grants.get(grant_id).estado_almacenado == "active"
    assert secure.security.authorizer.is_allowed(AUDITOR, permission)
    assert grants.active_permissions(AUDITOR) != []
    clock.advance(timedelta(seconds=1))
    assert grants.get(grant_id).status == "expired"


def test_an_expired_grant_cannot_be_revoked_by_the_store_or_the_guard(
    secure: Kernel, clock: FakeClock
) -> None:
    grant_id = _permiso_aprobado(secure, 10)
    security = secure.security
    clock.advance(timedelta(minutes=10))
    with pytest.raises(ValidationError, match="solo se puede revocar"):
        security.grants.revoke(ADMIN_USER, grant_id, security.authorizer.is_allowed)
    token = _sesion_reautenticada(secure, ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(ValidationError, match="solo se puede revocar"):
        security.revoke_grant(token, grant_id, confirmed=True)
    assert _fila_de_permiso(secure, grant_id)[0][0] == "active"


def test_revoke_checks_the_expiry_again_inside_the_write(
    secure: Kernel, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Una lectura anterior al vencimiento no basta: la escritura vuelve a comprobar el plazo."""
    grant_id = _permiso_aprobado(secure, 10)
    security = secure.security
    grants = security.grants
    real_find = grants.find
    clock.advance(timedelta(minutes=10))
    monkeypatch.setattr(
        grants, "find", lambda identifier: replace(real_find(identifier), status="active")
    )
    with pytest.raises(ValidationError, match="cambió de estado"):
        grants.revoke(ADMIN_USER, grant_id, security.authorizer.is_allowed)
    monkeypatch.undo()
    assert _fila_de_permiso(secure, grant_id)[0][0] == "active"
    assert not secure.audit.events_of_type("grant.revoked")


# Rechazo de permisos temporales: retirar la propia solicitud o rechazar la de otra cuenta por el guardián


def test_rejecting_another_accounts_request_needs_confirmation_and_recent_reauthentication(
    secure: Kernel,
) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "rechazo"
    )
    token = security.login(SECOND_ADMIN, PASSWORD)
    with pytest.raises(AuthorizationError, match="confirmación"):
        security.reject_grant(token, grant_id, confirmed=False)
    with pytest.raises(AuthorizationError, match="reautentique"):
        security.reject_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"
    assert secure.audit.events_of_type("operation.denied")

    security.reauthenticate(token, PASSWORD)
    assert security.reject_grant(token, grant_id, confirmed=True).status == "rejected"


def test_withdrawing_your_own_request_needs_no_approval_permission_or_reauthentication(
    secure: Kernel,
) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        AUDITOR, AUDITOR, "versiones:nucleo:version:leer", 10, "retirar"
    )
    # Sin permiso de aprobación y sin reautenticar: retirar la propia solicitud no concede nada.
    token = security.login(AUDITOR, PASSWORD)
    assert security.reject_grant(token, grant_id, confirmed=False).status == "rejected"
    retiradas = secure.audit.events_of_type("grant.rejected")
    assert [evento["actor"] for evento in retiradas] == [AUDITOR]


def test_an_approver_withdrawing_their_own_request_is_not_an_approval(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        SECOND_ADMIN, AUDITOR, "versiones:nucleo:version:leer", 10, "propia"
    )
    token = security.login(SECOND_ADMIN, PASSWORD)
    assert security.reject_grant(token, grant_id, confirmed=False).status == "rejected"


def test_a_user_without_the_approval_permission_cannot_reject_another_request(
    secure: Kernel,
) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "rechazo"
    )
    token = _sesion_reautenticada(secure, AUDITOR, PASSWORD)
    with pytest.raises(AuthorizationError, match="sin permiso"):
        security.reject_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_a_company_administrator_rejects_inside_its_company(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "revisión"
    )
    token = _sesion_reautenticada(secure, "admin_acme", PASSWORD)
    assert security.reject_grant(token, grant_id, confirmed=True).status == "rejected"


def test_a_company_administrator_cannot_reject_a_request_of_another_company(
    secure: Kernel,
) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "revisión"
    )
    token = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.reject_grant(token, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "pending"


def test_rejecting_refuses_requests_that_are_not_pending(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    aprobada = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "ya aprobada"
    )
    security.grants.approve(SECOND_ADMIN, aprobada, security.authorizer.is_allowed)
    token = _sesion_reautenticada(secure, ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(ValidationError, match="ya no está pendiente"):
        security.reject_grant(token, aprobada, confirmed=True)
    assert security.grants.get(aprobada).status == "active"

    rechazada = security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:leer", 10, "dos veces"
    )
    security.reject_grant(token, rechazada, confirmed=True)
    with pytest.raises(ValidationError, match="ya no está pendiente"):
        security.reject_grant(token, rechazada, confirmed=True)


def test_rejecting_needs_a_valid_session(secure: Kernel) -> None:
    _temporary_setup(secure)
    grant_id = secure.security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:leer", 10, "sin sesión"
    )
    with pytest.raises(SessionError):
        secure.security.reject_grant("token-que-no-existe", grant_id, confirmed=True)
    assert secure.security.grants.get(grant_id).status == "pending"


def test_the_terminal_rejects_through_the_guard(secure: Kernel) -> None:
    _temporary_setup(secure)
    grant_id = secure.security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "terminal"
    )
    lines: list[str] = []
    run_terminal(
        secure,
        read=_scripted([SECOND_ADMIN, "17", "16", "sí", str(grant_id), "r", "0"]),
        write=lines.append,
        read_secret=_scripted([PASSWORD, PASSWORD]),
    )
    assert "Solicitud rechazada" in lines
    assert secure.security.grants.get(grant_id).status == "rejected"


def test_the_terminal_stops_when_the_operator_does_not_confirm(secure: Kernel) -> None:
    _temporary_setup(secure)
    grant_id = secure.security.grants.request(
        ADMIN_USER, AUDITOR, "versiones:nucleo:version:ejecutar", 30, "sin confirmar"
    )
    lines: list[str] = []
    run_terminal(
        secure,
        read=_scripted([SECOND_ADMIN, "16", "no", "0"]),
        write=lines.append,
        read_secret=_scripted([PASSWORD]),
    )
    assert "Operación cancelada" in lines
    assert secure.security.grants.get(grant_id).status == "pending"


def test_grant_decisions_go_through_the_service_only() -> None:
    """Ruta alternativa: nadie fuera del servicio debe aprobar, rechazar ni revocar permisos."""
    raiz = Path(__file__).resolve().parents[1] / "src" / "natxajo_auditor"
    decision = re.compile(r"\.grants\.(approve|reject|revoke)\(")
    fuera_del_servicio: list[str] = []
    for archivo in sorted(raiz.rglob("*.py")):
        relativo = archivo.relative_to(raiz).as_posix()
        if relativo in {"security/service.py", "security/grants.py"}:
            continue
        for numero, linea in enumerate(archivo.read_text(encoding="utf-8").splitlines(), 1):
            if decision.search(linea):
                fuera_del_servicio.append(f"{relativo}:{numero}")
    assert fuera_del_servicio == []


# Retirada de la propia solicitud: transición atómica, auditoría mínima y sesión del solicitante


def test_withdrawing_is_atomic_when_the_request_changed_after_it_was_read(
    secure: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        AUDITOR, AUDITOR, "versiones:nucleo:version:leer", 10, "doble retirada"
    )
    antes = security.grants.get(grant_id)
    token = security.login(AUDITOR, PASSWORD)
    assert security.reject_grant(token, grant_id, confirmed=False).status == "rejected"
    # Lectura obsoleta: la solicitud aparece pendiente aunque ya está retirada.
    monkeypatch.setattr(security.grants, "find", lambda _id: antes)
    with pytest.raises(ValidationError, match="cambió de estado"):
        security.reject_grant(token, grant_id, confirmed=False)
    monkeypatch.undo()
    assert security.grants.get(grant_id).status == "rejected"
    assert len(secure.audit.events_of_type("grant.rejected")) == 1


def test_the_withdrawal_audit_holds_only_the_grant_and_the_actor(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    motivo = "motivo-de-retirada-no-auditable"
    grant_id = security.grants.request(
        AUDITOR, AUDITOR, "versiones:nucleo:version:leer", 10, motivo
    )
    token = security.login(AUDITOR, PASSWORD)
    security.reject_grant(token, grant_id, confirmed=False)
    [evento] = secure.audit.events_of_type("grant.rejected")
    assert evento["payload"] == {"grant": grant_id, "actor": AUDITOR}
    assert evento["actor"] == AUDITOR
    assert motivo not in repr(evento)
    assert PASSWORD not in repr(evento)


def test_a_withdrawn_request_cannot_be_approved_afterwards(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        AUDITOR, AUDITOR, "versiones:nucleo:version:leer", 10, "retirada"
    )
    token = security.login(AUDITOR, PASSWORD)
    security.reject_grant(token, grant_id, confirmed=False)
    aprobador = _sesion_reautenticada(secure, SECOND_ADMIN, PASSWORD)
    with pytest.raises(ValidationError, match="ya no está pendiente"):
        security.approve_grant(aprobador, grant_id, confirmed=True)
    assert security.grants.get(grant_id).status == "rejected"
    assert secure.audit.events_of_type("grant.approved") == []


def test_withdrawing_needs_the_requesters_session_to_be_open(secure: Kernel) -> None:
    _temporary_setup(secure)
    security = secure.security
    grant_id = security.grants.request(
        AUDITOR, AUDITOR, "versiones:nucleo:version:leer", 10, "sesión cerrada"
    )
    token = security.login(AUDITOR, PASSWORD)
    security.logout(token)
    with pytest.raises(SessionError):
        security.reject_grant(token, grant_id, confirmed=False)
    assert security.grants.get(grant_id).status == "pending"


# Decisiones sobre solicitudes: una inexistente y una de otra empresa responden igual


def _error_de(
    security: SecurityService, operacion: str, token: str, grant_id: int, *, confirmed: bool = True
) -> tuple[type[Exception], str]:
    decisiones = {
        "approve": security.approve_grant,
        "reject": security.reject_grant,
        "revoke": security.revoke_grant,
    }
    with pytest.raises(NatxajoError) as error:
        decisiones[operacion](token, grant_id, confirmed=confirmed)
    return type(error.value), str(error.value)


def _solicitud_de_otra_empresa(security: SecurityService, *, activa: bool) -> int:
    grant_id = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "de acme"
    )
    if activa:
        security.grants.approve(SECOND_ADMIN, grant_id, security.authorizer.is_allowed)
    return grant_id


@pytest.mark.parametrize("operacion", ["approve", "reject", "revoke"])
@pytest.mark.parametrize("activa", [False, True])
def test_an_unknown_request_and_another_companys_request_give_the_same_error(
    secure: Kernel, operacion: str, activa: bool
) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    ajena = _solicitud_de_otra_empresa(security, activa=activa)
    token = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    inexistente = _error_de(security, operacion, token, 999_999)
    otra_empresa = _error_de(security, operacion, token, ajena)
    assert inexistente == otra_empresa == (AuthorizationError, GRANT_NOT_AVAILABLE)


@pytest.mark.parametrize("operacion", ["approve", "reject", "revoke"])
def test_without_authority_an_unknown_and_another_companys_request_look_the_same(
    secure: Kernel, operacion: str
) -> None:
    """Sin permiso, sin confirmación o sin reautenticación, la respuesta depende de la autoridad.

    Así el error no cambia según exista la solicitud o sea de otra empresa.
    """
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    ajena = _solicitud_de_otra_empresa(security, activa=False)
    sin_reautenticar = security.login("admin_globex", PASSWORD)
    sin_permiso = security.login(AUDITOR, PASSWORD)
    reautenticada = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    casos = [
        (sin_permiso, True),
        (sin_reautenticar, True),
        (reautenticada, False),
    ]
    for token, confirmed in casos:
        inexistente = _error_de(security, operacion, token, 999_999, confirmed=confirmed)
        otra_empresa = _error_de(security, operacion, token, ajena, confirmed=confirmed)
        assert inexistente == otra_empresa
        assert inexistente[1] != GRANT_NOT_AVAILABLE


def test_the_audit_keeps_the_real_reason_of_each_refusal(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    ajena = _solicitud_de_otra_empresa(security, activa=False)
    token = _sesion_reautenticada(secure, "admin_globex", PASSWORD)
    _error_de(security, "approve", token, 999_999)
    _error_de(security, "approve", token, ajena)
    denegaciones = secure.audit.events_of_type("operation.denied")
    assert [evento["payload"]["reason"] for evento in denegaciones[-2:]] == [
        "solicitud de permiso no existe: 999999",
        SCOPE_DENIED,
    ]
    assert denegaciones[-1]["payload"]["empresa_destino"] == "acme"
    assert "empresa_destino" not in denegaciones[-2]["payload"]


def test_the_grant_store_refuses_out_of_scope_decisions_without_revealing_state(
    secure: Kernel,
) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    activa = _solicitud_de_otra_empresa(security, activa=True)
    pendiente = _solicitud_de_otra_empresa(security, activa=False)
    can = security.authorizer.is_allowed
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.grants.approve("admin_globex", activa, can)
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.grants.reject("admin_globex", activa, can)
    with pytest.raises(AuthorizationError, match=GRANT_NOT_AVAILABLE):
        security.grants.revoke("admin_globex", pendiente, can)
    assert security.grants.get(activa).status == "active"
    assert security.grants.get(pendiente).status == "pending"


def test_a_company_administrator_still_decides_inside_its_company(secure: Kernel) -> None:
    _temporary_setup(secure)
    _dos_empresas(secure)
    security = secure.security
    interna = security.grants.request(
        ADMIN_USER, "operador_acme", "versiones:nucleo:version:leer", 10, "interna"
    )
    token = _sesion_reautenticada(secure, "admin_acme", PASSWORD)
    assert security.reject_grant(token, interna, confirmed=True).status == "rejected"
    # Dentro de su empresa, una solicitud ya resuelta sí responde con su motivo real.
    with pytest.raises(ValidationError, match="ya no está pendiente"):
        security.reject_grant(token, interna, confirmed=True)
