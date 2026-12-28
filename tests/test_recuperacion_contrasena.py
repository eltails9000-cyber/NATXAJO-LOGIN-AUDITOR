"""Recuperación de contraseña: solicitud pública, autorización administrativa y cambio con código.

Cubre el núcleo (RecoveryStore) y el guardián (SecurityService). Cada prueba usa una plataforma propia
en un directorio temporal: nunca toca storage/natxajo.db.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError, ValidationError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, Kernel
from natxajo_auditor.security.passwords import verify_password
from natxajo_auditor.security.recuperacion import (
    GENERIC_FAILURE,
    MAX_CODE_ATTEMPTS,
    MAX_REQUESTS_PER_DAY,
    PENDING_TTL,
    RECOVERY_NOT_AVAILABLE,
    SELF_APPROVAL,
    RecoveryRequest,
)
from natxajo_auditor.storage.database import Database
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

OPERADOR = "operador_acme"
PASS_OPERADOR = "contraseña-operador-prueba-1"
GESTOR = "gestor_acme"
PASS_GESTOR = "contraseña-gestor-prueba-1"
LECTOR = "lector_acme"
PASS_LECTOR = "contraseña-lector-prueba-1"
ADMIN_DOS = "admin_dos"
PASS_ADMIN_DOS = "contraseña-admin-dos-1"
NUEVA = "nueva-contraseña-prueba-9"
GESTION = "seguridad:nucleo:cuenta:administrar"
LECTURA = "seguridad:nucleo:cuenta:leer"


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
def mundo(context: RuntimeContext, clock: FakeClock) -> Iterator[Kernel]:
    """Plataforma con administrador, un segundo administrador, una empresa y tres cuentas de empresa:
    operador (sin gestión), gestor (administra cuentas de su empresa) y lector (solo lee)."""
    kernel = Kernel(context, password_iterations=1_000, clock=clock)
    kernel.start()
    install_administrator(kernel)
    security = kernel.security
    security.roles.ensure_builtins()
    security.create_account(ADMIN_DOS, PASS_ADMIN_DOS, ["administrador"])
    security.companies.create("acme", "Acme S.A.")
    security.create_account(OPERADOR, PASS_OPERADOR, ["operador"], company_id="acme")
    permisos_del_admin = frozenset(security.authorizer.effective(ADMIN_USER))
    security.roles.create_custom("gestor_cuentas", [GESTION, LECTURA], [], actor=permisos_del_admin)
    security.roles.create_custom("lector_cuentas", [LECTURA], [], actor=permisos_del_admin)
    security.create_account(GESTOR, PASS_GESTOR, ["gestor_cuentas"], company_id="acme")
    security.create_account(LECTOR, PASS_LECTOR, ["lector_cuentas"], company_id="acme")
    yield kernel
    kernel.stop()


def _database(kernel: Kernel) -> Database:
    return cast(Database, kernel.services.get(SERVICE_DATABASE))


def _admin_token(kernel: Kernel, usuario: str = ADMIN_USER, clave: str = ADMIN_PASSWORD) -> str:
    """Sesión reautenticada: las operaciones críticas la exigen."""
    token = kernel.security.login(usuario, clave)
    kernel.security.reauthenticate(token, clave)
    return token


def _solicitud_abierta(kernel: Kernel) -> RecoveryRequest:
    abiertas = kernel.security.recovery.pendientes(None)
    assert len(abiertas) == 1
    return abiertas[0]


def _aprobar(kernel: Kernel, token: str, solicitud: str, minutos: int = 15) -> str:
    emitido = kernel.security.approve_recovery(token, solicitud, minutos=minutos, confirmed=True)
    return emitido.codigo


def _todo_el_texto(kernel: Kernel) -> str:
    """Contenido de las tablas que podrían guardar secretos: solicitudes, cuentas, sesiones, auditoría."""
    database = _database(kernel)
    filas: list[object] = []
    for tabla in (
        "account_recovery_requests",
        "accounts",
        "sessions",
        "audit_events",
        "event_outbox",
        "event_deliveries",
    ):
        filas.extend(database.fetchall(f"SELECT * FROM {tabla}"))
    return json.dumps(filas, default=str)


def _eventos(kernel: Kernel, tipo: str) -> list[dict[str, object]]:
    return cast(list[dict[str, object]], kernel.audit.events_of_type(tipo))


# --- solicitud pública ------------------------------------------------------------------------------


def test_una_solicitud_valida_queda_pendiente_sin_revelar_nada(mundo: Kernel) -> None:
    resultado = mundo.security.request_recovery(OPERADOR)
    assert resultado is None
    solicitud = _solicitud_abierta(mundo)
    assert solicitud.username == OPERADOR
    assert solicitud.status == "pendiente"
    assert solicitud.approved_by is None
    assert len(_eventos(mundo, "recovery.requested")) == 1


def test_una_cuenta_inexistente_responde_igual_y_no_crea_solicitud(mundo: Kernel) -> None:
    assert mundo.security.request_recovery("no_existe_nadie") is None
    assert mundo.security.recovery.pendientes(None) == []
    ignoradas = _eventos(mundo, "recovery.request_ignored")
    assert ignoradas and ignoradas[-1]["payload"] == {"motivo": "cuenta_no_elegible"}


def test_una_cuenta_deshabilitada_no_puede_solicitar_recuperacion(mundo: Kernel) -> None:
    mundo.security.disable_account(OPERADOR)
    mundo.security.request_recovery(OPERADOR)
    assert mundo.security.recovery.pendientes(None) == []


def test_solo_hay_una_solicitud_abierta_por_cuenta(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    mundo.security.request_recovery(OPERADOR)
    assert len(mundo.security.recovery.pendientes(None)) == 1
    motivos = [e["payload"] for e in _eventos(mundo, "recovery.request_ignored")]
    assert {"username": OPERADOR, "motivo": "solicitud_abierta"} in motivos


def test_el_limite_diario_de_solicitudes_se_aplica(mundo: Kernel) -> None:
    token = _admin_token(mundo)
    for _ in range(MAX_REQUESTS_PER_DAY):
        mundo.security.request_recovery(OPERADOR)
        mundo.security.reject_recovery(token, _solicitud_abierta(mundo).id, confirmed=True)
    mundo.security.request_recovery(OPERADOR)
    assert mundo.security.recovery.pendientes(None) == []
    motivos = [e["payload"] for e in _eventos(mundo, "recovery.request_ignored")]
    assert {"username": OPERADOR, "motivo": "limite_diario"} in motivos


def test_solicitudes_simultaneas_dejan_una_sola_abierta(mundo: Kernel) -> None:
    barrera = threading.Barrier(6)
    errores: list[BaseException] = []

    def pedir() -> None:
        barrera.wait()
        try:
            mundo.security.request_recovery(OPERADOR)
        except BaseException as exc:  # noqa: BLE001 - la prueba quiere ver cualquier fallo
            errores.append(exc)

    hilos = [threading.Thread(target=pedir) for _ in range(6)]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join()
    assert errores == []
    assert len(mundo.security.recovery.pendientes(None)) == 1


# --- flujo completo -----------------------------------------------------------------------------------


def test_una_recuperacion_valida_cambia_la_contrasena_y_cierra_las_sesiones(mundo: Kernel) -> None:
    sesion_previa = mundo.security.login(OPERADOR, PASS_OPERADOR)
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)

    mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)

    with pytest.raises(AuthorizationError):
        mundo.security.login(OPERADOR, PASS_OPERADOR)
    assert mundo.security.login(OPERADOR, NUEVA)
    with pytest.raises(SessionError):
        mundo.security.sessions.validate(sesion_previa)
    cerrada = mundo.security.recovery.find(solicitud.id)
    assert cerrada is not None
    assert cerrada.status == "usada"
    assert cerrada.closed_at is not None


def test_el_codigo_solo_se_guarda_como_hash(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    fila = _database(mundo).fetchall(
        "SELECT code_hash FROM account_recovery_requests WHERE id = ?", (solicitud.id,)
    )
    guardado = str(fila[0][0])
    assert guardado != codigo
    assert verify_password(codigo, guardado)
    assert codigo not in _todo_el_texto(mundo)


def test_la_auditoria_no_contiene_codigos_ni_contrasenas(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    texto = _todo_el_texto(mundo)
    for secreto in (codigo, NUEVA, PASS_OPERADOR, ADMIN_PASSWORD):
        assert secreto not in texto
    assert _eventos(mundo, "recovery.completed")


def test_la_recuperacion_no_altera_las_demas_cuentas_ni_sus_roles(mundo: Kernel) -> None:
    database = _database(mundo)

    def fotografia() -> list[tuple[object, ...]]:
        return database.fetchall(
            "SELECT username, company_id, status, password_hash FROM accounts "
            "WHERE username <> ? ORDER BY username",
            (OPERADOR,),
        )

    roles_antes = database.fetchall("SELECT * FROM account_roles ORDER BY 1, 2")
    antes = fotografia()
    mundo.security.request_recovery(OPERADOR)
    codigo = _aprobar(mundo, _admin_token(mundo), _solicitud_abierta(mundo).id)
    mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert fotografia() == antes
    assert database.fetchall("SELECT * FROM account_roles ORDER BY 1, 2") == roles_antes


# --- código incorrecto, caducado y reutilizado --------------------------------------------------------


def test_un_codigo_caducado_no_sirve_y_la_solicitud_se_cierra(
    mundo: Kernel, clock: FakeClock
) -> None:
    mundo.security.request_recovery(OPERADOR)
    codigo = _aprobar(mundo, _admin_token(mundo), _solicitud_abierta(mundo).id, minutos=5)
    clock.advance(timedelta(minutes=6))
    with pytest.raises(AuthorizationError) as caducado:
        mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert str(caducado.value) == GENERIC_FAILURE
    assert mundo.security.login(OPERADOR, PASS_OPERADOR)
    assert _eventos(mundo, "recovery.expired")


def test_un_codigo_incorrecto_no_cambia_la_contrasena(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    _aprobar(mundo, _admin_token(mundo), _solicitud_abierta(mundo).id)
    with pytest.raises(AuthorizationError) as fallo:
        mundo.security.complete_recovery(OPERADOR, "codigo-que-no-es", NUEVA)
    assert str(fallo.value) == GENERIC_FAILURE
    assert mundo.security.login(OPERADOR, PASS_OPERADOR)


def test_demasiados_intentos_bloquean_la_solicitud_aunque_el_codigo_sea_bueno(
    mundo: Kernel,
) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    for _ in range(MAX_CODE_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            mundo.security.complete_recovery(OPERADOR, "intento-erroneo", NUEVA)
    bloqueada = mundo.security.recovery.find(solicitud.id)
    assert bloqueada is not None
    assert bloqueada.status == "bloqueada"
    with pytest.raises(AuthorizationError):
        mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert mundo.security.login(OPERADOR, PASS_OPERADOR)
    assert _eventos(mundo, "recovery.blocked")


def test_un_codigo_usado_no_puede_reutilizarse(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    codigo = _aprobar(mundo, _admin_token(mundo), _solicitud_abierta(mundo).id)
    mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    with pytest.raises(AuthorizationError) as reutilizado:
        mundo.security.complete_recovery(OPERADOR, codigo, "otra-contraseña-prueba-2")
    assert str(reutilizado.value) == GENERIC_FAILURE
    assert mundo.security.login(OPERADOR, NUEVA)


def test_dos_completados_simultaneos_con_el_mismo_codigo_solo_uno_gana(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    codigo = _aprobar(mundo, _admin_token(mundo), _solicitud_abierta(mundo).id)
    barrera = threading.Barrier(2)
    resultados: list[str] = []

    def completar(nueva: str) -> None:
        barrera.wait()
        try:
            mundo.security.complete_recovery(OPERADOR, codigo, nueva)
            resultados.append("ok")
        except AuthorizationError:
            resultados.append("rechazado")

    hilos = [
        threading.Thread(target=completar, args=(NUEVA,)),
        threading.Thread(target=completar, args=("otra-contraseña-prueba-3",)),
    ]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join()
    assert sorted(resultados) == ["ok", "rechazado"]


def test_los_fallos_no_revelan_si_la_cuenta_o_la_solicitud_existen(mundo: Kernel) -> None:
    mensajes: set[str] = set()
    for usuario in ("no_existe_nadie", OPERADOR):
        with pytest.raises(AuthorizationError) as fallo:
            mundo.security.complete_recovery(usuario, "codigo-cualquiera", NUEVA)
        mensajes.add(str(fallo.value))
    assert mensajes == {GENERIC_FAILURE}


def test_una_contrasena_que_no_cumple_la_politica_revierte_todo(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    with pytest.raises(ValidationError):
        mundo.security.complete_recovery(OPERADOR, codigo, "corta")
    tras_fallo = mundo.security.recovery.find(solicitud.id)
    assert tras_fallo is not None
    assert tras_fallo.status == "aprobada"
    assert mundo.security.login(OPERADOR, PASS_OPERADOR)
    mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert mundo.security.login(OPERADOR, NUEVA)


def test_una_cuenta_deshabilitada_no_recupera_y_el_codigo_queda_vigente(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    mundo.security.disable_account(OPERADOR)
    with pytest.raises(AuthorizationError) as fallo:
        mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert str(fallo.value) == GENERIC_FAILURE
    assert mundo.security.recovery.find(solicitud.id).status == "aprobada"  # type: ignore[union-attr]


def test_una_solicitud_pendiente_caduca_a_las_24_horas(mundo: Kernel, clock: FakeClock) -> None:
    mundo.security.request_recovery(OPERADOR)
    antigua = _solicitud_abierta(mundo)
    clock.advance(PENDING_TTL + timedelta(minutes=1))
    assert mundo.security.recovery.pendientes(None) == []
    with pytest.raises(ValidationError):
        mundo.security.approve_recovery(_admin_token(mundo), antigua.id, minutos=15, confirmed=True)
    mundo.security.request_recovery(OPERADOR)
    assert mundo.security.recovery.find(antigua.id).status == "caducada"  # type: ignore[union-attr]
    assert len(mundo.security.recovery.pendientes(None)) == 1


def test_la_caducidad_del_codigo_esta_acotada(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    token = _admin_token(mundo)
    for minutos in (4, 61):
        with pytest.raises(ValidationError):
            mundo.security.approve_recovery(token, solicitud.id, minutos=minutos, confirmed=True)
    assert mundo.security.recovery.find(solicitud.id).status == "pendiente"  # type: ignore[union-attr]


# --- autorización ---------------------------------------------------------------------------------------


def test_un_usuario_sin_gestion_no_puede_aprobar_aunque_pueda_leer(mundo: Kernel) -> None:
    # El rol operador lee las cuentas de su empresa, así que también ve sus solicitudes abiertas (sin
    # códigos ni secretos). Lo que no puede es decidir.
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    token = mundo.security.login(OPERADOR, PASS_OPERADOR)
    mundo.security.reauthenticate(token, PASS_OPERADOR)
    with pytest.raises(AuthorizationError):
        mundo.security.approve_recovery(token, solicitud.id, minutos=15, confirmed=True)
    with pytest.raises(AuthorizationError):
        mundo.security.reject_recovery(token, solicitud.id, confirmed=True)
    assert mundo.security.list_recoveries(token, company_id="acme")
    assert mundo.security.recovery.find(solicitud.id).status == "pendiente"  # type: ignore[union-attr]


def test_un_administrador_sin_permiso_de_cuentas_no_puede_aprobar(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    token = mundo.security.login(LECTOR, PASS_LECTOR)
    mundo.security.reauthenticate(token, PASS_LECTOR)
    with pytest.raises(AuthorizationError):
        mundo.security.approve_recovery(token, solicitud.id, minutos=15, confirmed=True)
    assert mundo.security.list_recoveries(token, company_id="acme")


def test_la_aprobacion_exige_confirmacion(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    with pytest.raises(AuthorizationError):
        mundo.security.approve_recovery(
            _admin_token(mundo), solicitud.id, minutos=15, confirmed=False
        )
    assert mundo.security.recovery.find(solicitud.id).status == "pendiente"  # type: ignore[union-attr]


def test_nadie_puede_aprobar_la_recuperacion_de_su_propia_cuenta(mundo: Kernel) -> None:
    mundo.security.request_recovery(ADMIN_USER)
    solicitud = _solicitud_abierta(mundo)
    with pytest.raises(AuthorizationError) as propia:
        mundo.security.approve_recovery(
            _admin_token(mundo), solicitud.id, minutos=15, confirmed=True
        )
    assert str(propia.value) == SELF_APPROVAL
    codigo = _aprobar(mundo, _admin_token(mundo, ADMIN_DOS, PASS_ADMIN_DOS), solicitud.id)
    mundo.security.complete_recovery(ADMIN_USER, codigo, NUEVA)
    assert mundo.security.login(ADMIN_USER, NUEVA)


def test_un_gestor_solo_decide_sobre_su_empresa_y_la_ajena_responde_igual(mundo: Kernel) -> None:
    mundo.security.request_recovery(ADMIN_USER)
    ajena = _solicitud_abierta(mundo)
    token = mundo.security.login(GESTOR, PASS_GESTOR)
    mundo.security.reauthenticate(token, PASS_GESTOR)
    with pytest.raises(AuthorizationError) as fuera:
        mundo.security.approve_recovery(token, ajena.id, minutos=15, confirmed=True)
    assert str(fuera.value) == RECOVERY_NOT_AVAILABLE
    mundo.security.reject_recovery(_admin_token(mundo), ajena.id, confirmed=True)

    mundo.security.request_recovery(OPERADOR)
    propia = _solicitud_abierta(mundo)
    emitido = mundo.security.approve_recovery(token, propia.id, minutos=15, confirmed=True)
    assert emitido.username == OPERADOR


def test_una_solicitud_inexistente_responde_como_una_ajena(mundo: Kernel) -> None:
    token = _admin_token(mundo)
    with pytest.raises(AuthorizationError) as inexistente:
        mundo.security.approve_recovery(
            token, "00000000-0000-4000-8000-000000000000", minutos=15, confirmed=True
        )
    assert str(inexistente.value) == RECOVERY_NOT_AVAILABLE


def test_rechazar_cierra_la_solicitud_y_su_codigo_deja_de_valer(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    token = _admin_token(mundo)
    codigo = _aprobar(mundo, token, solicitud.id)
    mundo.security.reject_recovery(token, solicitud.id, confirmed=True)
    with pytest.raises(AuthorizationError):
        mundo.security.complete_recovery(OPERADOR, codigo, NUEVA)
    assert mundo.security.recovery.find(solicitud.id).status == "rechazada"  # type: ignore[union-attr]
    assert mundo.security.login(OPERADOR, PASS_OPERADOR)


def test_la_lista_de_solicitudes_respeta_la_empresa(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    mundo.security.request_recovery(ADMIN_USER)
    token = _admin_token(mundo)
    assert len(mundo.security.list_recoveries(token, company_id=None)) == 2
    token_gestor = mundo.security.login(GESTOR, PASS_GESTOR)
    visibles = mundo.security.list_recoveries(token_gestor, company_id="acme")
    assert [r.username for r in visibles] == [OPERADOR]


def test_las_vistas_de_solicitud_no_contienen_secretos(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    codigo = _aprobar(mundo, _admin_token(mundo), solicitud.id)
    vista = repr(mundo.security.recovery.find(solicitud.id))
    assert codigo not in vista
    assert "hash" not in vista.lower()


# --- integridad y SQL -----------------------------------------------------------------------------------


def test_la_base_rechaza_aprobar_la_propia_cuenta_aunque_se_escriba_a_mano(mundo: Kernel) -> None:
    mundo.security.request_recovery(ADMIN_USER)
    solicitud = _solicitud_abierta(mundo)
    conexion = _database(mundo).connection
    with pytest.raises(sqlite3.IntegrityError):
        conexion.execute(
            "UPDATE account_recovery_requests SET status = 'aprobada', approved_by = username, "
            "approved_at = '2026-01-01T09:00:00+00:00', code_hash = 'x', "
            "code_expires_at = '2026-01-01T10:00:00+00:00' WHERE id = ?",
            (solicitud.id,),
        )


def test_una_solicitud_cerrada_no_se_modifica_ni_se_borra(mundo: Kernel) -> None:
    mundo.security.request_recovery(OPERADOR)
    solicitud = _solicitud_abierta(mundo)
    mundo.security.reject_recovery(_admin_token(mundo), solicitud.id, confirmed=True)
    conexion = _database(mundo).connection
    with pytest.raises(sqlite3.IntegrityError):
        conexion.execute(
            "UPDATE account_recovery_requests SET status = 'pendiente', closed_at = NULL WHERE id = ?",
            (solicitud.id,),
        )
    with pytest.raises(sqlite3.IntegrityError):
        conexion.execute("DELETE FROM account_recovery_requests WHERE id = ?", (solicitud.id,))
