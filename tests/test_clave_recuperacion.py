"""Clave de recuperación del administrador único: éxito, abuso, caducidad, repetición y conservación de datos.

Cada prueba usa una plataforma propia en un directorio temporal: nunca toca storage/natxajo.db.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from natxajo_auditor.core.clave_recuperacion import (
    ALFABETO,
    CLAVE_EN_TEXTO,
    generar_clave,
    normalizar_clave,
    parece_clave,
)
from natxajo_auditor.core.exceptions import (
    AuthorizationError,
    SessionError,
    StorageError,
    ValidationError,
)
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, Kernel
from natxajo_auditor.security.clave_recuperacion import (
    DEFAULT_DAYS,
    KEY_REFUSED,
    LOCKOUT,
    MAX_ATTEMPTS,
    MAX_DAYS,
    MIN_DAYS,
    IssuedKey,
)
from natxajo_auditor.security.passwords import verify_password
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations, rollback_migrations
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui

NUEVA = "nueva-contraseña-del-administrador-9"
OTRO = "admin_dos"
PASS_OTRO = "contraseña-admin-dos-1"
OPERADOR = "operador_acme"
PASS_OPERADOR = "contraseña-operador-prueba-1"


class RelojFalso:
    def __init__(self) -> None:
        self.ahora = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.ahora

    def avanzar(self, tiempo: timedelta) -> None:
        self.ahora += tiempo


@pytest.fixture
def reloj() -> RelojFalso:
    return RelojFalso()


@pytest.fixture
def unico(context: RuntimeContext, reloj: RelojFalso) -> Iterator[Kernel]:
    """Plataforma con un único administrador, una empresa y un operador."""
    kernel = Kernel(context, password_iterations=1_000, clock=reloj)
    kernel.start()
    install_administrator(kernel)
    kernel.security.companies.create("acme", "Acme S.A.")
    kernel.security.create_account(OPERADOR, PASS_OPERADOR, ["operador"], company_id="acme")
    yield kernel
    kernel.stop()


def _base(kernel: Kernel) -> Database:
    return cast(Database, kernel.services.get(SERVICE_DATABASE))


def _sesion(kernel: Kernel, usuario: str = ADMIN_USER, clave: str = ADMIN_PASSWORD) -> str:
    token = kernel.security.login(usuario, clave)
    kernel.security.reauthenticate(token, clave)
    return token


def _generar(kernel: Kernel, usuario: str = ADMIN_USER, clave: str = ADMIN_PASSWORD) -> IssuedKey:
    token = _sesion(kernel, usuario, clave)
    emitida = kernel.security.generate_recovery_key(token, dias=DEFAULT_DAYS, confirmed=True)
    kernel.security.logout(token)
    return emitida


def _eventos(kernel: Kernel, tipo: str) -> list[dict[str, Any]]:
    return [evento["payload"] for evento in kernel.audit.events_of_type(tipo)]


def _filas(kernel: Kernel, tabla: str) -> list[tuple[Any, ...]]:
    return _base(kernel).fetchall(f"SELECT * FROM {tabla} ORDER BY 1, 2")


def _rechazada(kernel: Kernel, usuario: str, clave: str, nueva: str = NUEVA) -> None:
    with pytest.raises(AuthorizationError) as caso:
        kernel.security.recover_with_key(usuario, clave, nueva)
    assert str(caso.value) == KEY_REFUSED


# --- formato ----------------------------------------------------------------------------------------


def test_la_clave_tiene_160_bits_y_no_se_repite() -> None:
    claves = {generar_clave() for _ in range(200)}
    assert len(claves) == 200
    for clave in claves:
        assert CLAVE_EN_TEXTO.fullmatch(clave)
        assert len(normalizar_clave(clave)) == 3 + 32 + 4


def test_copiarla_a_mano_admite_minusculas_espacios_y_letras_confundidas() -> None:
    clave = next(c for c in iter(generar_clave, "") if "0" in c and "1" in c)
    escrita = clave.lower().replace("-", " ").replace("0", "o").replace("1", "l")
    assert normalizar_clave(f"  {escrita} ") == normalizar_clave(clave)


def test_un_error_al_copiarla_se_detecta_siempre_que_cambie_un_caracter() -> None:
    clave = normalizar_clave(generar_clave())
    detectados = total = 0
    for posicion in range(3, len(clave)):
        for letra in ALFABETO:
            if letra == clave[posicion]:
                continue
            total += 1
            try:
                normalizar_clave(clave[:posicion] + letra + clave[posicion + 1 :])
            except ValidationError:
                detectados += 1
    # 20 bits de control: escapa uno de cada millón. Con unos 1100 casos, lo normal es que no escape ninguno.
    assert total - detectados <= 1


@pytest.mark.parametrize("texto", ["", "NXR", "NXR-123456", "clave", "ñ" * 39, "NXR-" + "U" * 36])
def test_un_texto_que_no_es_una_clave_se_rechaza(texto: str) -> None:
    with pytest.raises(ValidationError, match="mal escrita"):
        normalizar_clave(texto)


def test_un_codigo_de_administrador_no_se_confunde_con_una_clave() -> None:
    assert parece_clave(generar_clave())
    assert not parece_clave("pV3kq1r0Yw8Zt5LxNn2aBg")
    assert not parece_clave("NXR-corta")


# --- éxito y conservación ---------------------------------------------------------------------------


def test_el_unico_administrador_recupera_el_acceso_y_no_se_pierde_nada(unico: Kernel) -> None:
    emitida = _generar(unico)
    abiertas = [unico.security.login(ADMIN_USER, ADMIN_PASSWORD) for _ in range(2)]
    ajena = unico.security.login(OPERADOR, PASS_OPERADOR)
    tablas = ("roles", "role_grants", "account_roles", "companies", "installation")
    antes = {tabla: _filas(unico, tabla) for tabla in tablas}
    operador = _base(unico).fetchall("SELECT * FROM accounts WHERE username = ?", (OPERADOR,))
    sesiones = len(_filas(unico, "sessions"))
    auditoria = _filas(unico, "audit_events")

    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)

    assert unico.security.login(ADMIN_USER, NUEVA)
    with pytest.raises(AuthorizationError):
        unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
    for token in abiertas:
        with pytest.raises(SessionError):
            unico.security.sessions.validate(token)
    # Lo demás sigue igual: la sesión y la cuenta ajenas, roles, permisos, empresas y auditoría anterior.
    assert unico.security.sessions.validate(ajena).username == OPERADOR
    assert {tabla: _filas(unico, tabla) for tabla in tablas} == antes
    assert (
        _base(unico).fetchall("SELECT * FROM accounts WHERE username = ?", (OPERADOR,)) == operador
    )
    assert len(_filas(unico, "sessions")) == sesiones + 1
    assert [f for f in _filas(unico, "audit_events") if f in auditoria] == auditoria
    assert unico.security.accounts.get(ADMIN_USER).roles == ("administrador",)
    assert _eventos(unico, "recovery_key.used") == [
        {"identificador": emitida.id, "username": ADMIN_USER}
    ]


def test_quita_el_bloqueo_por_contrasenas_fallidas(unico: Kernel) -> None:
    emitida = _generar(unico)
    for _ in range(5):
        with pytest.raises(AuthorizationError):
            unico.security.login(ADMIN_USER, "contraseña-que-no-es")
    with pytest.raises(AuthorizationError):
        unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    assert unico.security.login(ADMIN_USER, NUEVA)


def test_sobrevive_a_un_reinicio_de_la_plataforma(context: RuntimeContext) -> None:
    primero = Kernel(context, password_iterations=1_000)
    primero.start()
    install_administrator(primero)
    emitida = _generar(primero)
    primero.stop()
    segundo = Kernel(context, password_iterations=1_000)
    segundo.start()
    try:
        segundo.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
        assert segundo.security.login(ADMIN_USER, NUEVA)
    finally:
        segundo.stop()


def test_cierra_las_solicitudes_abiertas_y_su_codigo_deja_de_servir(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    emitida = _generar(unico)
    unico.security.request_recovery(ADMIN_USER)
    token = _sesion(unico, OTRO, PASS_OTRO)
    solicitud = unico.security.list_recoveries(token, company_id=None)[0]
    codigo = unico.security.approve_recovery(token, solicitud.id, minutos=60, confirmed=True)

    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)

    with pytest.raises(AuthorizationError):
        unico.security.complete_recovery(ADMIN_USER, codigo.codigo, "otra-contraseña-distinta-1")
    assert unico.security.login(ADMIN_USER, NUEVA)


# --- repetición ---------------------------------------------------------------------------------------


def test_una_clave_usada_no_sirve_otra_vez(unico: Kernel) -> None:
    emitida = _generar(unico)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    _rechazada(unico, ADMIN_USER, emitida.clave, "tercera-contraseña-distinta-1")
    assert unico.security.login(ADMIN_USER, NUEVA)


def test_generar_otra_anula_la_anterior(unico: Kernel) -> None:
    primera, segunda = _generar(unico), _generar(unico)
    _rechazada(unico, ADMIN_USER, primera.clave)
    unico.security.recover_with_key(ADMIN_USER, segunda.clave, NUEVA)
    motivos = [evento["motivo"] for evento in _eventos(unico, "recovery_key.revoked")]
    assert motivos == ["sustituida"]


def test_dos_usos_simultaneos_solo_completan_uno(unico: Kernel) -> None:
    emitida = _generar(unico)
    barrera = threading.Barrier(2)
    resultados: list[str] = []

    def intentar(nueva: str) -> None:
        barrera.wait()
        try:
            unico.security.recover_with_key(ADMIN_USER, emitida.clave, nueva)
            resultados.append(nueva)
        except AuthorizationError:
            resultados.append("rechazada")
        finally:
            _base(unico).cerrar_conexion_del_hilo()

    candidatas = ("primera-contraseña-nueva-1", "segunda-contraseña-nueva-2")
    hilos = [threading.Thread(target=intentar, args=(nueva,)) for nueva in candidatas]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(60)
    assert resultados.count("rechazada") == 1
    ganadora = next(r for r in resultados if r != "rechazada")
    assert unico.security.login(ADMIN_USER, ganadora)


# --- caducidad ------------------------------------------------------------------------------------------


def test_sirve_hasta_el_ultimo_segundo_y_no_despues(unico: Kernel, reloj: RelojFalso) -> None:
    emitida = _generar(unico)
    reloj.ahora = emitida.vence_en
    _rechazada(unico, ADMIN_USER, emitida.clave)
    assert _eventos(unico, "recovery_key.expired") == [
        {"identificador": emitida.id, "username": ADMIN_USER}
    ]
    # Cerrada de forma definitiva: atrasar el reloj del equipo no la recupera.
    reloj.ahora = emitida.vence_en - timedelta(days=1)
    _rechazada(unico, ADMIN_USER, emitida.clave)

    nueva = _generar(unico)
    reloj.ahora = nueva.vence_en - timedelta(seconds=1)
    unico.security.recover_with_key(ADMIN_USER, nueva.clave, NUEVA)


@pytest.mark.parametrize("dias", [MIN_DAYS - 1, MAX_DAYS + 1, 0, -1])
def test_la_vigencia_tiene_limites_y_un_error_no_anula_la_clave_actual(
    unico: Kernel, dias: int
) -> None:
    emitida = _generar(unico)
    with pytest.raises(ValidationError, match="vigencia"):
        unico.security.generate_recovery_key(_sesion(unico), dias=dias, confirmed=True)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_los_avisos_siguen_la_vida_de_la_clave(unico: Kernel, reloj: RelojFalso) -> None:
    def aviso() -> str | None:
        token = unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
        try:
            return unico.security.recovery_key_notice(token)
        finally:
            unico.security.logout(token)

    assert "único administrador" in str(aviso())
    emitida = _generar(unico)
    assert aviso() is None
    reloj.ahora = emitida.vence_en - timedelta(days=20)
    assert "caduca el" in str(aviso())
    reloj.ahora = emitida.vence_en + timedelta(days=1)
    assert "ha caducado" in str(aviso())
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    assert "dependerá de otro administrador" in str(aviso())
    operador = unico.security.login(OPERADOR, PASS_OPERADOR)
    assert unico.security.recovery_key_notice(operador) is None


def test_un_administrador_de_empresa_no_evita_el_aviso_de_unico(unico: Kernel) -> None:
    unico.security.create_account("admin_acme", PASS_OTRO, ["administrador"], company_id="acme")
    aviso = unico.security.recovery_key_notice(unico.security.login(ADMIN_USER, ADMIN_PASSWORD))
    assert "único administrador" in str(aviso)


# --- abuso ------------------------------------------------------------------------------------------------


def test_cinco_fallos_bloquean_tambien_la_clave_correcta_y_solo_un_tiempo(
    unico: Kernel, reloj: RelojFalso
) -> None:
    emitida = _generar(unico)
    for _ in range(MAX_ATTEMPTS):
        _rechazada(unico, ADMIN_USER, generar_clave())
    _rechazada(unico, ADMIN_USER, emitida.clave)
    motivos = [evento["motivo"] for evento in _eventos(unico, "recovery_key.rejected")]
    assert motivos == ["incorrecta"] * 4 + ["bloqueo_iniciado", "bloqueada"]
    # Un intruso no puede destruir la única salida del administrador: el bloqueo termina.
    reloj.avanzar(LOCKOUT + timedelta(seconds=1))
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_una_clave_mal_copiada_no_gasta_intentos(unico: Kernel) -> None:
    emitida = _generar(unico)
    for _ in range(MAX_ATTEMPTS + 1):
        with pytest.raises(ValidationError, match="No ha contado"):
            unico.security.recover_with_key(ADMIN_USER, emitida.clave[:-1], NUEVA)
    assert _eventos(unico, "recovery_key.rejected") == []
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_todos_los_rechazos_se_ven_igual(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    emitida = _generar(unico)
    # Cuenta inexistente, sin clave, sin permiso, y con otra clave. _rechazada comprueba el mensaje.
    for usuario in ("no_existe_nadie", OTRO, OPERADOR, "K" + ADMIN_USER, ""):
        _rechazada(unico, usuario, emitida.clave)
    _rechazada(unico, ADMIN_USER, generar_clave())
    anonimos = [e for e in _eventos(unico, "recovery_key.rejected") if "username" not in e]
    assert len(anonimos) == 3
    assert "no_existe_nadie" not in json.dumps(_eventos(unico, "recovery_key.rejected"))


def test_la_clave_de_una_cuenta_no_sirve_para_otra(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    primera = _generar(unico)
    _generar(unico, OTRO, PASS_OTRO)
    _rechazada(unico, OTRO, primera.clave)
    assert unico.security.login(OTRO, PASS_OTRO)


def test_la_clave_de_otra_instalacion_no_sirve(unico: Kernel, tmp_path: Path) -> None:
    otra = Kernel(RuntimeContext(project_root=tmp_path / "otra"), password_iterations=1_000)
    otra.start()
    try:
        install_administrator(otra)
        ajena = _generar(otra)
    finally:
        otra.stop()
    _generar(unico)
    _rechazada(unico, ADMIN_USER, ajena.clave)


def test_no_recupera_una_cuenta_deshabilitada_ni_una_que_perdio_el_rol(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    emitida = _generar(unico, OTRO, PASS_OTRO)
    unico.security.accounts.set_roles(OTRO, ["operador"])
    _rechazada(unico, OTRO, emitida.clave)
    unico.security.accounts.set_roles(OTRO, ["administrador"])
    unico.security.disable_account(OTRO)
    _rechazada(unico, OTRO, emitida.clave)
    assert unico.security.accounts.get(OTRO).status == "disabled"
    motivos = {evento["motivo"] for evento in _eventos(unico, "recovery_key.rejected")}
    assert motivos == {"cuenta_no_habilitada"}


def test_generar_exige_permiso_confirmacion_y_reautenticacion(unico: Kernel) -> None:
    seguridad = unico.security
    with pytest.raises(AuthorizationError, match="sin permiso"):
        seguridad.generate_recovery_key(
            _sesion(unico, OPERADOR, PASS_OPERADOR), dias=DEFAULT_DAYS, confirmed=True
        )
    with pytest.raises(AuthorizationError, match="confirmación"):
        seguridad.generate_recovery_key(_sesion(unico), dias=DEFAULT_DAYS, confirmed=False)
    sin_reautenticar = seguridad.login(ADMIN_USER, ADMIN_PASSWORD)
    for operacion in (
        lambda: seguridad.generate_recovery_key(sin_reautenticar, dias=365, confirmed=True),
        lambda: seguridad.revoke_recovery_key(sin_reautenticar, confirmed=True),
        lambda: seguridad.check_recovery_key(sin_reautenticar, generar_clave(), confirmed=True),
    ):
        with pytest.raises(AuthorizationError, match="reautentique"):
            operacion()
    assert _filas(unico, "account_recovery_keys") == []


def test_un_administrador_de_empresa_no_puede_generarla(unico: Kernel) -> None:
    unico.security.create_account("admin_acme", PASS_OTRO, ["administrador"], company_id="acme")
    with pytest.raises(AuthorizationError):
        unico.security.generate_recovery_key(
            _sesion(unico, "admin_acme", PASS_OTRO), dias=DEFAULT_DAYS, confirmed=True
        )


def test_la_politica_de_contrasenas_se_aplica_y_la_clave_sigue_sirviendo(unico: Kernel) -> None:
    emitida = _generar(unico)
    for debil in ("corta", "aaaaaaaaaaaaaaaa", ""):
        with pytest.raises(ValidationError):
            unico.security.recover_with_key(ADMIN_USER, emitida.clave, debil)
    assert unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_una_clave_incorrecta_no_revela_si_la_contrasena_cumple_la_politica(unico: Kernel) -> None:
    _generar(unico)
    _rechazada(unico, ADMIN_USER, generar_clave(), "corta")


def test_la_interfaz_web_no_acepta_la_clave_ni_tiene_ruta_para_ella(unico: Kernel) -> None:
    emitida = _generar(unico)
    app = GuiApp(unico, PORT)
    assert not [ruta for _metodo, ruta in app._routes if "clave" in ruta]
    cliente = ClienteGui(app)
    cliente.pedir("GET", "/api/sesion")
    respuesta = cliente.pedir(
        "POST",
        "/api/sesion/recuperacion/completar",
        datos={"usuario": ADMIN_USER, "codigo": emitida.clave, "nueva": NUEVA},
    )
    assert respuesta.estado == 422
    assert unico.security.login(ADMIN_USER, ADMIN_PASSWORD)


# --- contención -----------------------------------------------------------------------------------------


def test_si_otro_administrador_cambia_la_contrasena_la_clave_queda_anulada(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    emitida = _generar(unico, OTRO, PASS_OTRO)
    unico.security.change_password(
        _sesion(unico), OTRO, "contraseña-puesta-por-otro-1", confirmed=True
    )
    _rechazada(unico, OTRO, emitida.clave)
    [evento] = _eventos(unico, "recovery_key.revoked")
    assert evento["motivo"] == "contrasena_cambiada_por_otra_cuenta"


def test_recuperar_con_el_codigo_de_otro_administrador_tambien_la_anula(unico: Kernel) -> None:
    unico.security.create_account(OTRO, PASS_OTRO, ["administrador"])
    emitida = _generar(unico, OTRO, PASS_OTRO)
    unico.security.request_recovery(OTRO)
    token = _sesion(unico)
    [solicitud] = unico.security.list_recoveries(token, company_id=None)
    codigo = unico.security.approve_recovery(token, solicitud.id, minutos=15, confirmed=True)
    unico.security.complete_recovery(OTRO, codigo.codigo, NUEVA)
    _rechazada(unico, OTRO, emitida.clave)


def test_cambiar_la_propia_contrasena_conserva_la_clave(unico: Kernel) -> None:
    emitida = _generar(unico)
    propia = "contraseña-cambiada-por-mi-1"
    unico.security.change_own_password(_sesion(unico), ADMIN_PASSWORD, propia, confirmed=True)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_comprobar_no_gasta_la_clave_y_anularla_la_invalida(unico: Kernel) -> None:
    emitida = _generar(unico)
    token = _sesion(unico)
    assert unico.security.check_recovery_key(token, emitida.clave, confirmed=True)
    assert not unico.security.check_recovery_key(token, generar_clave(), confirmed=True)
    unico.security.revoke_recovery_key(token, confirmed=True)
    assert not unico.security.check_recovery_key(token, emitida.clave, confirmed=True)
    with pytest.raises(ValidationError, match="ninguna clave"):
        unico.security.revoke_recovery_key(token, confirmed=True)
    _rechazada(unico, ADMIN_USER, emitida.clave)


# --- atomicidad, secretos y auditoría ---------------------------------------------------------------------


@pytest.mark.parametrize("evento", ["recovery_key.used", "account.password_changed"])
def test_si_falla_la_auditoria_no_cambia_nada(
    unico: Kernel, monkeypatch: pytest.MonkeyPatch, evento: str
) -> None:
    emitida = _generar(unico)
    token = unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
    original: Callable[..., None] = type(unico.audit).record

    def fallar(self: object, tipo: str, *args: object, **kwargs: object) -> None:
        if tipo == evento:
            raise StorageError("fallo simulado de la auditoría")
        original(self, tipo, *args, **kwargs)

    with monkeypatch.context() as parche:
        parche.setattr(type(unico.audit), "record", fallar)
        with pytest.raises(StorageError):
            unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    assert unico.security.sessions.validate(token).username == ADMIN_USER
    assert unico.security.login(ADMIN_USER, ADMIN_PASSWORD)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)


def test_la_clave_no_queda_en_disco_ni_en_representaciones(
    context: RuntimeContext, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    emitida = _generar(kernel)
    [fila] = _base(kernel).fetchall("SELECT key_hash FROM account_recovery_keys")
    assert verify_password(normalizar_clave(emitida.clave), str(fila[0]))
    _rechazada(kernel, ADMIN_USER, generar_clave())
    kernel.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    kernel.stop()

    secretos = {emitida.clave, normalizar_clave(emitida.clave), NUEVA}
    formas = [f for s in secretos for f in (s.encode(), s.encode("utf-16-le"))]
    for archivo in context.project_root.rglob("*"):
        if archivo.is_file():
            contenido = archivo.read_bytes()
            assert not [f for f in formas if f in contenido], archivo.name
    assert not [s for s in secretos if s in caplog.text or s in repr(emitida)]


def test_tras_usarla_no_queda_ni_el_hash(unico: Kernel) -> None:
    emitida = _generar(unico)
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    [fila] = _base(unico).fetchall(
        "SELECT status, key_hash, close_reason FROM account_recovery_keys"
    )
    assert fila == ("usada", None, "usada")


def test_la_auditoria_de_la_recuperacion_no_se_puede_cambiar_ni_borrar(unico: Kernel) -> None:
    emitida = _generar(unico)
    _rechazada(unico, ADMIN_USER, generar_clave())
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    antes = _filas(unico, "audit_events")
    for sentencia in (
        "UPDATE audit_events SET payload = '{}' WHERE event_type LIKE 'recovery_key.%'",
        "UPDATE audit_events SET actor = 'otro' WHERE event_type LIKE 'recovery_key.%'",
        "DELETE FROM audit_events WHERE event_type LIKE 'recovery_key.%'",
    ):
        with pytest.raises(StorageError):
            _base(unico).execute(sentencia)
    assert _filas(unico, "audit_events") == antes
    tipos = {fila[1] for fila in antes if str(fila[1]).startswith("recovery_key.")}
    assert tipos == {"recovery_key.issued", "recovery_key.rejected", "recovery_key.used"}


# --- migración 22 ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sentencia",
    [
        "DELETE FROM account_recovery_keys",
        "UPDATE account_recovery_keys SET key_hash = 'pbkdf2$otro'",
        "UPDATE account_recovery_keys SET username = 'operador_acme'",
        "UPDATE account_recovery_keys SET expires_at = '2099-01-01T00:00:00+00:00'",
        "UPDATE account_recovery_keys SET created_at = '2020-01-01T00:00:00+00:00'",
        "UPDATE account_recovery_keys SET status = 'usada'",
        (
            "INSERT INTO account_recovery_keys (id, username, status, key_hash, created_at, expires_at) "
            "SELECT substr(id, 2) || 'x', username, status, key_hash, created_at, expires_at "
            "FROM account_recovery_keys"
        ),
    ],
)
def test_la_base_impide_manipular_una_clave_activa(unico: Kernel, sentencia: str) -> None:
    _generar(unico)
    antes = _filas(unico, "account_recovery_keys")
    with pytest.raises(StorageError):
        _base(unico).execute(sentencia)
    assert _filas(unico, "account_recovery_keys") == antes


def test_la_base_impide_reabrir_una_clave_cerrada(unico: Kernel) -> None:
    emitida = _generar(unico)
    [fila] = _base(unico).fetchall("SELECT key_hash FROM account_recovery_keys")
    unico.security.recover_with_key(ADMIN_USER, emitida.clave, NUEVA)
    with pytest.raises(StorageError):
        _base(unico).execute(
            "UPDATE account_recovery_keys SET status = 'activa', key_hash = ?, closed_at = NULL, "
            "close_reason = NULL",
            (fila[0],),
        )
    with pytest.raises(StorageError, match="cerrada no se modifica"):
        _base(unico).execute("UPDATE account_recovery_keys SET close_reason = 'otra'")


def test_la_migracion_conserva_los_datos_y_su_reversion_esta_protegida(unico: Kernel) -> None:
    base = _base(unico)
    tablas = ("accounts", "account_roles", "companies", "sessions", "audit_events")
    antes = {tabla: _filas(unico, tabla) for tabla in tablas}
    assert rollback_migrations(base, 21) == [22]
    assert apply_migrations(base) == [22]
    assert {tabla: _filas(unico, tabla) for tabla in tablas} == antes
    _generar(unico)
    with pytest.raises(StorageError):
        rollback_migrations(base, 21)
    assert len(_filas(unico, "account_recovery_keys")) == 1
    assert rollback_migrations(base, 21, discard_data=True) == [22]
    with pytest.raises(sqlite3.OperationalError):
        base.connection.execute("SELECT 1 FROM account_recovery_keys")
