"""Verificación de la segunda fase sobre el primer administrador.

Dos grupos de pruebas:
- Comportamientos que deben mantenerse (atomicidad, interrupción, reinicio, cuenta existente,
  auditoría sin secretos, CRLF sin pérdida de caracteres legítimos).
- Defectos corregidos en la fase 3: cada uno tiene una prueba de regresión que fallaba antes.

Datos sintéticos y bases temporales. Ninguna prueba imprime secretos.
"""

from __future__ import annotations

from datetime import timedelta
from typing import cast

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, Kernel
from natxajo_auditor.security.installer import CODE_TTL, MAX_CODE_ATTEMPTS
from natxajo_auditor.storage.database import Database
from tests.test_instalacion_primer_admin import (
    ADMIN,
    CLAVE,
    ITERACIONES,
    Respuestas,
    _codigo_de,
    _instalar,
)


def _database(kernel: Kernel) -> Database:
    return cast(Database, kernel.services.get(SERVICE_DATABASE))


def _credenciales_de(kernel: Kernel, usuario: str = ADMIN) -> tuple[object, ...]:
    """Hash y estado: lo que una operación de la instalación no debe cambiar.

    No se incluyen contadores ni `updated_at`, que un inicio de sesión correcto actualiza a propósito.
    """
    filas = _database(kernel).fetchall(
        "SELECT password_hash, status FROM accounts WHERE username = ?", (usuario,)
    )
    return tuple(filas[0]) if filas else ()


def _texto_auditoria(kernel: Kernel) -> str:
    database = _database(kernel)
    filas = database.fetchall("SELECT * FROM audit_events") + database.fetchall(
        "SELECT * FROM event_outbox"
    )
    return repr(filas)


# --- Comportamientos que deben mantenerse -------------------------------------------------------


def test_crlf_conserva_los_espacios_finales_de_una_contrasena_valida(kernel: Kernel) -> None:
    # 13 caracteres con un espacio final: debe guardarse tal cual, sin el fin de línea.
    clave = "prueba 12chr "
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Respuestas(["natxajo_admin", "natxajo_admin", "0"]),
        write=lines.append,
        read_secret=Respuestas(
            [clave + "\r\n", clave + "\r\n", clave + "\r\n"],
            codigo=lambda: _codigo_de(lines),
        ),
    )
    assert codigo == 0
    assert kernel.security.login(ADMIN, clave)
    with pytest.raises(AuthorizationError):
        kernel.security.login(ADMIN, clave.strip())


def test_la_instalacion_es_atomica_si_falla_al_registrar_el_cierre(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer = kernel.security.installer
    codigo = installer.issue_code()
    original = installer._audit.record

    def fallar_al_cerrar(event_type: str, payload: object, **kwargs: object) -> object:
        if event_type == "installation.completed":
            raise RuntimeError("fallo simulado al registrar el cierre")
        return original(event_type, payload, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(installer._audit, "record", fallar_al_cerrar)
    with pytest.raises(RuntimeError):
        installer.complete(codigo, ADMIN, CLAVE)
    monkeypatch.undo()

    assert not kernel.security.has_accounts()
    assert installer.is_pending()
    assert _database(kernel).fetchall("SELECT code_failed_attempts FROM installation")[0][0] == 0
    # El código sigue sirviendo: el fallo no lo consumió.
    assert installer.complete(codigo, ADMIN, CLAVE).username == ADMIN


def test_una_interrupcion_durante_la_instalacion_no_crea_cuenta(
    context: RuntimeContext,
) -> None:
    primera = Kernel(context, password_iterations=ITERACIONES)
    primera.start()
    lines: list[str] = []
    codigo_mostrado: list[str] = []

    def lector_secretos(prompt: str) -> str:
        if prompt.startswith("Código de instalación"):
            codigo_mostrado.append(_codigo_de(lines))
            return codigo_mostrado[0]
        raise KeyboardInterrupt

    try:
        with pytest.raises(KeyboardInterrupt):
            run_terminal(
                primera,
                read=Respuestas(["natxajo_admin"]),
                write=lines.append,
                read_secret=lector_secretos,
            )
        assert not primera.security.has_accounts()
        assert primera.security.installer.is_pending()
    finally:
        primera.stop()

    segunda = Kernel(context, password_iterations=ITERACIONES)
    segunda.start()
    try:
        assert segunda.security.installer.is_pending()
        assert not segunda.security.has_accounts()
        # Al reiniciar se emite un código nuevo: el mostrado antes deja de servir.
        segunda.security.installer.issue_code()
        with pytest.raises(AuthorizationError):
            segunda.security.installer.complete(codigo_mostrado[0], ADMIN, CLAVE)
    finally:
        segunda.stop()


def test_una_instalacion_completada_no_modifica_la_cuenta_existente(kernel: Kernel) -> None:
    _instalar(kernel)
    antes = _credenciales_de(kernel)
    with pytest.raises(ValidationError):
        kernel.security.installer.complete("codigo-cualquiera", "otro_admin", CLAVE)
    preguntas = Respuestas(["natxajo_admin", "0"])
    secretos = Respuestas([CLAVE])
    assert run_terminal(kernel, read=preguntas, write=lambda _: None, read_secret=secretos) == 0
    assert not any(p.startswith("Código") for p in secretos.preguntas)
    assert _credenciales_de(kernel) == antes
    assert [c.username for c in kernel.security.accounts.accounts()] == [ADMIN]


def test_un_fallo_de_inicio_de_sesion_no_guarda_la_contrasena_en_auditoria(kernel: Kernel) -> None:
    _instalar(kernel)
    intento = "clave-erronea-unica-42"
    with pytest.raises(AuthorizationError):
        kernel.security.login(ADMIN, intento)
    assert intento not in _texto_auditoria(kernel)
    assert CLAVE not in _texto_auditoria(kernel)


def test_el_registro_rechaza_mayusculas_y_la_autenticacion_las_normaliza(kernel: Kernel) -> None:
    _instalar(kernel)
    with pytest.raises(ValidationError):
        kernel.security.accounts.create("Natxajo_2", CLAVE, ["administrador"])
    assert kernel.security.login("NATXAJO_ADMIN", CLAVE)


# --- Defectos corregidos (regresiones) ------------------------------------------------------


def test_una_variante_unicode_del_usuario_no_autentica(kernel: Kernel) -> None:
    codigo = kernel.security.installer.issue_code()
    kernel.security.installer.complete(codigo, "kevin_admin", CLAVE)
    with pytest.raises(AuthorizationError):
        kernel.security.login("Kevin_admin", CLAVE)


def test_el_contador_de_intentos_persiste_tras_reiniciar(context: RuntimeContext) -> None:
    primera = Kernel(context, password_iterations=ITERACIONES)
    primera.start()
    try:
        primera.security.installer.issue_code()
        for _ in range(5):
            with pytest.raises(AuthorizationError):
                primera.security.installer.complete("codigo-erroneo", ADMIN, CLAVE)
    finally:
        primera.stop()

    segunda = Kernel(context, password_iterations=ITERACIONES)
    segunda.start()
    try:
        segunda.security.installer.issue_code()
        with pytest.raises(ValidationError, match="demasiados intentos"):
            segunda.security.installer.complete("codigo-erroneo", ADMIN, CLAVE)
    finally:
        segunda.stop()


def test_el_nombre_invalido_no_refleja_caracteres_de_control(kernel: Kernel) -> None:
    with pytest.raises(ValidationError) as error:
        kernel.security.installer.check_account("natxajo\x1b[31m", CLAVE)
    assert "\x1b" not in str(error.value)


def test_un_espacio_unicode_no_se_quita_del_nombre_al_entrar(kernel: Kernel) -> None:
    _instalar(kernel)
    with pytest.raises(AuthorizationError):
        kernel.security.login("\u3000natxajo_admin", CLAVE)


def test_la_busqueda_de_cuentas_no_refleja_caracteres_de_control(kernel: Kernel) -> None:
    with pytest.raises(ValidationError) as error:
        kernel.security.accounts.get("natxajo\x1b[31m")
    assert "\x1b" not in str(error.value)


def test_el_contador_se_reinicia_cuando_el_codigo_anterior_caduca(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Sin este reinicio, un código bloqueado dejaría la instalación bloqueada para siempre.
    installer = kernel.security.installer
    installer.issue_code()
    for _ in range(MAX_CODE_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            installer.complete("codigo-erroneo", ADMIN, CLAVE)
    ahora = installer._clock()
    monkeypatch.setattr(installer, "_clock", lambda: ahora + CODE_TTL + timedelta(minutes=1))
    installer.issue_code()
    with pytest.raises(AuthorizationError, match="intentos restantes"):
        installer.complete("codigo-erroneo", ADMIN, CLAVE)
