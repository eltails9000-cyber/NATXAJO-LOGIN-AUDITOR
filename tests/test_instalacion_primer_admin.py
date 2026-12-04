"""Primer administrador: política de contraseñas, instalación, inicio de sesión, persistencia y seguridad.

Las contraseñas son sintéticas. Ninguna prueba imprime un secreto: las comprobaciones buscan su
presencia en la base y en la auditoría sin mostrarla.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable, Iterable
from typing import cast

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, Kernel
from natxajo_auditor.security.accounts import INVALID_CREDENTIALS, MAX_FAILED_ATTEMPTS
from natxajo_auditor.security.installer import MAX_CODE_ATTEMPTS
from natxajo_auditor.security.passwords import (
    MAX_LENGTH,
    MIN_LENGTH,
    hash_password,
    validate_policy,
    verify_password,
)
from natxajo_auditor.storage.database import Database

ADMIN = "natxajo_admin"
CLAVE = "prueba-12chr"  # 12 caracteres
CLAVE_CORTA = "prueba-11ch"  # 11 caracteres
ITERACIONES = 1_000


def _database(kernel: Kernel) -> Database:
    return cast(Database, kernel.services.get(SERVICE_DATABASE))


def _intentos(kernel: Kernel) -> int:
    return int(
        _database(kernel).fetchall("SELECT code_failed_attempts FROM installation WHERE id = 1")[0][
            0
        ]
    )


def _sesiones(kernel: Kernel) -> int:
    return int(_database(kernel).fetchall("SELECT COUNT(*) FROM sessions")[0][0])


def _codigo_de(lines: list[str]) -> str:
    return [line for line in lines if line.startswith("  código: ")][-1].split(": ", 1)[1]


def _texto_persistido(kernel: Kernel) -> str:
    """Contenido de las tablas que pueden guardar trazas, para buscar secretos."""
    database = _database(kernel)
    rows = (
        database.fetchall("SELECT * FROM installation")
        + database.fetchall("SELECT * FROM audit_events")
        + database.fetchall("SELECT * FROM event_outbox")
    )
    return json.dumps(rows, default=str, ensure_ascii=False)


class Respuestas:
    """Lector de entradas: devuelve respuestas en orden, registra las preguntas y cierra con EOF."""

    def __init__(self, respuestas: Iterable[str], codigo: Callable[[], str] | None = None) -> None:
        self._restantes = iter(respuestas)
        self._codigo = codigo
        self.preguntas: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.preguntas.append(prompt)
        if prompt.startswith("Código de instalación") and self._codigo is not None:
            return self._codigo()
        try:
            return next(self._restantes)
        except StopIteration:
            raise EOFError from None


def _instalar(kernel: Kernel) -> list[str]:
    """Instalación completa por la terminal: código, usuario, contraseña, confirmación y login."""
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Respuestas([ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=Respuestas([CLAVE, CLAVE, CLAVE], codigo=lambda: _codigo_de(lines)),
    )
    assert codigo == 0
    return lines


# --- Política de contraseñas -------------------------------------------------------------------


@pytest.mark.parametrize(
    "clave",
    [
        CLAVE,  # 12: límite mínimo aceptado
        "prueba-13chrs",  # 13
        "Ab1-" * 64,  # 256: límite máximo aceptado
        "!#$%&/()=?*-_",  # caracteres especiales
        "¡Hola-ñandú!",  # Unicode, 12 caracteres
        "🔐🔑🔒🛡" * 3,  # fuera del plano básico, 12 caracteres y 4 distintos
    ],
)
def test_la_politica_acepta_longitudes_y_caracteres_validos(clave: str) -> None:
    validate_policy(clave, ADMIN)


@pytest.mark.parametrize(
    ("clave", "motivo"),
    [
        (CLAVE_CORTA, f"al menos {MIN_LENGTH} caracteres"),
        ("Ab1-" * 64 + "x", f"más de {MAX_LENGTH}"),  # 257
        (" " * MIN_LENGTH, "solo por espacios"),
        ("a" * MIN_LENGTH, "distintos"),
        (ADMIN, "nombre de usuario"),
        ("NATXAJO_ADMIN", "nombre de usuario"),  # la comparación no distingue mayúsculas
    ],
)
def test_la_politica_rechaza_los_casos_definidos(clave: str, motivo: str) -> None:
    with pytest.raises(ValidationError, match=motivo):
        validate_policy(clave, ADMIN)


def test_unicode_se_compara_sin_normalizar_y_queda_definido() -> None:
    # Definido: la contraseña se guarda tal como se escribe (sin NFC/NFD). Una forma distinta del
    # mismo texto no coincide. Es un límite conocido y se documenta, no se corrige en silencio.
    nfc = "ñandú-ñandú!"
    nfd = unicodedata.normalize("NFD", nfc)
    assert len(nfd) > len(nfc)
    stored = hash_password(nfc, ITERACIONES)
    assert verify_password(nfc, stored)
    assert not verify_password(nfd, stored)


# --- Instalación por terminal -------------------------------------------------------------------


def test_la_instalacion_crea_el_administrador_y_permite_entrar(kernel: Kernel) -> None:
    _instalar(kernel)
    account = kernel.security.accounts.get(ADMIN)
    assert account.roles == ("administrador",)
    assert account.company_id == "plataforma"
    assert not kernel.security.installer.is_pending()
    assert kernel.security.login(ADMIN, CLAVE)


def test_una_contrasena_corta_se_corrige_sin_gastar_el_codigo(kernel: Kernel) -> None:
    lines: list[str] = []
    secretos = Respuestas(
        [CLAVE_CORTA, CLAVE_CORTA, CLAVE, CLAVE, CLAVE], codigo=lambda: _codigo_de(lines)
    )
    codigo = run_terminal(
        kernel,
        read=Respuestas([ADMIN, ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=secretos,
    )
    assert codigo == 0
    # El mensaje indica la longitud recibida: el texto esperado es el prefijo más el número.
    assert (
        f"Error: la contraseña debe tener al menos {MIN_LENGTH} caracteres (se recibieron 11)"
        in lines
    )
    assert sum(1 for p in secretos.preguntas if p.startswith("Código")) == 1
    assert _intentos(kernel) == 0
    assert kernel.security.login(ADMIN, CLAVE)


def test_una_confirmacion_distinta_no_crea_cuenta_y_se_corrige(kernel: Kernel) -> None:
    lines: list[str] = []
    secretos = Respuestas(
        [CLAVE, CLAVE + "x", CLAVE, CLAVE, CLAVE], codigo=lambda: _codigo_de(lines)
    )
    codigo = run_terminal(
        kernel,
        read=Respuestas([ADMIN, ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=secretos,
    )
    assert codigo == 0
    assert "Error: las contraseñas no coinciden" in lines
    assert _intentos(kernel) == 0


def test_un_codigo_incorrecto_se_cuenta_y_se_vuelve_a_pedir(kernel: Kernel) -> None:
    lines: list[str] = []
    codigos = iter(["codigo-erroneo"])

    def codigo_escrito() -> str:
        return next(codigos, None) or _codigo_de(lines)

    secretos = Respuestas([CLAVE, CLAVE, CLAVE, CLAVE, CLAVE], codigo=codigo_escrito)
    codigo = run_terminal(
        kernel,
        read=Respuestas([ADMIN, ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=secretos,
    )
    assert codigo == 0
    assert any("intentos restantes" in line for line in lines)
    assert sum(1 for p in secretos.preguntas if p.startswith("Código")) == 2
    assert _intentos(kernel) == 1


def test_demasiadas_entradas_no_validas_detienen_la_instalacion(kernel: Kernel) -> None:
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Respuestas([""] * 25),
        write=lines.append,
        read_secret=Respuestas([CLAVE_CORTA] * 60, codigo=lambda: _codigo_de(lines)),
    )
    assert codigo == 1
    assert "Demasiadas entradas no válidas. La instalación se detiene." in lines
    assert kernel.security.installer.is_pending()
    assert not kernel.security.has_accounts()


# --- Autenticación ------------------------------------------------------------------------------


def test_inicio_de_sesion_con_datos_incorrectos_no_abre_sesion(kernel: Kernel) -> None:
    _instalar(kernel)
    antes = _sesiones(kernel)
    for usuario, clave in [(ADMIN, "clave-erronea-x"), ("no_existe", CLAVE)]:
        with pytest.raises(AuthorizationError) as error:
            kernel.security.login(usuario, clave)
        assert str(error.value) == INVALID_CREDENTIALS
    assert _sesiones(kernel) == antes


def test_la_cuenta_se_bloquea_tras_los_fallos_y_la_clave_correcta_no_abre_sesion(
    kernel: Kernel,
) -> None:
    _instalar(kernel)
    antes = _sesiones(kernel)
    for _ in range(MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            kernel.security.login(ADMIN, "clave-erronea-x")
    with pytest.raises(AuthorizationError) as error:
        kernel.security.login(ADMIN, CLAVE)
    assert str(error.value) == INVALID_CREDENTIALS
    assert _sesiones(kernel) == antes


def test_una_contrasena_con_fin_de_linea_crlf_se_guarda_sin_el_retorno(kernel: Kernel) -> None:
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Respuestas([ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=Respuestas(
            [CLAVE + "\r\n", CLAVE + "\r\n", CLAVE + "\r\n"], codigo=lambda: _codigo_de(lines)
        ),
    )
    assert codigo == 0
    assert kernel.security.login(ADMIN, CLAVE)


# --- Persistencia -------------------------------------------------------------------------------


def test_la_cuenta_sobrevive_a_un_reinicio_sin_duplicarse(context: RuntimeContext) -> None:
    primera = Kernel(context, password_iterations=ITERACIONES)
    primera.start()
    try:
        _instalar(primera)
    finally:
        primera.stop()

    segunda = Kernel(context, password_iterations=ITERACIONES)
    segunda.start()
    try:
        assert not segunda.security.installer.is_pending()
        assert [c.username for c in segunda.security.accounts.accounts()] == [ADMIN]
        usuarios = Respuestas([ADMIN, "0"])
        secretos = Respuestas([CLAVE])
        assert run_terminal(segunda, read=usuarios, write=lambda _: None, read_secret=secretos) == 0
        assert not any(p.startswith("Código") for p in secretos.preguntas)
        assert segunda.security.login(ADMIN, CLAVE)
        assert [c.username for c in segunda.security.accounts.accounts()] == [ADMIN]
    finally:
        segunda.stop()


# --- Seguridad del código -----------------------------------------------------------------------


def test_un_codigo_incorrecto_no_crea_nada(kernel: Kernel) -> None:
    installer = kernel.security.installer
    installer.issue_code()
    with pytest.raises(AuthorizationError):
        installer.complete("codigo-erroneo", ADMIN, CLAVE)
    assert not kernel.security.has_accounts()
    assert installer.is_pending()
    assert _intentos(kernel) == 1


def test_un_codigo_incorrecto_con_contrasena_invalida_tambien_cuenta(kernel: Kernel) -> None:
    installer = kernel.security.installer
    code = installer.issue_code()
    for _ in range(MAX_CODE_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            installer.complete("codigo-erroneo", ADMIN, CLAVE_CORTA)
    assert _intentos(kernel) == MAX_CODE_ATTEMPTS
    with pytest.raises(ValidationError, match="demasiados intentos"):
        installer.complete(code, ADMIN, CLAVE)
    assert installer.is_pending()
    assert not kernel.security.has_accounts()


def test_una_contrasena_invalida_no_gasta_el_codigo(kernel: Kernel) -> None:
    installer = kernel.security.installer
    code = installer.issue_code()
    with pytest.raises(ValidationError, match=f"al menos {MIN_LENGTH} caracteres"):
        installer.complete(code, ADMIN, CLAVE_CORTA)
    assert _intentos(kernel) == 0
    assert installer.is_pending()
    assert installer.complete(code, ADMIN, CLAVE).username == ADMIN


def test_el_codigo_no_sirve_dos_veces(kernel: Kernel) -> None:
    installer = kernel.security.installer
    code = installer.issue_code()
    installer.complete(code, ADMIN, CLAVE)
    with pytest.raises(ValidationError):
        installer.complete(code, "otro_admin", CLAVE)
    assert [c.username for c in kernel.security.accounts.accounts()] == [ADMIN]


def test_ni_la_contrasena_ni_el_codigo_quedan_en_la_base_ni_en_la_auditoria(
    kernel: Kernel,
) -> None:
    lines = _instalar(kernel)
    texto = _texto_persistido(kernel)
    assert CLAVE not in texto
    assert _codigo_de(lines) not in texto
