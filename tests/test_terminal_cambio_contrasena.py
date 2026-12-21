"""Opción «Cambiar mi contraseña» de la terminal interactiva (fase 7).

Fija el flujo: confirmación previa, contraseña actual, nueva y repetición; el cambio cierra las sesiones de
la cuenta y la terminal vuelve al inicio de sesión. Un fallo (confirmación negativa, repetición distinta,
contraseña actual incorrecta, bloqueo, misma contraseña) deja la sesión abierta y la contraseña intacta.
La cuenta de otra persona no se puede elegir desde esta opción.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.accounts import MAX_FAILED_ATTEMPTS
from tests.conftest import install_administrator

OPERADOR = "operador_propio"
OTRO = "otro_operador"
CLAVE_ACTUAL = "clave-actual-2026"
CLAVE_NUEVA = "clave-nueva-2026"
COMUN = "contraseña1234"
OPCION = "36"
CONFIRMA = "sí"
SALIR = "0"


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, CLAVE_ACTUAL, ["operador"])
    kernel.security.create_account(OTRO, CLAVE_ACTUAL, ["operador"])
    return kernel


def _scripted(answers: Iterable[str]) -> Callable[[str], str]:
    iterator = iter(answers)

    def read(_prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


def _ejecuta(
    kernel: Kernel,
    lineas: list[str],
    *,
    usuario: str,
    lecturas: Iterable[str],
    secretos: Iterable[str],
) -> tuple[int, list[str]]:
    """Ejecuta la terminal. `secretos` son los del cambio (actual, nueva, repetición); el inicio de sesión
    usa primero la contraseña vigente. Devuelve el código y las preguntas de contraseña que se hicieron."""
    preguntas: list[str] = []
    leer_secreto = _scripted([CLAVE_ACTUAL, *secretos])

    def registra(pregunta: str) -> str:
        preguntas.append(pregunta)
        return leer_secreto(pregunta)

    codigo = run_terminal(
        kernel,
        read=_scripted([usuario, *lecturas]),
        write=lineas.append,
        read_secret=registra,
    )
    return codigo, preguntas


def _entra_con(kernel: Kernel, usuario: str, clave: str) -> bool:
    try:
        kernel.security.login(usuario, clave)
    except AuthorizationError:
        return False
    return True


def _valida(kernel: Kernel, token: str) -> bool:
    try:
        kernel.security.sessions.validate(token)
    except SessionError:
        return False
    return True


def test_cambia_la_contrasena_y_vuelve_al_inicio_de_sesion(mundo: Kernel) -> None:
    lineas: list[str] = []

    # Tras el cambio la terminal pide usuario otra vez; la entrada se agota y termina sin más.
    codigo, _preguntas = _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA],
    )

    assert codigo == 0
    assert "Contraseña cambiada. Inicie sesión con la contraseña nueva." in lineas
    assert _entra_con(mundo, OPERADOR, CLAVE_NUEVA)
    assert not _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_el_cambio_cierra_las_sesiones_de_la_cuenta_y_no_las_de_otra(mundo: Kernel) -> None:
    abierta = mundo.security.login(OPERADOR, CLAVE_ACTUAL)
    ajena = mundo.security.login(OTRO, CLAVE_ACTUAL)

    _ejecuta(
        mundo,
        [],
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA],
    )

    assert not _valida(mundo, abierta)
    assert _valida(mundo, ajena)
    assert _entra_con(mundo, OTRO, CLAVE_ACTUAL)


def test_no_cambia_la_contrasena_de_otra_cuenta(mundo: Kernel) -> None:
    _ejecuta(
        mundo,
        [],
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA],
    )

    assert not _entra_con(mundo, OTRO, CLAVE_NUEVA)
    assert _entra_con(mundo, OTRO, CLAVE_ACTUAL)


def test_el_cambio_queda_auditado_con_la_propia_cuenta(mundo: Kernel) -> None:
    _ejecuta(
        mundo,
        [],
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA],
    )

    eventos = mundo.audit.events_of_type("account.password_changed")
    assert eventos
    assert eventos[-1]["actor"] == OPERADOR


def test_sin_confirmacion_no_pide_contrasenas_ni_cambia_nada(mundo: Kernel) -> None:
    lineas: list[str] = []

    _codigo, preguntas = _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, "no", SALIR],
        secretos=[CLAVE_NUEVA, CLAVE_NUEVA],
    )

    assert "Operación cancelada" in lineas
    # Solo la contraseña del inicio de sesión: ninguna de las del cambio se llegó a pedir.
    assert preguntas == ["Contraseña: "]
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_repeticion_distinta_muestra_error_y_mantiene_la_sesion(mundo: Kernel) -> None:
    lineas: list[str] = []

    codigo, _preguntas = _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA, SALIR],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, "otra-clave-2026"],
    )

    assert codigo == 0
    assert "Error: las contraseñas nuevas no coinciden" in lineas
    assert "Contraseña cambiada. Inicie sesión con la contraseña nueva." not in lineas
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_contrasena_actual_incorrecta_da_el_mensaje_generico_y_no_cambia(mundo: Kernel) -> None:
    lineas: list[str] = []

    _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA, SALIR],
        secretos=["no-es-la-actual-2026", CLAVE_NUEVA, CLAVE_NUEVA],
    )

    assert "Error: credenciales no válidas" in lineas
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_repetir_la_actual_incorrecta_bloquea_la_cuenta(mundo: Kernel) -> None:
    lineas: list[str] = []
    fallos = [f"incorrecta-{n}-2026" for n in range(MAX_FAILED_ATTEMPTS)]
    secretos = [valor for clave in fallos for valor in (clave, CLAVE_NUEVA, CLAVE_NUEVA)]
    lecturas = [OPCION, CONFIRMA] * MAX_FAILED_ATTEMPTS + [SALIR]

    _ejecuta(mundo, lineas, usuario=OPERADOR, lecturas=lecturas, secretos=secretos)

    assert lineas.count("Error: credenciales no válidas") == MAX_FAILED_ATTEMPTS
    # Tras el bloqueo, la contraseña correcta tampoco sirve para cambiar nada.
    assert not _entra_con(mundo, OPERADOR, CLAVE_NUEVA)
    assert _entra_con(mundo, OTRO, CLAVE_ACTUAL)


def test_la_misma_contrasena_se_rechaza(mundo: Kernel) -> None:
    lineas: list[str] = []

    _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA, SALIR],
        secretos=[CLAVE_ACTUAL, CLAVE_ACTUAL, CLAVE_ACTUAL],
    )

    assert any("distinta de la actual" in linea for linea in lineas)
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_una_contrasena_comun_se_rechaza_por_la_politica(mundo: Kernel) -> None:
    lineas: list[str] = []

    _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA, SALIR],
        secretos=[CLAVE_ACTUAL, COMUN, COMUN],
    )

    assert any(linea.startswith("Error: ") for linea in lineas)
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_las_lineas_de_la_terminal_no_muestran_contrasenas(mundo: Kernel) -> None:
    lineas: list[str] = []

    _ejecuta(
        mundo,
        lineas,
        usuario=OPERADOR,
        lecturas=[OPCION, CONFIRMA],
        secretos=[CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA],
    )

    texto = "\n".join(lineas)
    assert CLAVE_ACTUAL not in texto
    assert CLAVE_NUEVA not in texto


def test_la_opcion_aparece_en_el_menu_de_cualquier_cuenta(mundo: Kernel) -> None:
    lineas: list[str] = []

    _ejecuta(mundo, lineas, usuario=OTRO, lecturas=[SALIR], secretos=[CLAVE_ACTUAL])

    assert any("Cambiar mi contraseña" in linea for linea in lineas)
