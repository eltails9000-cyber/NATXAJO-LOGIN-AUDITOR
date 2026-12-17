from collections.abc import Callable, Iterable
from pathlib import Path

import pytest

import natxajo_auditor.main as principal
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import SERVICE_VERSIONS, Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER


def _scripted(answers: Iterable[str]) -> Callable[[str], str]:
    iterator = iter(answers)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


def _install_reader(lines: list[str], answers: Iterable[str]) -> Callable[[str], str]:
    """Lector de secretos para la instalación: el código se toma de la salida, como haría una persona."""
    iterator = iter(answers)

    def read(prompt: str) -> str:
        if prompt.startswith("Código de instalación"):
            printed = [line for line in lines if line.startswith("  código: ")]
            return printed[-1].split(": ", 1)[1]
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


def test_terminal_lists_versions_and_exits(
    kernel: Kernel, admin: tuple[str, str], make_manifest: Callable[..., Path]
) -> None:
    make_manifest(kernel.context.versions_dir, "0.1.0")
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "2", "0"]),
        write=lines.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert code == 0
    assert any(line.startswith("- 0.1.0 | development") for line in lines)


def test_terminal_loads_version_after_reauthentication_and_confirmation(
    kernel: Kernel, admin: tuple[str, str], make_manifest: Callable[..., Path]
) -> None:
    make_manifest(kernel.context.versions_dir, "0.1.0")
    lines: list[str] = []
    run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "17", "4", "sí", "0.1.0", "4", "sí", "9.9.9", "0"]),
        write=lines.append,
        read_secret=_scripted([ADMIN_PASSWORD, ADMIN_PASSWORD]),
    )
    assert kernel.services.get(SERVICE_VERSIONS).active == "0.1.0"
    assert any(line.startswith("Error:") for line in lines)


def test_critical_option_without_reauthentication_is_refused(
    kernel: Kernel, admin: tuple[str, str], make_manifest: Callable[..., Path]
) -> None:
    make_manifest(kernel.context.versions_dir, "0.1.0")
    lines: list[str] = []
    run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "4", "sí", "0.1.0", "0"]),
        write=lines.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert kernel.services.get(SERVICE_VERSIONS).active is None
    assert any("reautentique la sesión" in line for line in lines)


def test_unknown_option_is_reported_and_eof_exits_cleanly(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "zz"]),
        write=lines.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert code == 0
    assert "Opción no válida" in lines


def test_three_failed_logins_exit_with_error(kernel: Kernel, admin: tuple[str, str]) -> None:
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER] * 3),
        write=lines.append,
        read_secret=_scripted(["incorrecta-uno", "incorrecta-dos", "incorrecta-tres"]),
    )
    assert code == 1
    assert "Demasiados intentos fallidos. Saliendo." in lines


def test_first_run_creates_the_administrator(kernel: Kernel) -> None:
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted(["admin_inicial", "admin_inicial", "0"]),
        write=lines.append,
        read_secret=_install_reader(lines, [ADMIN_PASSWORD, ADMIN_PASSWORD, ADMIN_PASSWORD]),
    )
    assert code == 0
    assert kernel.security.has_accounts()
    assert kernel.security.accounts.get("admin_inicial").roles == ("administrador",)
    assert not kernel.security.installer.is_pending()
    assert any("Cuenta de administrador creada" in line for line in lines)


def test_first_run_refuses_a_wrong_code_and_stops_after_the_limit(kernel: Kernel) -> None:
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted(["admin_inicial"] * 5),
        write=lines.append,
        read_secret=lambda prompt: (
            "codigo-incorrecto" if prompt.startswith("Código") else ADMIN_PASSWORD
        ),
    )
    assert code == 1
    assert sum(1 for line in lines if line.startswith("Error:")) == 5
    assert kernel.security.installer.is_pending()
    assert not kernel.security.has_accounts()


def test_bootstrap_refuses_mismatched_passwords(kernel: Kernel) -> None:
    lines: list[str] = []
    code = run_terminal(
        kernel,
        read=_scripted(["admin_inicial"]),
        write=lines.append,
        read_secret=_install_reader(lines, [ADMIN_PASSWORD, "otra-contraseña-x"]),
    )
    # La terminal vuelve a pedir los datos sin gastar el código. Aquí la entrada se agota antes de
    # completar la instalación: eso es un cierre incompleto y devuelve 1.
    assert code == 1
    assert "Error: las contraseñas no coinciden" in lines
    assert not kernel.security.has_accounts()
    assert kernel.security.installer.is_pending()


def test_auditor_menu_hides_options_it_cannot_use(kernel: Kernel, admin: tuple[str, str]) -> None:
    kernel.security.create_account("auditor_prueba", ADMIN_PASSWORD, ["auditor"])
    lines: list[str] = []
    run_terminal(
        kernel,
        read=_scripted(["auditor_prueba", "4", "0"]),
        write=lines.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    menu = "\n".join(lines)
    assert "Estado del sistema" in menu
    assert "Cargar una versión" not in menu
    assert "Opción no disponible para su cuenta" in lines


def _interrumpido_tras(answers: Iterable[str]) -> Callable[[str], str]:
    """Lector que simula Ctrl+C cuando se agotan las respuestas, como haría una persona."""
    iterator = iter(answers)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise KeyboardInterrupt from None

    return read


def _sesiones_cerradas(kernel: Kernel) -> int:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT id FROM audit_events WHERE event_type = 'session.closed'"
    )
    return len(filas)


def test_una_entrada_cerrada_dentro_de_un_submenu_cierra_la_sesion(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    antes = _sesiones_cerradas(kernel)
    # «34» abre el submenú de pruebas HTTP; el fin de entrada llega dentro de él.
    code = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "34"]),
        write=lambda _line: None,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert code == 0
    assert _sesiones_cerradas(kernel) == antes + 1


def test_una_interrupcion_dentro_de_un_submenu_cierra_la_sesion(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    antes = _sesiones_cerradas(kernel)
    code = run_terminal(
        kernel,
        read=_interrumpido_tras([ADMIN_USER, "34"]),
        write=lambda _line: None,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert code == 0
    assert _sesiones_cerradas(kernel) == antes + 1


def test_una_interrupcion_en_el_login_sale_con_130_sin_traza(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # main() convierte la interrupción en un código de salida. run_terminal la propaga: la instalación
    # interrumpida queda pendiente y lo prueba test_primer_admin_verificacion.
    paradas: list[bool] = []

    class Plataforma:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            paradas.append(True)

    def interrumpida(_kernel: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(principal, "resolver_raiz", lambda _raiz: tmp_path)
    monkeypatch.setattr(principal, "Kernel", Plataforma)
    monkeypatch.setattr(principal, "RuntimeContext", lambda **_kwargs: None)
    monkeypatch.setattr(principal, "run_terminal", interrumpida)

    assert principal.main([], project_root=tmp_path) == 130
    assert paradas == [True]
