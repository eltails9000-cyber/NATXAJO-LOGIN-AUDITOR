"""Clave de recuperación desde la CLI, la terminal y su archivo, y el aviso de la interfaz web.

El recorrido principal pasa por main(), el punto de entrada real. Nunca toca storage/natxajo.db.
"""

from __future__ import annotations

import io
import json
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

import pytest

from natxajo_auditor.core.clave_recuperacion import CLAVE_EN_TEXTO, generar_clave
from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces import archivo_clave
from natxajo_auditor.interfaces.archivo_clave import ArchivoReservado, leer_clave
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.main import main
from tests.conftest import ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui

# Solo ASCII: así las mismas pruebas valen en Windows por la entrada estándar.
CLAVE_ADMIN = "contrasena-inicial-del-admin-1"
NUEVA = "contrasena-nueva-del-admin-9"
OPERADOR = "operador_acme"

Natxajo = Callable[..., tuple[int, str, str]]


@pytest.fixture
def instalacion(tmp_path: Path) -> RuntimeContext:
    """Plataforma ya instalada y parada, en una carpeta propia: queda sitio fuera de ella para la clave."""
    contexto = RuntimeContext(project_root=tmp_path / "NATXAJO")
    contexto.project_root.mkdir()
    kernel = Kernel(contexto, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel, password=CLAVE_ADMIN)
    kernel.security.create_account(OPERADOR, CLAVE_ADMIN, ["operador"])
    kernel.stop()
    return contexto


@pytest.fixture
def natxajo(
    instalacion: RuntimeContext,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> Natxajo:
    def ejecutar(*argv: str, entrada: Iterable[str] = ()) -> tuple[int, str, str]:
        monkeypatch.setattr("sys.stdin", io.StringIO("".join(f"{linea}\n" for linea in entrada)))
        orden = ["recuperacion", "clave", *argv, "--contrasena-desde-entrada"]
        if "--usuario" not in argv:
            orden += ["--usuario", ADMIN_USER]
        codigo = main(orden, project_root=instalacion.project_root)
        texto = capsys.readouterr()
        return codigo, texto.out, texto.err

    return ejecutar


# --- CLI --------------------------------------------------------------------------------------------


def test_recorrido_completo_con_archivo_desde_el_punto_de_entrada(
    natxajo: Natxajo, tmp_path: Path
) -> None:
    archivo = tmp_path / "mi clave ñandú.txt"
    codigo, salida, errores = natxajo("estado", entrada=[CLAVE_ADMIN])
    assert codigo == 0, errores
    assert "único administrador" in salida

    codigo, salida, errores = natxajo(
        "generar", "--archivo", str(archivo), "--confirmar", entrada=[CLAVE_ADMIN]
    )
    assert codigo == 0, errores
    clave = leer_clave(archivo)
    assert clave not in salida + errores
    if sys.platform != "win32":
        assert archivo.stat().st_mode & 0o077 == 0

    ensayo = ("comprobar", "--archivo", str(archivo), "--confirmar")
    assert natxajo(*ensayo, entrada=[CLAVE_ADMIN])[0] == 0

    uso = ("usar", "--archivo", str(archivo))
    codigo, salida, errores = natxajo(*uso, entrada=[NUEVA, NUEVA])
    assert codigo == 0, errores
    assert "genere otra" in salida
    assert clave not in salida + errores

    # Repetirla se rechaza, la contraseña anterior ya no entra y la nueva sí.
    codigo, _, errores = natxajo(*uso, entrada=["otra-contrasena-distinta-1"] * 2)
    assert codigo == 3
    assert "no es válida" in errores
    assert natxajo("estado", entrada=[CLAVE_ADMIN])[0] == 3
    codigo, salida, _ = natxajo("estado", "--json", entrada=[NUEVA])
    assert codigo == 0
    assert json.loads(salida)["activa"] is False


def test_sin_archivo_la_clave_se_muestra_una_vez_y_se_pide_al_usarla(natxajo: Natxajo) -> None:
    codigo, salida, errores = natxajo(
        "generar", "--vigencia", "30", "--confirmar", entrada=[CLAVE_ADMIN]
    )
    assert codigo == 0, errores
    [clave] = CLAVE_EN_TEXTO.findall(salida)
    assert clave not in natxajo("estado", entrada=[CLAVE_ADMIN])[1]
    codigo, _, errores = natxajo("usar", entrada=[clave.lower(), NUEVA, NUEVA])
    assert codigo == 0, errores


def test_contrasenas_distintas_o_clave_mal_copiada_no_gastan_nada(natxajo: Natxajo) -> None:
    _, salida, _ = natxajo("generar", "--confirmar", entrada=[CLAVE_ADMIN])
    [clave] = CLAVE_EN_TEXTO.findall(salida)
    assert natxajo("usar", entrada=[clave, NUEVA, NUEVA + "x"])[0] == 2
    codigo, _, errores = natxajo("usar", entrada=[clave[:-1], NUEVA, NUEVA])
    assert codigo == 2
    assert "mal escrita" in errores
    assert natxajo("usar", entrada=[clave, NUEVA, NUEVA])[0] == 0


def test_la_cli_exige_confirmar_y_ser_administrador(natxajo: Natxajo, tmp_path: Path) -> None:
    archivo = tmp_path / "clave.txt"
    destino = ("--archivo", str(archivo))
    assert natxajo("generar", *destino, entrada=[CLAVE_ADMIN])[0] == 2
    codigo, _, _ = natxajo(
        "generar", *destino, "--confirmar", "--usuario", OPERADOR, entrada=[CLAVE_ADMIN]
    )
    assert codigo == 3
    # El archivo reservado se quita cuando la clave no llega a generarse.
    assert not archivo.exists()


def test_revocar_desde_la_cli(natxajo: Natxajo) -> None:
    _, salida, _ = natxajo("generar", "--confirmar", entrada=[CLAVE_ADMIN])
    [clave] = CLAVE_EN_TEXTO.findall(salida)
    assert natxajo("revocar", "--confirmar", entrada=[CLAVE_ADMIN])[0] == 0
    assert natxajo("usar", entrada=[clave, NUEVA, NUEVA])[0] == 3
    codigo, _, _ = natxajo("comprobar", "--confirmar", entrada=[CLAVE_ADMIN, clave])
    assert codigo == 1


def test_si_el_archivo_falla_al_escribir_la_clave_se_muestra(
    natxajo: Natxajo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """La clave anterior ya está anulada: callar el fallo dejaría la cuenta sin ninguna."""

    def lleno(self: ArchivoReservado, *_args: str) -> None:
        raise OSError("disco lleno")

    monkeypatch.setattr(archivo_clave.ArchivoReservado, "escribir", lleno)
    codigo, salida, _ = natxajo(
        "generar", "--archivo", str(tmp_path / "x.txt"), "--confirmar", entrada=[CLAVE_ADMIN]
    )
    assert codigo == 4
    assert len(CLAVE_EN_TEXTO.findall(salida)) == 1


# --- archivo ------------------------------------------------------------------------------------------


def test_no_se_guarda_dentro_de_la_plataforma_ni_sobrescribe(tmp_path: Path) -> None:
    raiz = tmp_path / "NATXAJO"
    (raiz / "storage").mkdir(parents=True)
    for ruta in (
        raiz / "clave.txt",
        raiz / "storage" / "clave.txt",
        tmp_path / "otra" / ".." / "NATXAJO" / "clave.txt",
    ):
        with pytest.raises(ValidationError, match="dentro de la carpeta"):
            ArchivoReservado(ruta, raiz)
    with pytest.raises(ValidationError, match="no existe"):
        ArchivoReservado(tmp_path / "sin carpeta" / "clave.txt", raiz)
    existente = tmp_path / "existente.txt"
    existente.write_text("no tocar", encoding="utf-8")
    with pytest.raises(ValidationError, match="no se sobrescribe"):
        ArchivoReservado(existente, raiz)
    assert existente.read_text(encoding="utf-8") == "no tocar"


@pytest.mark.skipif(sys.platform == "win32", reason="crear enlaces exige permisos en Windows")
def test_un_enlace_externo_que_apunta_a_la_plataforma_se_rechaza(tmp_path: Path) -> None:
    raiz = tmp_path / "NATXAJO"
    raiz.mkdir()
    (tmp_path / "atajo").symlink_to(raiz, target_is_directory=True)
    with pytest.raises(ValidationError, match="dentro de la carpeta"):
        ArchivoReservado(tmp_path / "atajo" / "clave.txt", raiz)


@pytest.mark.parametrize("codificacion", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_lee_la_clave_aunque_el_archivo_se_guarde_con_otra_codificacion(
    tmp_path: Path, codificacion: str
) -> None:
    clave = generar_clave()
    ruta = tmp_path / "clave.txt"
    ruta.write_bytes(f"Contraseña: no\r\nClave: {clave}\r\n".encode(codificacion))
    assert leer_clave(ruta) == clave


@pytest.mark.parametrize(
    "contenido", [b"", b"sin clave", b"x" * 10_000, f"{generar_clave()} {generar_clave()}".encode()]
)
def test_un_archivo_sin_una_unica_clave_se_rechaza(tmp_path: Path, contenido: bytes) -> None:
    ruta = tmp_path / "clave.txt"
    ruta.write_bytes(contenido)
    with pytest.raises(ValidationError):
        leer_clave(ruta)
    with pytest.raises(ValidationError, match="no se puede leer"):
        leer_clave(tmp_path / "no existe.txt")


# --- terminal --------------------------------------------------------------------------------------------


def _guion(respuestas: Iterable[str]) -> Callable[[str], str]:
    pendientes = iter(respuestas)

    def leer(_pregunta: str) -> str:
        try:
            return next(pendientes)
        except StopIteration:
            raise EOFError from None

    return leer


def _terminal(contexto: RuntimeContext, respuestas: list[str], secretos: list[str]) -> str:
    kernel = Kernel(contexto, password_iterations=1_000)
    kernel.start()
    lineas: list[str] = []
    try:
        run_terminal(
            kernel, read=_guion(respuestas), read_secret=_guion(secretos), write=lineas.append
        )
    finally:
        kernel.stop()
    return "\n".join(lineas)


def test_recorrido_completo_en_la_terminal(instalacion: RuntimeContext) -> None:
    texto = _terminal(
        instalacion,
        [ADMIN_USER, "17", "38", "g", "sí", "", "", "0"],
        [CLAVE_ADMIN, CLAVE_ADMIN],
    )
    assert "Use la opción 38" in texto
    [clave] = CLAVE_EN_TEXTO.findall(texto)

    texto = _terminal(
        instalacion, [ADMIN_USER, "17", "38", "c", "sí", "0"], [CLAVE_ADMIN, CLAVE_ADMIN, clave]
    )
    assert "La clave es válida. No se ha gastado." in texto
    assert "Use la opción 38" not in texto

    # Usuario vacío, cuenta, «sí tengo la clave»; después entra con la contraseña nueva.
    texto = _terminal(
        instalacion, ["", ADMIN_USER, "sí", ADMIN_USER, "0"], [clave, NUEVA, NUEVA, NUEVA]
    )
    assert "Contraseña cambiada" in texto
    assert "genere otra" in texto
    assert f"Sesión: {ADMIN_USER}" in texto
    assert "no tiene clave de recuperación" in texto.lower()
    assert clave not in texto


def test_la_terminal_guarda_en_archivo_y_anula(instalacion: RuntimeContext, tmp_path: Path) -> None:
    archivo = tmp_path / "clave.txt"
    texto = _terminal(
        instalacion,
        [ADMIN_USER, "17", "38", "g", "sí", "90", str(archivo), "38", "a", "sí", "0"],
        [CLAVE_ADMIN, CLAVE_ADMIN],
    )
    clave = leer_clave(archivo)
    assert clave not in texto
    assert "Clave de recuperación anulada" in texto
    texto = _terminal(instalacion, ["", ADMIN_USER, "sí"], [clave, NUEVA, NUEVA])
    assert "no es válida" in texto


def test_la_terminal_exige_reautenticar_y_no_ofrece_la_opcion_a_un_operador(
    instalacion: RuntimeContext,
) -> None:
    texto = _terminal(instalacion, [ADMIN_USER, "38", "g", "sí", "0"], [CLAVE_ADMIN])
    assert "reautentique la sesión" in texto
    texto = _terminal(instalacion, [OPERADOR, "38", "0"], [CLAVE_ADMIN])
    assert "Mi clave de recuperación" not in texto
    assert "Opción no disponible" in texto
    assert "Aviso" not in texto


# --- interfaz web --------------------------------------------------------------------------------------


def test_la_web_solo_avisa_a_quien_le_corresponde(kernel: Kernel) -> None:
    install_administrator(kernel, password=CLAVE_ADMIN)
    kernel.security.companies.create("acme", "Acme S.A.")
    kernel.security.create_account("admin_acme", CLAVE_ADMIN, ["administrador"], company_id="acme")

    def aviso(usuario: str) -> object:
        cliente = ClienteGui(GuiApp(kernel, PORT))
        assert cliente.entrar(usuario, CLAVE_ADMIN).estado == 200
        return cliente.pedir("GET", "/api/recuperaciones").datos["aviso_propio"]

    assert "único administrador" in str(aviso(ADMIN_USER))
    assert aviso("admin_acme") is None
    token = kernel.security.login(ADMIN_USER, CLAVE_ADMIN)
    kernel.security.reauthenticate(token, CLAVE_ADMIN)
    kernel.security.generate_recovery_key(token, dias=365, confirmed=True)
    assert aviso(ADMIN_USER) is None
    with pytest.raises(AuthorizationError):
        kernel.security.recover_with_key(ADMIN_USER, generar_clave(), NUEVA)
