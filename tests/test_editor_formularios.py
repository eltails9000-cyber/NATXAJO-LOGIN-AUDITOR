"""Editor de formularios: crear, editar, validar, previsualizar y guardar sin perder datos.

Cada prueba trabaja sobre un archivo formularios.json real dentro de una carpeta temporal. Las
comprobaciones de «no cambia» comparan bytes, no solo el resultado de la llamada.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.core.utilities import sha256_bytes
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import editor
from natxajo_auditor.pruebas.esquema import cargar_formularios, formulario_desde_datos
from natxajo_auditor.pruebas.modelo import SUITES
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import CLAVE_A, FORMULARIOS_PRUEBA, escribir_configuracion
from tests.soporte_plataforma import ENLACES

OPERADOR = "operador-editor"
CLAVE_OPERADOR = "contraseña-de-operador-editor-1"
AUTH = "Autorización escrita AUT-EDITOR"


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.accounts.create(OPERADOR, CLAVE_OPERADOR, roles=["operador"])
    escribir_configuracion(kernel.context.config_dir, formularios=FORMULARIOS_PRUEBA)
    return kernel


def _archivo(kernel: Kernel) -> Path:
    return kernel.context.config_dir / "pruebas" / "formularios.json"


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _formulario(**cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "nuevo",
        "tipo": "usuario_contrasena",
        "ruta": "/nuevo",
        "campos": {"identidad": "usuario", "contrasena": "clave"},
        "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
        "extra": {},
        "respuesta": {
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/nuevo",
        },
    }
    base.update(cambios)
    return base


def _bytes(kernel: Kernel) -> bytes:
    return _archivo(kernel).read_bytes()


def _copias(kernel: Kernel) -> list[Path]:
    return sorted(_archivo(kernel).parent.glob("formularios.json.*.bak*"))


# ----- Forma JSON y parser compartidos ---------------------------------------------------------


def test_cada_formulario_de_ejemplo_sobrevive_a_la_ida_y_vuelta() -> None:
    for datos in FORMULARIOS_PRUEBA["formularios"]:
        original = formulario_desde_datos(datos, "ejemplo")
        escrito = editor.a_datos(original)
        assert formulario_desde_datos(escrito, "ejemplo") == original


# ----- Crear y editar --------------------------------------------------------------------------


def test_crear_un_formulario_nuevo_lo_deja_cargable_y_conserva_la_copia(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)

    resultado = mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert resultado["accion"] == "creado"
    assert resultado["respaldo"] is not None
    assert _copias(mundo)[0].read_bytes() == antes
    cargados = cargar_formularios(mundo.context.config_dir / "pruebas")
    assert cargados["nuevo"].ruta == "/nuevo"


def test_editar_cambia_solo_el_formulario_indicado(mundo: Kernel) -> None:
    original = json.loads(_bytes(mundo))
    token = _admin(mundo)
    editado = _formulario(
        id="login",
        ruta="/login-v2",
        respuesta={
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": ["Demasiados intentos fallidos"],
            "ruta_login": "/login-v2",
        },
    )

    resultado = mundo.pruebas.guardar_formulario(token, editado, modo="editar", confirmed=True)

    nuevo = json.loads(_bytes(mundo))
    assert resultado["accion"] == "actualizado"
    otros_antes = [f for f in original["formularios"] if f["id"] != "login"]
    otros_despues = [f for f in nuevo["formularios"] if f["id"] != "login"]
    assert otros_despues == otros_antes
    assert next(f for f in nuevo["formularios"] if f["id"] == "login")["ruta"] == "/login-v2"


def test_la_copia_previa_es_exactamente_el_archivo_anterior(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)

    resultado = mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    copia = _copias(mundo)
    assert len(copia) == 1
    assert copia[0].read_bytes() == antes
    assert resultado["respaldo"] == copia[0].name


def test_dos_guardados_generan_dos_copias_distintas(mundo: Kernel) -> None:
    token = _admin(mundo)
    mundo.pruebas.guardar_formulario(token, _formulario(id="uno"), modo="crear", confirmed=True)
    mundo.pruebas.guardar_formulario(token, _formulario(id="dos"), modo="crear", confirmed=True)

    copias = _copias(mundo)
    assert len(copias) == 2
    assert copias[0].read_bytes() != copias[1].read_bytes()


def test_sin_archivo_previo_no_hay_copia_y_el_archivo_se_crea(mundo: Kernel) -> None:
    _archivo(mundo).unlink()
    token = _admin(mundo)

    resultado = mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert resultado["respaldo"] is None
    assert _copias(mundo) == []
    assert cargar_formularios(mundo.context.config_dir / "pruebas")["nuevo"].id == "nuevo"


def test_la_huella_registrada_coincide_con_el_contenido_real(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)

    resultado = mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert resultado["huella"] == sha256_bytes(_bytes(mundo))
    evento = mundo.audit.events_of_type("pruebas.formulario_guardado")[-1]["payload"]
    assert evento["huella_anterior"] == sha256_bytes(antes)
    assert evento["huella_nueva"] == resultado["huella"]
    assert evento["formulario"] == "nuevo"
    assert evento["accion"] == "creado"
    assert set(evento) == {
        "formulario",
        "accion",
        "respaldo",
        "huella_anterior",
        "huella_nueva",
    }


# ----- Rechazos: el archivo no cambia ----------------------------------------------------------


def test_crear_un_identificador_existente_se_rechaza_sin_tocar_nada(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)

    with pytest.raises(ValidationError, match="ya existe"):
        mundo.pruebas.guardar_formulario(
            token, _formulario(id="login"), modo="crear", confirmed=True
        )

    assert _bytes(mundo) == antes
    assert _copias(mundo) == []


def test_editar_un_identificador_inexistente_se_rechaza(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)

    with pytest.raises(ValidationError, match="no existe"):
        mundo.pruebas.guardar_formulario(
            token, _formulario(id="fantasma"), modo="editar", confirmed=True
        )

    assert _bytes(mundo) == antes


def test_un_modo_desconocido_se_rechaza(mundo: Kernel) -> None:
    token = _admin(mundo)
    with pytest.raises(ValidationError, match="modo no válido"):
        mundo.pruebas.guardar_formulario(token, _formulario(), modo="borrar", confirmed=True)


@pytest.mark.parametrize(
    "cambios",
    [
        {"tipo": "inventado"},
        {"ruta": "sin-barra"},
        {"id": "../fuera"},
        {"longitudes": {"identidad": [30, 2], "contrasena": [1, 64]}},
        {"extra": {"clave": "x"}},
        {"campo_desconocido": 1},
        {"tipo": "usuario_contrasena_mfa"},
        {"mfa": {"campo": "codigo", "ruta": "/v", "marcador": "Introduzca el código"}},
        {"respuesta": {"exito": [], "fallo": ["x"], "bloqueo": [], "ruta_login": "/nuevo"}},
    ],
)
def test_un_formulario_no_valido_no_modifica_el_archivo(
    mundo: Kernel, cambios: dict[str, Any]
) -> None:
    antes = _bytes(mundo)
    token = _admin(mundo)
    datos = _formulario(**cambios)

    with pytest.raises(ValidationError):
        mundo.pruebas.guardar_formulario(token, datos, modo="crear", confirmed=True)

    assert _bytes(mundo) == antes
    assert _copias(mundo) == []


def test_un_archivo_actual_invalido_no_se_sustituye(mundo: Kernel) -> None:
    _archivo(mundo).write_text("{no es json", encoding="utf-8")
    antes = _bytes(mundo)
    token = _admin(mundo)

    with pytest.raises(ValidationError, match="no es JSON válido"):
        mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert _bytes(mundo) == antes


@ENLACES
def test_un_enlace_simbolico_no_se_sustituye(mundo: Kernel, tmp_path: Path) -> None:
    destino = tmp_path / "destino.json"
    destino.write_text('{"version": 1, "formularios": []}', encoding="utf-8")
    _archivo(mundo).unlink()
    try:
        _archivo(mundo).symlink_to(destino)
    except OSError:
        pytest.skip("el sistema no permite crear enlaces simbólicos")
    token = _admin(mundo)

    with pytest.raises(ValidationError, match="enlace simbólico"):
        mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert destino.read_text(encoding="utf-8") == '{"version": 1, "formularios": []}'


def test_si_el_archivo_cambia_durante_la_edicion_no_se_sobrescribe(
    mundo: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    ruta = _archivo(mundo)
    token = _admin(mundo)
    cambiado = b'{"version": 1, "formularios": []}\n'
    escritura_real: Callable[[Path, bytes], None] = editor.atomic_write_bytes
    llamadas = {"n": 0}

    def provoca_cambio(path: Path, data: bytes) -> None:
        escritura_real(path, data)
        llamadas["n"] += 1
        if llamadas["n"] == 1:
            # Otro proceso modifica el archivo entre la lectura y el reemplazo.
            ruta.write_bytes(cambiado)

    monkeypatch.setattr(editor, "atomic_write_bytes", provoca_cambio)

    with pytest.raises(ValidationError, match="cambió durante la edición"):
        mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert ruta.read_bytes() == cambiado


# ----- Permisos y confirmación -----------------------------------------------------------------


def test_guardar_exige_reautenticacion_y_confirmacion(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    sin_reautenticar = mundo.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(AuthorizationError, match="reautentique"):
        mundo.pruebas.guardar_formulario(
            sin_reautenticar, _formulario(), modo="crear", confirmed=True
        )
    reautenticado = _admin(mundo)
    with pytest.raises(AuthorizationError, match="confirmación"):
        mundo.pruebas.guardar_formulario(
            reautenticado, _formulario(), modo="crear", confirmed=False
        )
    assert _bytes(mundo) == antes


def test_un_operador_puede_leer_pero_no_guardar(mundo: Kernel) -> None:
    antes = _bytes(mundo)
    token = mundo.security.login(OPERADOR, CLAVE_OPERADOR)
    mundo.security.reauthenticate(token, CLAVE_OPERADOR)

    with pytest.raises(AuthorizationError):
        mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    assert _bytes(mundo) == antes


# ----- Vista previa ----------------------------------------------------------------------------


def test_la_vista_previa_no_abre_ninguna_conexion(
    mundo: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def prohibido(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("la vista previa no debe abrir conexiones")

    monkeypatch.setattr(socket, "create_connection", prohibido)
    token = _admin(mundo)

    resultado = mundo.pruebas.previsualizar_formulario(token, _formulario())

    assert resultado["sin_envio"] is True
    assert set(resultado["casos_por_suite"]) == set(SUITES)
    assert resultado["casos_por_suite"]["validation"] > 0


def test_la_vista_previa_no_muestra_contrasenas(mundo: Kernel) -> None:
    token = _admin(mundo)
    resultado = mundo.pruebas.previsualizar_formulario(token, _formulario())
    texto = json.dumps(resultado, ensure_ascii=False)
    assert "vista-sin-envio" not in texto
    assert CLAVE_A not in texto
    assert resultado["solicitud"]["campos"]["clave"] == "<contraseña de la variable de entorno>"


def test_la_vista_previa_muestra_el_segundo_factor(mundo: Kernel) -> None:
    token = _admin(mundo)
    datos = _formulario(
        id="mfa-nuevo",
        tipo="usuario_contrasena_mfa",
        mfa={"campo": "codigo", "ruta": "/verificar", "marcador": "Introduzca el código"},
    )

    resultado = mundo.pruebas.previsualizar_formulario(token, datos)

    assert resultado["solicitud"]["segundo_factor"] == {
        "campo": "codigo",
        "ruta": "/verificar",
    }


def test_la_vista_previa_rechaza_un_formulario_invalido(mundo: Kernel) -> None:
    token = _admin(mundo)
    with pytest.raises(ValidationError):
        mundo.pruebas.previsualizar_formulario(token, _formulario(tipo="inventado"))


# ----- Campos adicionales y compatibilidad -----------------------------------------------------


def test_csrf_y_mfa_se_guardan_y_se_recuperan_completos(mundo: Kernel) -> None:
    token = _admin(mundo)
    datos = _formulario(
        id="mfa-completo",
        tipo="usuario_contrasena_mfa",
        csrf={"campo": "csrf_token", "pagina": "/login"},
        mfa={"campo": "codigo", "ruta": "/verificar", "marcador": "Introduzca el código"},
    )

    mundo.pruebas.guardar_formulario(token, datos, modo="crear", confirmed=True)

    detalle = mundo.pruebas.formulario(token, "mfa-completo")
    assert detalle["mfa"] == {
        "campo": "codigo",
        "ruta": "/verificar",
        "marcador": "Introduzca el código",
    }
    cargado = cargar_formularios(mundo.context.config_dir / "pruebas")["mfa-completo"]
    assert cargado.csrf is not None and cargado.csrf.pagina == "/login"


def test_los_formularios_anteriores_siguen_cargando_igual(mundo: Kernel) -> None:
    carpeta = mundo.context.config_dir / "pruebas"
    antes = cargar_formularios(carpeta)
    token = _admin(mundo)

    mundo.pruebas.guardar_formulario(token, _formulario(), modo="crear", confirmed=True)

    despues = cargar_formularios(carpeta)
    for identificador, formulario in antes.items():
        assert despues[identificador] == formulario
