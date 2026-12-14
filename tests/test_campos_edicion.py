"""Edición de formularios con campos personalizados a través del servicio.

Eliminar, reordenar, duplicar, desactivar y cambiar etiquetas se hacen guardando el formulario completo.
Cada guardado exige confirmación y reautenticación, deja auditoría sin valores de campos y conserva una
copia previa. Además, la contraseña de un formulario GET no aparece en resultados ni en informes.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.esquema import cargar_formularios
from natxajo_auditor.pruebas.matrices import generar_casos
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    CLAVE_A,
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)


def _campo(identificador: str, orden: int, **cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": identificador,
        "nombre": identificador,
        "etiqueta": identificador.capitalize(),
        "tipo": "texto",
        "obligatorio": False,
        "activo": True,
        "orden": orden,
    }
    base.update(cambios)
    return base


def _formulario(
    campos: list[dict[str, Any]], *, id_: str = "registro", metodo: str | None = None
) -> dict[str, Any]:
    entrada: dict[str, Any] = {
        "id": id_,
        "tipo": "usuario_contrasena",
        "ruta": "/registro",
        "campos": {"identidad": "usuario", "contrasena": "clave"},
        "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
        "extra": {},
        "respuesta": {
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/registro",
        },
        "campos_personalizados": campos,
    }
    if metodo is not None:
        entrada["metodo"] = metodo
    return entrada


@pytest.fixture
def entorno(monkeypatch: pytest.MonkeyPatch) -> None:
    # El servicio copia el entorno al construirse: las variables deben existir antes del kernel.
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)


@pytest.fixture
def plataforma(context: RuntimeContext, entorno: None) -> Iterator[Kernel]:
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


@pytest.fixture
def token(plataforma: Kernel) -> str:
    sesion = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)
    plataforma.security.reauthenticate(sesion, ADMIN_PASSWORD)
    return sesion


def _guardar(kernel: Kernel, token: str, datos: dict[str, Any], modo: str = "editar") -> None:
    kernel.pruebas.guardar_formulario(token, datos, modo=modo, confirmed=True)


def _cargados(kernel: Kernel) -> dict[str, Any]:
    return cargar_formularios(kernel.context.config_dir / "pruebas")


def _ids_casos(kernel: Kernel, formulario_id: str = "registro") -> list[str]:
    formulario = _cargados(kernel)[formulario_id]
    return [c.id for c in generar_casos("custom-fields", formulario, [("a", _credencial())])]


def _credencial() -> Any:
    from natxajo_auditor.pruebas.modelo import Credencial

    return Credencial(usuario="prueba-a", contrasena="clave-sintetica-a-0001")


# ----- Guardado: reautenticación, confirmación y auditoría ----------------------------------------


def test_guardar_sin_reautenticar_se_rechaza_y_no_escribe(plataforma: Kernel) -> None:
    sesion = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)

    with pytest.raises(AuthorizationError, match="reautentique"):
        plataforma.pruebas.guardar_formulario(
            sesion,
            _formulario([_campo("nombre", 0)]),
            modo="crear",
            confirmed=True,
        )
    assert not (plataforma.context.config_dir / "pruebas" / "formularios.json").exists()


def test_guardar_sin_confirmar_se_rechaza(plataforma: Kernel, token: str) -> None:
    with pytest.raises(AuthorizationError, match="confirmación"):
        plataforma.pruebas.guardar_formulario(
            token,
            _formulario([_campo("nombre", 0)]),
            modo="crear",
            confirmed=False,
        )
    assert not (plataforma.context.config_dir / "pruebas" / "formularios.json").exists()


def test_guardar_queda_auditado_sin_valores_de_campos(plataforma: Kernel, token: str) -> None:
    etiqueta_secreta = "dato-sensible-no-debe-auditarse"
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0, etiqueta=etiqueta_secreta)]),
        modo="crear",
    )

    eventos = plataforma.audit.events_of_type("pruebas.formulario_guardado")
    assert len(eventos) == 1
    assert eventos[0]["actor"] == ADMIN_USER
    assert eventos[0]["payload"]["formulario"] == "registro"
    assert eventos[0]["payload"]["accion"] == "creado"
    assert etiqueta_secreta not in json.dumps(eventos[0])
    assert CLAVE_A not in json.dumps(eventos[0])


def test_editar_crea_una_copia_previa_que_conserva_el_contenido_anterior(
    plataforma: Kernel, token: str
) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    archivo = plataforma.context.config_dir / "pruebas" / "formularios.json"
    antes = archivo.read_bytes()

    resultado = plataforma.pruebas.guardar_formulario(
        token,
        _formulario([_campo("nombre", 0, etiqueta="Nueva")]),
        modo="editar",
        confirmed=True,
    )

    copia = archivo.parent / str(resultado["respaldo"])
    assert copia.read_bytes() == antes


# ----- Eliminar, reordenar, duplicar, desactivar ------------------------------------------------


def test_eliminar_un_campo_al_guardar_sin_el_lo_quita_del_archivo_y_de_las_matrices(
    plataforma: Kernel, token: str
) -> None:
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("ciudad", 1)]),
        modo="crear",
    )
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]))

    ids = [c.id for c in _cargados(plataforma)["registro"].campos_personalizados]
    assert ids == ["nombre"]
    assert not any("ciudad" in caso_id for caso_id in _ids_casos(plataforma))


def test_reordenar_cambia_el_orden_de_los_casos(plataforma: Kernel, token: str) -> None:
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("ciudad", 1)]),
        modo="crear",
    )
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 1), _campo("ciudad", 0)]),
    )

    campos = _cargados(plataforma)["registro"].campos_personalizados
    assert [c.id for c in campos] == ["ciudad", "nombre"]
    casos = [c for c in _ids_casos(plataforma) if c.startswith("campo-")]
    assert casos[0].startswith("campo-ciudad-")


def test_orden_repetido_al_reordenar_se_rechaza_sin_tocar_el_archivo(
    plataforma: Kernel, token: str
) -> None:
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("ciudad", 1)]),
        modo="crear",
    )
    archivo = plataforma.context.config_dir / "pruebas" / "formularios.json"
    antes = archivo.read_bytes()

    with pytest.raises(ValidationError, match="mismo orden"):
        _guardar(
            plataforma,
            token,
            _formulario([_campo("nombre", 0), _campo("ciudad", 0)]),
        )
    assert archivo.read_bytes() == antes


def test_duplicar_exige_identificador_y_nombre_nuevos(plataforma: Kernel, token: str) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    archivo = plataforma.context.config_dir / "pruebas" / "formularios.json"
    antes = archivo.read_bytes()

    with pytest.raises(ValidationError, match="identificador de campo repetido"):
        _guardar(
            plataforma,
            token,
            _formulario([_campo("nombre", 0), _campo("nombre", 1, nombre="otro")]),
        )
    with pytest.raises(ValidationError, match="nombre de campo repetido"):
        _guardar(
            plataforma,
            token,
            _formulario([_campo("nombre", 0), _campo("copia", 1, nombre="nombre")]),
        )
    assert archivo.read_bytes() == antes

    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("copia", 1, nombre="copia")]),
    )
    ids = [c.id for c in _cargados(plataforma)["registro"].campos_personalizados]
    assert ids == ["nombre", "copia"]


def test_desactivar_conserva_el_campo_y_lo_saca_de_las_matrices(
    plataforma: Kernel, token: str
) -> None:
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("ciudad", 1, obligatorio=True)]),
        modo="crear",
    )
    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0), _campo("ciudad", 1, obligatorio=True, activo=False)]),
    )

    campos = _cargados(plataforma)["registro"].campos_personalizados
    assert [c.id for c in campos] == ["nombre", "ciudad"]
    assert campos[1].activo is False
    assert not any(c.startswith("campo-ciudad-") for c in _ids_casos(plataforma))


# ----- Identificadores estables ---------------------------------------------------------------


def test_cambiar_la_etiqueta_no_cambia_el_identificador_ni_los_casos(
    plataforma: Kernel, token: str
) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")
    antes = _ids_casos(plataforma)

    _guardar(
        plataforma,
        token,
        _formulario([_campo("nombre", 0, etiqueta="Nombre completo")]),
    )

    campo = _cargados(plataforma)["registro"].campos_personalizados[0]
    assert campo.id == "nombre"
    assert campo.etiqueta == "Nombre completo"
    assert _ids_casos(plataforma) == antes


def test_un_identificador_que_no_cumple_el_formato_se_rechaza(
    plataforma: Kernel, token: str
) -> None:
    with pytest.raises(ValidationError):
        _guardar(
            plataforma,
            token,
            _formulario([_campo("Con Espacios!", 0)]),
            modo="crear",
        )


# ----- Crear y editar formularios -------------------------------------------------------------


def test_crear_un_formulario_que_ya_existe_se_rechaza(plataforma: Kernel, token: str) -> None:
    _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")

    with pytest.raises(ValidationError, match="ya existe"):
        _guardar(plataforma, token, _formulario([_campo("nombre", 0)]), modo="crear")


def test_editar_un_formulario_inexistente_se_rechaza(plataforma: Kernel, token: str) -> None:
    with pytest.raises(ValidationError, match="no existe"):
        _guardar(plataforma, token, _formulario([_campo("nombre", 0)], id_="inexistente"))


# ----- GET: la contraseña no aparece en resultados ni informes ---------------------------------


@pytest.fixture
def con_formulario_get(plataforma: Kernel, token: str) -> None:
    """Formulario GET con sus campos en la consulta y cuentas sintéticas del laboratorio."""
    escribir_configuracion(
        plataforma.context.config_dir,
        formularios={
            "version": 2,
            "formularios": [
                {
                    "id": "registro",
                    "tipo": "usuario_contrasena",
                    "ruta": "/buscar",
                    "campos": {"identidad": "usuario", "contrasena": "clave"},
                    "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
                    "extra": {},
                    "respuesta": {
                        "exito": ["Bienvenido"],
                        "fallo": ["Credenciales incorrectas", "es obligatorio", "no es válida"],
                        "bloqueo": [],
                        "ruta_login": "/buscar",
                    },
                    "campos_personalizados": [_campo("nombre", 0)],
                    "metodo": "GET",
                }
            ],
        },
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )


def test_un_formulario_get_con_credenciales_no_llega_a_ejecutarse(
    plataforma: Kernel, token: str, con_formulario_get: None
) -> None:
    # El formulario se escribió a mano en el archivo, sin pasar por el editor: el motor lo rechaza igual.
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        with pytest.raises(ValidationError) as info:
            plataforma.pruebas.ejecutar_suite(
                token,
                suite="credentials",
                objetivo=lab.origen,
                formulario_id="registro",
                cuentas=["a"],
                confirmed=True,
            )
        peticiones = lab.peticiones

    assert CLAVE_A not in str(info.value)
    assert peticiones == 0
