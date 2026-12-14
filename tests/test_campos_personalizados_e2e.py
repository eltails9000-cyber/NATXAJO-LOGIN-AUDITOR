"""Campos personalizados de extremo a extremo: declaración JSON → motor → servidor de laboratorio.

Las expectativas salen de la declaración del campo, y el servidor aplica reglas propias e independientes
(tests/laboratorio_http.py). Así una coincidencia prueba que el valor llega y se interpreta igual en ambos
lados; una divergencia aparece como FAIL.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.campos import casos_del_campo, valores_base_de
from natxajo_auditor.pruebas.esquema import cargar_formularios
from natxajo_auditor.pruebas.modelo import TipoCampo
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    Escenario,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)

RESPUESTA: dict[str, Any] = {
    "exito": ["Bienvenido"],
    "fallo": ["Credenciales incorrectas", "es obligatorio", "no es válido", "no es válida"],
    "bloqueo": [],
    "ruta_login": "/registro",
}

CAMPOS: list[dict[str, Any]] = [
    {
        "id": "edad",
        "nombre": "edad",
        "etiqueta": "Edad",
        "tipo": "numero",
        "obligatorio": True,
        "activo": True,
        "orden": 0,
        "minimo": "18",
        "maximo": "99",
    },
    {
        "id": "ciudad",
        "nombre": "ciudad",
        "etiqueta": "Ciudad",
        "tipo": "seleccion",
        "obligatorio": False,
        "activo": True,
        "orden": 1,
        "opciones": [
            {"valor": "a", "etiqueta": "Ciudad A"},
            {"valor": "b", "etiqueta": "Ciudad B"},
        ],
    },
    {
        "id": "acepta",
        "nombre": "acepta",
        "etiqueta": "Acepta condiciones",
        "tipo": "booleano",
        "obligatorio": False,
        "activo": True,
        "orden": 2,
    },
    {
        "id": "viejo",
        "nombre": "viejo",
        "etiqueta": "Campo desactivado",
        "tipo": "texto",
        "obligatorio": True,
        "activo": False,
        "orden": 3,
        "longitud_minima": 5,
    },
]


def formulario(
    metodo: str = "POST", ruta: str = "/registro", campos: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    entrada: dict[str, Any] = {
        "id": "registro",
        "tipo": "usuario_contrasena",
        "ruta": ruta,
        "campos": {"identidad": "usuario", "contrasena": "clave"},
        "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
        "extra": {},
        "respuesta": dict(RESPUESTA, ruta_login=ruta),
        "campos_personalizados": CAMPOS if campos is None else campos,
    }
    if metodo != "POST":
        entrada["metodo"] = metodo
    return {"version": 2, "formularios": [entrada]}


@pytest.fixture
def entorno(monkeypatch: pytest.MonkeyPatch) -> None:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)


@pytest.fixture
def arrancar(context: RuntimeContext, entorno: None) -> Iterator[Callable[..., Kernel]]:
    kernels: list[Kernel] = []

    def _crear(datos_formulario: dict[str, Any] | None) -> Kernel:
        escribir_configuracion(
            context.config_dir,
            formularios=datos_formulario,
            cuentas=CUENTAS_PRUEBA,
            limites=LIMITES_PRUEBA,
        )
        kernel = Kernel(context, password_iterations=1_000)
        kernel.start()
        install_administrator(kernel)
        kernels.append(kernel)
        return kernel

    yield _crear
    for kernel in kernels:
        kernel.stop()


def _token(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _suite(
    kernel: Kernel, lab: LaboratorioHttp, nombre: str, formulario_id: str = "registro"
) -> dict[str, Any]:
    token = _token(kernel)
    kernel.pruebas.registrar_objetivo(
        token, lab.origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    return kernel.pruebas.ejecutar_suite(
        token,
        suite=nombre,
        objetivo=lab.origen,
        formulario_id=formulario_id,
        cuentas=["a"],
        confirmed=True,
    )


def _por_caso(ejecucion: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["caso"]: r for r in ejecucion["resultados"]}


# ----- Extremo a extremo -----------------------------------------------------------------------


def test_los_casos_personalizados_se_ejecutan_y_el_servidor_coincide(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar(formulario())
    with LaboratorioHttp() as lab:
        ejecucion = _suite(kernel, lab, "custom-fields")

    resultados = ejecucion["resultados"]
    assert ejecucion["estado"] == "completada"
    assert resultados, "la matriz no generó casos"
    fallos = [(r["caso"], r["motivo"]) for r in resultados if r["resultado"] != "PASS"]
    assert fallos == []


def test_cada_campo_activo_genera_sus_casos_y_el_desactivado_no(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar(formulario())
    with LaboratorioHttp() as lab:
        ejecucion = _suite(kernel, lab, "custom-fields")

    ids = [r["caso"] for r in ejecucion["resultados"]]
    assert any(i.startswith("campo-edad-") for i in ids)
    assert any(i.startswith("campo-ciudad-") for i in ids)
    assert any(i.startswith("campo-acepta-") for i in ids)
    assert not any(i.startswith("campo-viejo-") for i in ids)


def test_los_valores_llegan_al_servidor_y_el_desactivado_nunca(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar(formulario())
    with LaboratorioHttp() as lab:
        _suite(kernel, lab, "custom-fields")
        recibidos = list(lab.campos_recibidos)

    assert recibidos
    assert all("viejo" not in campos for campos in recibidos)
    # El caso de edad válida envía exactamente la edad de prueba (la mínima del rango).
    assert any(
        campos.get("edad") == "18" and campos.get("usuario") == "prueba-a" for campos in recibidos
    )
    # Los campos opcionales omitidos no se envían como vacío.
    assert any("ciudad" not in campos and campos.get("edad") == "18" for campos in recibidos)


def test_un_servidor_que_ignora_los_campos_hace_fallar_los_obligatorios(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar(formulario())
    with LaboratorioHttp(Escenario(ignora_campos_personalizados=True)) as lab:
        ejecucion = _suite(kernel, lab, "custom-fields")

    por_caso = _por_caso(ejecucion)
    assert por_caso["campo-edad-obligatorio-ausente"]["resultado"] == "FAIL"
    assert por_caso["campo-edad-obligatorio-vacio"]["resultado"] == "FAIL"
    # Un opcional omitido que el servidor acepta sigue siendo PASS: la omisión no es un fallo.
    assert por_caso["campo-ciudad-opcional-omitido"]["resultado"] == "PASS"


def test_un_valor_de_seleccion_no_permitido_se_rechaza_en_el_servidor(
    arrancar: Callable[..., Kernel],
) -> None:
    kernel = arrancar(formulario())
    with LaboratorioHttp() as lab:
        ejecucion = _suite(kernel, lab, "custom-fields")

    caso = _por_caso(ejecucion)["campo-ciudad-opcion-no-permitida"]
    assert caso["esperado"] == "rechazada"
    assert caso["observado"] == "rechazada"
    assert caso["resultado"] == "PASS"


def test_metodo_get_con_credenciales_no_envia_nada(arrancar: Callable[..., Kernel]) -> None:
    # Un formulario GET con contraseña se rechaza antes de la primera solicitud: la contraseña
    # nunca llega a la URL ni al servidor objetivo.
    kernel = arrancar(formulario(metodo="GET", ruta="/buscar"))
    with LaboratorioHttp() as lab:
        with pytest.raises(ValidationError, match="GET enviaría la contraseña"):
            _suite(kernel, lab, "credentials")
        recibidas = list(lab.campos_recibidos)

    assert recibidas == []


def test_un_formulario_antiguo_sin_campos_sigue_funcionando(
    arrancar: Callable[..., Kernel],
) -> None:
    antiguo = {
        "version": 1,
        "formularios": [
            {
                "id": "registro",
                "tipo": "usuario_contrasena",
                "ruta": "/login",
                "campos": {"identidad": "usuario", "contrasena": "clave"},
                "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
                "extra": {},
                # Igual que el formulario de login original: el servidor exige el token de la página.
                "csrf": {"campo": "csrf_token", "pagina": "/login"},
                "respuesta": {
                    "exito": ["Bienvenido"],
                    "fallo": ["Credenciales incorrectas", "es obligatorio", "no es válido"],
                    "bloqueo": [],
                    "ruta_login": "/login",
                },
            }
        ],
    }
    kernel = arrancar(antiguo)
    with LaboratorioHttp() as lab:
        ejecucion = _suite(kernel, lab, "credentials")

    assert [r["resultado"] for r in ejecucion["resultados"]] == ["PASS", "PASS", "PASS"]


# ----- Línea base y sus casos (sin servidor) --------------------------------------------------


def test_la_linea_base_de_cada_tipo_es_valida_para_su_declaracion(tmp_path: Path) -> None:
    escribir_configuracion(
        tmp_path, formularios=formulario(), cuentas=CUENTAS_PRUEBA, limites=LIMITES_PRUEBA
    )
    formulario_cargado = cargar_formularios(tmp_path / "pruebas")["registro"]
    base = valores_base_de(formulario_cargado)

    assert base["edad"] == "18"
    assert base["ciudad"] is None
    assert base["acepta"] is None
    assert "viejo" not in base


def test_cada_tipo_tiene_sus_casos_y_la_omision_del_opcional_no_es_negativa() -> None:
    from natxajo_auditor.pruebas.campos import campos_activos, validar_valor
    from natxajo_auditor.pruebas.esquema import formularios_desde_datos

    cargado = formularios_desde_datos(formulario())["registro"]
    tipos_vistos: set[TipoCampo] = set()
    for campo in campos_activos(cargado):
        tipos_vistos.add(campo.tipo)
        casos = dict(casos_del_campo(campo))
        assert "valor-valido" in {s for s, _ in casos_del_campo(campo)}
        if not campo.obligatorio:
            # Un opcional omitido es válido por declaración: nunca se espera rechazado.
            assert validar_valor(campo, casos.get("opcional-omitido")).valido is True
            assert "obligatorio-ausente" not in casos
    assert tipos_vistos == {TipoCampo.NUMERO, TipoCampo.SELECCION, TipoCampo.BOOLEANO}
