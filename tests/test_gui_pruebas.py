"""Página Pruebas de la interfaz: lectura por rol, plataforma, confirmación, trabajos y entradas.

Las pruebas llaman a GuiApp.handle con ClienteGui, sin abrir sockets. Los trabajos corren de verdad
en sus hilos y contra el servidor de laboratorio en 127.0.0.1, así que el motor envía solicitudes
reales. Todas las cuentas y contraseñas son sintéticas.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest

from natxajo_auditor.core import credenciales
from natxajo_auditor.core.utilities import to_iso, utc_now
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.modelo import Resultado, ResultadoCaso
from natxajo_auditor.pruebas.repositorio import RepositorioPruebas
from natxajo_auditor.pruebas.servicio import PruebasService
from natxajo_auditor.security.accounts import DISABLED
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.gui_cliente import PORT, ClienteGui, Respuesta
from tests.laboratorio_http import CLAVE_A, CLAVE_B, Escenario, LaboratorioHttp

# Contraseña sintética común a las cuentas de prueba de esta página.
CLAVE = "contraseña-de-prueba-7"
ORIGEN_HUERFANO = "http://127.0.0.1:9"
PLAZO_S = 60.0


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


@pytest.fixture
def app(plataforma: Kernel) -> Iterator[GuiApp]:
    gui = GuiApp(plataforma, PORT)
    yield gui
    # Espera a los trabajos que sigan en curso: ninguno debe escribir cuando la prueba termina.
    gui.cerrar()


@pytest.fixture
def cuentas(plataforma: Kernel) -> None:
    seguridad = plataforma.security
    seguridad.create_account("operador_prueba", CLAVE, ["operador"])
    seguridad.create_account("auditor_prueba", CLAVE, ["auditor"])
    seguridad.create_account("admin_segundo", CLAVE, ["administrador"])
    seguridad.companies.create("acme", "Acme S.A.")
    seguridad.create_account("admin_acme", CLAVE, ["administrador"], "acme")
    seguridad.create_account("auditor_acme", CLAVE, ["auditor"], "acme")


def entrar(app: GuiApp, usuario: str, contrasena: str = CLAVE) -> ClienteGui:
    cliente = ClienteGui(app)
    respuesta = cliente.entrar(usuario, contrasena)
    assert respuesta.estado == 200, respuesta.cuerpo
    return cliente


def reautenticar(cliente: ClienteGui, contrasena: str = CLAVE) -> None:
    respuesta = cliente.pedir("POST", "/api/sesion/reautenticar", datos={"contrasena": contrasena})
    assert respuesta.estado == 200, respuesta.cuerpo


@pytest.fixture
def admin(app: GuiApp, plataforma: Kernel) -> ClienteGui:
    cliente = entrar(app, ADMIN_USER, ADMIN_PASSWORD)
    reautenticar(cliente, ADMIN_PASSWORD)
    return cliente


def registrar_objetivo(cliente: ClienteGui, origen: str, *, confirmado: bool = True) -> Respuesta:
    return cliente.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo",
        datos={
            "origen": origen,
            "autorizacion": "Laboratorio local: propietario de prueba",
            "confirmado": confirmado,
        },
    )


def plan(
    origen: str,
    *,
    tipo: str = "suite",
    nombre: str = "validation",
    formulario: str = "login",
    cuentas: list[object] | None = None,
    confirmado: bool = True,
    **extra: object,
) -> dict[str, object]:
    return {
        "tipo": tipo,
        "nombre": nombre,
        "formulario": formulario,
        "objetivo": origen,
        "cuentas": ["a"] if cuentas is None else cuentas,
        "confirmado": confirmado,
        **extra,
    }


def ejecutar(cliente: ClienteGui, datos: dict[str, object]) -> Respuesta:
    return cliente.pedir("POST", "/api/acciones/pruebas/ejecutar", datos=datos)


def esperar(
    cliente: ClienteGui,
    trabajo: str,
    condicion: Callable[[dict[str, Any]], bool] = lambda e: e["estado"] != "en_curso",
) -> dict[str, Any]:
    fin = time.monotonic() + PLAZO_S
    while True:
        estado = cliente.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}").datos
        if condicion(estado):
            return estado
        if time.monotonic() > fin:
            pytest.fail(f"el trabajo no llegó a la condición esperada: {estado}")
        time.sleep(0.05)


def ejecucion_de(cliente: ClienteGui, run_id: str) -> dict[str, Any]:
    respuesta = cliente.pedir("GET", f"/api/pruebas/ejecucion?run={run_id}")
    assert respuesta.estado == 200, respuesta.cuerpo
    return respuesta.datos


def historial_de(cliente: ClienteGui) -> list[dict[str, Any]]:
    return cliente.pedir("GET", "/api/pruebas").datos["historial"]


def _cuantas_ejecuciones(kernel: Kernel) -> int:
    filas = kernel.services.fetch(DATABASE).fetchall("SELECT COUNT(*) FROM http_runs")
    return int(filas[0][0])


def _resultado(posicion: int) -> ResultadoCaso:
    return ResultadoCaso(
        posicion=posicion,
        caso_id=f"caso-{posicion}",
        formulario_id="login",
        tipo="login",
        cuenta="a",
        resultado=Resultado.PASS,
        esperado="ACEPTADA",
        observado="ACEPTADA",
        codigo_http=302,
        duracion_ms=5,
        motivo="prueba",
    )


def _ejecucion_huerfana(kernel: Kernel, resultados: int, solicitudes: int) -> str:
    """Deja una ejecución en curso, como la dejaría un proceso que se detuvo sin cerrarla."""
    run_id = str(uuid.uuid4())
    database = kernel.services.fetch(DATABASE)
    repo = RepositorioPruebas(database)
    with database.transaction() as conexion:
        repo.registrar_objetivo(conexion, ORIGEN_HUERFANO, ADMIN_USER, "2026-11-27T09:00:00Z")
        repo.abrir_ejecucion(
            conexion,
            run_id=run_id,
            suite="validation",
            origen=ORIGEN_HUERFANO,
            esquema_sha256="0" * 64,
            usuario=ADMIN_USER,
            iniciado_en="2026-11-27T10:00:00Z",
            casos=6,
        )
    for posicion in range(1, resultados + 1):
        with database.transaction() as conexion:
            repo.registrar_resultado(conexion, run_id, _resultado(posicion))
    with database.transaction() as conexion:
        repo.progreso(conexion, run_id, solicitudes)
    return run_id


# ----- Lectura por rol --------------------------------------------------------------------------


@pytest.mark.parametrize("usuario", ["operador_prueba", "auditor_prueba"])
def test_operador_y_auditor_leen_la_pagina(app: GuiApp, cuentas: None, usuario: str) -> None:
    cliente = entrar(app, usuario)

    respuesta = cliente.pedir("GET", "/api/pruebas")

    assert respuesta.estado == 200
    assert {"formularios", "cuentas", "objetivos", "historial", "catalogo"} <= set(respuesta.datos)
    assert cliente.pedir("GET", "/api/pruebas/validacion?formulario=login").estado == 200


@pytest.mark.parametrize("usuario", ["operador_prueba", "auditor_prueba"])
def test_operador_y_auditor_no_registran_objetivos_ni_ejecutan(
    app: GuiApp, cuentas: None, usuario: str
) -> None:
    cliente = entrar(app, usuario)
    reautenticar(cliente)
    with LaboratorioHttp() as lab:
        registro = registrar_objetivo(cliente, lab.origen)
        ejecucion = ejecutar(cliente, plan(lab.origen))
        # El permiso se comprueba antes que el plan: un plan erróneo tampoco da una respuesta de
        # validación a quien no puede ejecutar.
        ejecucion_erronea = ejecutar(cliente, plan(lab.origen, nombre="no_existe"))

    assert (registro.estado, registro.codigo) == (403, "sin_permiso")
    assert (ejecucion.estado, ejecucion.codigo) == (403, "sin_permiso")
    assert (ejecucion_erronea.estado, ejecucion_erronea.codigo) == (403, "sin_permiso")


@pytest.mark.parametrize("usuario", ["operador_prueba", "auditor_prueba"])
def test_operador_y_auditor_no_exportan_informes(app: GuiApp, cuentas: None, usuario: str) -> None:
    cliente = entrar(app, usuario)
    respuesta = cliente.pedir(
        "POST",
        "/api/acciones/pruebas/exportar",
        datos={"run": str(uuid.uuid4()), "formato": "json"},
    )
    assert (respuesta.estado, respuesta.codigo) == (403, "sin_permiso")


def test_el_administrador_registra_y_la_lista_refleja_el_alta(
    admin: ClienteGui, plataforma: Kernel
) -> None:
    with LaboratorioHttp() as lab:
        registro = registrar_objetivo(admin, lab.origen)
        objetivos = admin.pedir("GET", "/api/pruebas").datos["objetivos"]

    assert registro.estado == 200
    assert registro.datos["origen"] == lab.origen
    assert [o["origen"] for o in objetivos] == [lab.origen]


# ----- Plataforma: las cuentas de empresa no ven ni ejecutan pruebas ----------------------------


@pytest.mark.parametrize(
    ("usuario", "codigo_registro"), [("admin_acme", "ambito"), ("auditor_acme", "sin_permiso")]
)
def test_cuenta_de_empresa_queda_denegada_en_todo_lo_de_plataforma(
    app: GuiApp, cuentas: None, usuario: str, codigo_registro: str
) -> None:
    cliente = entrar(app, usuario)
    reautenticar(cliente)
    with LaboratorioHttp() as lab:
        lecturas = [
            cliente.pedir("GET", "/api/pruebas"),
            cliente.pedir("GET", "/api/pruebas/validacion?formulario=login"),
            cliente.pedir("GET", f"/api/pruebas/ejecucion?run={uuid.uuid4()}"),
        ]
        registro = registrar_objetivo(cliente, lab.origen)
        ejecucion = ejecutar(cliente, plan(lab.origen))
        trabajo = cliente.pedir("GET", f"/api/pruebas/trabajo?id={uuid.uuid4()}")
        lab_peticiones = lab.peticiones

    for lectura in lecturas:
        assert (lectura.estado, lectura.codigo) == (403, "solo_plataforma")
    assert (registro.estado, registro.codigo) == (403, codigo_registro)
    # Ejecutar pasa primero por las lecturas del catálogo, que ya deniegan el ámbito de empresa.
    assert ejecucion.estado == 403
    assert ejecucion.codigo in {"ambito", "sin_permiso"}
    assert trabajo.estado == 404
    assert lab_peticiones == 0


# ----- Confirmación y reautenticación -----------------------------------------------------------


def test_sin_confirmacion_se_rechaza_antes_de_tocar_nada(
    admin: ClienteGui, plataforma: Kernel
) -> None:
    denegadas = len(plataforma.audit.events_of_type("operation.denied"))
    with LaboratorioHttp() as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        registro = registrar_objetivo(admin, "http://127.0.0.1:9", confirmado=False)
        ejecucion = ejecutar(admin, plan(lab.origen, confirmado=False))
        objetivos = admin.pedir("GET", "/api/pruebas").datos["objetivos"]
        peticiones = lab.peticiones

    assert (registro.estado, registro.codigo) == (403, "confirmacion_requerida")
    assert (ejecucion.estado, ejecucion.codigo) == (403, "confirmacion_requerida")
    assert [o["origen"] for o in objetivos] == [lab.origen]
    assert _cuantas_ejecuciones(plataforma) == 0
    assert peticiones == 0
    assert len(plataforma.audit.events_of_type("operation.denied")) == denegadas + 2


def test_sin_reautenticacion_reciente_se_rechaza(
    app: GuiApp, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    cliente = entrar(app, ADMIN_USER, ADMIN_PASSWORD)
    with LaboratorioHttp() as lab:
        registro = registrar_objetivo(cliente, lab.origen)
        ejecucion = ejecutar(cliente, plan(lab.origen))
        assert (registro.estado, registro.codigo) == (403, "reautenticacion_requerida")
        assert (ejecucion.estado, ejecucion.codigo) == (403, "reautenticacion_requerida")
        assert _cuantas_ejecuciones(plataforma) == 0

        reautenticar(cliente, ADMIN_PASSWORD)
        assert registrar_objetivo(cliente, lab.origen).estado == 200

        # Pasados cinco minutos la reautenticación ya no vale.
        ahora = utc_now()
        monkeypatch.setattr(
            plataforma.security.sessions, "_clock", lambda: ahora + timedelta(minutes=6)
        )
        caducada = ejecutar(cliente, plan(lab.origen))
    assert (caducada.estado, caducada.codigo) == (403, "reautenticacion_requerida")


# ----- Ciclo de un trabajo ----------------------------------------------------------------------


def test_ciclo_completo_de_un_trabajo(admin: ClienteGui, plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        inicio = ejecutar(admin, plan(lab.origen))
        assert inicio.estado == 200
        estado = esperar(admin, inicio.datos["trabajo"])

    assert estado["estado"] == "completado"
    assert estado["error"] is None
    resultado = estado["resultado"]
    assert resultado["estado"] == "completada"
    assert estado["run_id"] == resultado["id"]
    assert [r["resultado"] for r in resultado["resultados"]] == ["PASS"] * 6
    assert historial_de(admin)[0]["id"] == resultado["id"]


def test_el_progreso_se_ve_mientras_el_trabajo_corre(admin: ClienteGui) -> None:
    observados: list[tuple[str, int]] = []

    def observar(estado: dict[str, Any]) -> bool:
        if estado["run_id"] is not None:
            ejecucion = ejecucion_de(admin, estado["run_id"])
            observados.append((estado["estado"], len(ejecucion["resultados"])))
        return estado["estado"] != "en_curso"

    with LaboratorioHttp(Escenario(retardo_s=0.15)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        esperar(admin, trabajo, observar)

    assert any(estado == "en_curso" and 0 < n < 6 for estado, n in observados)
    assert observados[-1] == ("completado", 6)


def test_cancelar_conserva_lo_evaluado_y_deja_de_enviar(
    admin: ClienteGui, plataforma: Kernel
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.3)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        run_id = esperar(
            admin,
            trabajo,
            lambda e: (
                e["run_id"] is not None and len(ejecucion_de(admin, e["run_id"])["resultados"]) >= 1
            ),
        )["run_id"]
        antes_resultados = len(ejecucion_de(admin, run_id)["resultados"])
        antes_peticiones = lab.peticiones

        cancelar = admin.pedir("POST", "/api/pruebas/trabajo/cancelar", datos={"id": trabajo})
        final = esperar(admin, trabajo)
        peticiones_tras_cancelar = lab.peticiones - antes_peticiones

    assert cancelar.estado == 200
    assert cancelar.datos == {"cancelacion_pedida": True}
    assert final["estado"] == "cancelado"
    assert final["resultado"]["estado"] == "cancelada"
    # Como mucho la petición que ya estaba en vuelo llega a su resultado.
    assert peticiones_tras_cancelar <= 1
    ejecucion = ejecucion_de(admin, run_id)
    assert ejecucion["estado"] == "cancelada"
    assert ejecucion["motivo_cierre"] == "cancelada_por_operador"
    conservados = ejecucion["resultados"][:antes_resultados]
    assert [r["resultado"] for r in conservados] == ["PASS"] * antes_resultados
    evaluados_tras = [
        r for r in ejecucion["resultados"][antes_resultados:] if r["resultado"] != "SKIPPED"
    ]
    assert len(evaluados_tras) <= 1
    contados = len(ejecucion["resultados"])
    time.sleep(0.3)
    assert len(ejecucion_de(admin, run_id)["resultados"]) == contados


def test_un_trabajo_solo_lo_consulta_y_cancela_su_cuenta(
    app: GuiApp, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.2)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        otro_admin = entrar(app, "admin_segundo")
        operador = entrar(app, "operador_prueba")
        for ajeno in (otro_admin, operador):
            consulta = ajeno.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}")
            cancelacion = ajeno.pedir(
                "POST", "/api/pruebas/trabajo/cancelar", datos={"id": trabajo}
            )
            assert (consulta.estado, consulta.codigo) == (404, "no_encontrado")
            assert cancelacion.datos == {"cancelacion_pedida": False}
        final = esperar(admin, trabajo)

    assert final["estado"] == "completado"


def test_los_trabajos_activos_solo_se_listan_a_su_cuenta(
    app: GuiApp, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.5)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        propios = admin.pedir("GET", "/api/pruebas/trabajos/activos")
        ajeno = entrar(app, "admin_segundo")
        otros = ajeno.pedir("GET", "/api/pruebas/trabajos/activos")
        assert propios.estado == 200
        assert [t["id"] for t in propios.datos["trabajos"]] == [trabajo]
        assert otros.estado == 200
        assert otros.datos == {"trabajos": []}
        esperar(admin, trabajo)


def _actualizar_actividad(kernel: Kernel, usuario: str, instante: str) -> None:
    with kernel.services.fetch(DATABASE).transaction() as conexion:
        conexion.execute(
            "UPDATE sessions SET last_activity = ? WHERE username = ?", (instante, usuario)
        )


def _actividad(kernel: Kernel, usuario: str) -> set[str]:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT last_activity FROM sessions WHERE username = ?", (usuario,)
    )
    return {str(fila[0]) for fila in filas}


def _esperar_ejecucion_terminada(kernel: Kernel) -> str:
    """Espera a que la última ejecución se cierre en la base y devuelve su estado final."""
    fin = time.monotonic() + PLAZO_S
    while True:
        filas = kernel.services.fetch(DATABASE).fetchall(
            "SELECT status FROM http_runs ORDER BY rowid DESC LIMIT 1"
        )
        if filas and filas[0][0] != "en_curso":
            return str(filas[0][0])
        if time.monotonic() > fin:
            pytest.fail("la ejecución no llegó a cerrarse")
        time.sleep(0.05)


def test_un_trabajo_sigue_con_la_sesion_inactiva_y_no_la_renueva(
    app: GuiApp, plataforma: Kernel, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        # La sesión queda inactiva más de su plazo mientras el trabajo sigue. Nada del trabajo la renueva.
        inactiva = to_iso(utc_now() - timedelta(minutes=16))
        _actualizar_actividad(plataforma, ADMIN_USER, inactiva)
        assert _esperar_ejecucion_terminada(plataforma) == "completada"
        assert _actividad(plataforma, ADMIN_USER) == {inactiva}
        nueva = entrar(app, ADMIN_USER, ADMIN_PASSWORD)
        final = esperar(nueva, trabajo)

    assert final["estado"] == "completado"


def test_quitar_el_permiso_detiene_el_trabajo_en_curso(
    app: GuiApp, plataforma: Kernel, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        otro = entrar(app, "admin_segundo")
        reautenticar(otro, CLAVE)
        trabajo = ejecutar(otro, plan(lab.origen)).datos["trabajo"]
        esperar(otro, trabajo, lambda e: e["run_id"] is not None)
        plataforma.security.accounts.set_roles("admin_segundo", ["auditor"])
        final = esperar(otro, trabajo)

    assert final["estado"] == "fallido"
    assert "sin permiso" in final["error"]


def test_deshabilitar_la_cuenta_detiene_el_trabajo_en_curso(
    app: GuiApp, plataforma: Kernel, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        otro = entrar(app, "admin_segundo")
        reautenticar(otro, CLAVE)
        trabajo = ejecutar(otro, plan(lab.origen)).datos["trabajo"]
        esperar(otro, trabajo, lambda e: e["run_id"] is not None)
        plataforma.security.accounts.set_status("admin_segundo", DISABLED)
        final = esperar(otro, trabajo)

    assert final["estado"] == "fallido"
    assert "deshabilitada" in final["error"]


def test_un_trabajo_vence_al_pasar_la_duracion_de_su_credencial(
    app: GuiApp, admin: ClienteGui, cuentas: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(credenciales, "DURACION_CREDENCIAL_TRABAJO_S", 0.5)
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        final = esperar(admin, trabajo)

    assert final["estado"] == "fallido"
    assert "ha vencido" in final["error"]


def test_un_trabajo_sigue_tras_caducar_la_sesion_y_se_recupera_al_volver_a_entrar(
    app: GuiApp, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=1.5)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        # La sesión termina mientras el trabajo sigue en curso.
        assert admin.pedir("POST", "/api/sesion/salir", datos={}).estado == 200
        assert admin.pedir("GET", "/api/pruebas/trabajos/activos").estado == 401
        # Al volver a entrar, el trabajo sigue en el proceso y aparece en la lista de su cuenta.
        nueva = entrar(app, ADMIN_USER, ADMIN_PASSWORD)
        reanudable = nueva.pedir("GET", "/api/pruebas/trabajos/activos")
        assert reanudable.estado == 200
        assert [t["id"] for t in reanudable.datos["trabajos"]] == [trabajo]
        final = esperar(nueva, trabajo)

    assert final["estado"] == "completado"


# ----- Validación de entradas -------------------------------------------------------------------


@pytest.mark.parametrize(
    "origen",
    [
        "ftp://127.0.0.1:21",
        "http://usuario:clave@127.0.0.1:9",
        "http://127.0.0.1:9?x=1",
        "no-es-una-url",
        "",
    ],
)
def test_origen_invalido_se_rechaza_al_registrar(admin: ClienteGui, origen: str) -> None:
    respuesta = registrar_objetivo(admin, origen)
    assert (respuesta.estado, respuesta.codigo) == (422, "validacion")


def test_una_url_con_ruta_registra_su_origen_y_devuelve_la_ruta_aparte(admin: ClienteGui) -> None:
    # La ruta pertenece al endpoint, no al objetivo: el origen se registra y la ruta se devuelve aparte.
    respuesta = registrar_objetivo(admin, "http://127.0.0.1:9/ruta")
    assert respuesta.estado == 200, respuesta.cuerpo
    assert respuesta.datos["origen"] == "http://127.0.0.1:9"
    assert respuesta.datos["ruta"] == "/ruta"


@pytest.mark.parametrize(
    ("cambios", "descripcion"),
    [
        ({"nombre": "no_existe"}, "suite inexistente"),
        ({"tipo": "procedimiento", "nombre": "no_existe"}, "procedimiento inexistente"),
        ({"formulario": "no_existe"}, "formulario inexistente"),
        ({"cuentas": ["no_existe"]}, "cuenta inexistente"),
        ({"cuentas": []}, "sin cuentas"),
        ({"tipo": "otro"}, "tipo desconocido"),
        (
            {"tipo": "procedimiento", "nombre": "csrf", "cuentas": ["a", "b"]},
            "procedimiento con dos cuentas",
        ),
        # Un origen no registrado es una denegación de alcance, igual que en el motor y en la CLI.
        ({"objetivo": "http://127.0.0.1:9"}, "origen no registrado"),
        ({"admin": True}, "campo desconocido"),
        ({"prioridad": 3}, "otro campo desconocido"),
    ],
)
def test_plan_invalido_se_rechaza_antes_de_abrir_nada(
    admin: ClienteGui, plataforma: Kernel, cambios: dict[str, object], descripcion: str
) -> None:
    with LaboratorioHttp() as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        datos = plan(lab.origen)
        datos.update(cambios)
        respuesta = ejecutar(admin, datos)
        peticiones = lab.peticiones

    esperado = (403, "denegado") if descripcion == "origen no registrado" else (422, "validacion")
    assert (respuesta.estado, respuesta.codigo) == esperado, descripcion
    assert "trabajo" not in respuesta.datos
    assert peticiones == 0
    assert _cuantas_ejecuciones(plataforma) == 0


def test_la_lectura_rechaza_parametros_desconocidos(admin: ClienteGui, plataforma: Kernel) -> None:
    # La ejecución existe: sin el rechazo la respuesta sería 200 y la prueba lo detectaría.
    run_id = _ejecucion_huerfana(plataforma, resultados=0, solicitudes=0)
    respuesta = admin.pedir("GET", f"/api/pruebas/ejecucion?run={run_id}&extra=1")
    assert (respuesta.estado, respuesta.codigo) == (422, "validacion")
    assert "extra" in respuesta.mensaje


# ----- Informes ---------------------------------------------------------------------------------


def test_exportar_y_verificar_detecta_una_alteracion(admin: ClienteGui, plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        run_id = esperar(admin, trabajo)["run_id"]

    exportado = admin.pedir(
        "POST", "/api/acciones/pruebas/exportar", datos={"run": run_id, "formato": "json"}
    )
    assert exportado.estado == 200
    informe = exportado.datos["informe"]
    ruta = Path(informe["ruta"])
    assert ruta.is_file()

    def estado_del_informe() -> str:
        verificacion = admin.pedir("POST", "/api/acciones/pruebas/verificar", datos={}).datos
        return next(v["estado"] for v in verificacion["verificacion"] if v["id"] == informe["id"])

    assert estado_del_informe() == "correcto"
    ruta.write_bytes(ruta.read_bytes() + b" ")
    assert estado_del_informe() == "alterado"
    ruta.unlink()
    assert estado_del_informe() == "faltante"


def test_exportar_rechaza_un_formato_no_admitido(admin: ClienteGui) -> None:
    respuesta = admin.pedir(
        "POST", "/api/acciones/pruebas/exportar", datos={"run": str(uuid.uuid4()), "formato": "pdf"}
    )
    assert (respuesta.estado, respuesta.codigo) == (422, "validacion")


# ----- Recuperación -----------------------------------------------------------------------------


def test_recuperar_ejecuciones_interrumpidas_deja_trazabilidad(
    admin: ClienteGui, plataforma: Kernel
) -> None:
    run_id = _ejecucion_huerfana(plataforma, resultados=2, solicitudes=3)

    sin_confirmar = admin.pedir(
        "POST", "/api/acciones/pruebas/recuperar", datos={"confirmado": False}
    )
    assert (sin_confirmar.estado, sin_confirmar.codigo) == (403, "confirmacion_requerida")
    assert ejecucion_de(admin, run_id)["estado"] == "en_curso"

    recuperado = admin.pedir("POST", "/api/acciones/pruebas/recuperar", datos={"confirmado": True})

    assert recuperado.estado == 200
    assert recuperado.datos["recuperadas"] == [
        {"run_id": run_id, "resultados": 2, "solicitudes": 3}
    ]
    ejecucion = ejecucion_de(admin, run_id)
    assert ejecucion["estado"] == "cancelada"
    assert ejecucion["motivo_cierre"] == "interrumpida_recuperada"
    assert len(ejecucion["resultados"]) == 2
    eventos = plataforma.audit.events_of_type("pruebas.ejecucion_recuperada")
    assert len(eventos) == 1
    assert eventos[0]["payload"]["run_id"] == run_id
    assert eventos[0]["actor"] == ADMIN_USER


def test_recuperar_no_toca_las_ejecuciones_vivas_en_este_proceso(admin: ClienteGui) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.3)) as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        esperar(admin, trabajo, lambda e: e["run_id"] is not None)
        recuperado = admin.pedir(
            "POST", "/api/acciones/pruebas/recuperar", datos={"confirmado": True}
        )
        final = esperar(admin, trabajo)

    assert recuperado.datos["recuperadas"] == []
    assert final["estado"] == "completado"


# ----- Respuestas de error ----------------------------------------------------------------------


def test_los_errores_no_revelan_trazas_rutas_ni_contrasenas(
    app: GuiApp, admin: ClienteGui, plataforma: Kernel, cuentas: None
) -> None:
    raiz = str(plataforma.context.project_root)
    anonimo = ClienteGui(app)
    anonimo.pedir("GET", "/api/sesion")
    operador = entrar(app, "operador_prueba")
    respuestas = [
        anonimo.pedir("GET", "/api/pruebas"),
        operador.pedir("POST", "/api/acciones/pruebas/objetivo", datos={"origen": "x"}),
        admin.pedir("GET", f"/api/pruebas/trabajo?id={uuid.uuid4()}"),
        registrar_objetivo(admin, "ftp://127.0.0.1:21"),
        ejecutar(admin, plan("http://127.0.0.1:9", nombre="no_existe")),
        admin.pedir(
            "POST", "/api/acciones/pruebas/exportar", datos={"run": "no-uuid", "formato": "json"}
        ),
        admin.pedir("GET", "/api/pruebas/validacion?formulario=no_existe"),
        admin.pedir(
            "POST", "/api/acciones/pruebas/ejecutar", cuerpo=b"{no-json", tipo="application/json"
        ),
    ]

    for respuesta in respuestas:
        assert respuesta.estado >= 400, respuesta.cuerpo
        cuerpo = respuesta.cuerpo.decode("utf-8")
        for prohibido in (raiz, "Traceback", 'File "', CLAVE_A, CLAVE_B, CLAVE, ADMIN_PASSWORD):
            assert prohibido not in cuerpo, prohibido


def test_un_fallo_interno_de_la_interfaz_no_se_copia_en_la_respuesta(
    admin: ClienteGui, app: GuiApp, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    raiz = str(plataforma.context.project_root)

    def fallo(*_: object, **__: object) -> object:
        raise RuntimeError(f"detalle en {raiz} con {CLAVE_A}")

    monkeypatch.setattr(app._actions, "iniciar_ejecucion", fallo)
    respuesta = ejecutar(admin, plan("http://127.0.0.1:9"))

    assert (respuesta.estado, respuesta.codigo) == (500, "interno")
    assert raiz not in respuesta.cuerpo.decode("utf-8")
    assert CLAVE_A not in respuesta.cuerpo.decode("utf-8")


def test_un_fallo_inesperado_del_trabajo_solo_muestra_su_tipo(
    admin: ClienteGui, plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    raiz = str(plataforma.context.project_root)

    def fallo(self: PruebasService, *_: object, **__: object) -> object:
        raise RuntimeError(f"detalle en {raiz} con {CLAVE_A}")

    monkeypatch.setattr(PruebasService, "ejecutar_suite", fallo)
    with LaboratorioHttp() as lab:
        assert registrar_objetivo(admin, lab.origen).estado == 200
        trabajo = ejecutar(admin, plan(lab.origen)).datos["trabajo"]
        estado = esperar(admin, trabajo)

    assert estado["estado"] == "fallido"
    assert estado["error"] == "error interno (RuntimeError)"
    cuerpo = admin.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}").cuerpo.decode("utf-8")
    assert raiz not in cuerpo
    assert CLAVE_A not in cuerpo


def test_el_administrador_exige_autorizacion_y_lee_un_formulario_por_la_gui(
    admin: ClienteGui, plataforma: Kernel
) -> None:
    with LaboratorioHttp() as lab:
        sin_autorizacion = admin.pedir(
            "POST",
            "/api/acciones/pruebas/objetivo",
            datos={"origen": lab.origen, "confirmado": True},
        )
        assert admin.pedir("GET", "/api/pruebas").datos["objetivos"] == []
        registro = registrar_objetivo(admin, lab.origen)
        lectura = admin.pedir(
            "POST",
            "/api/acciones/pruebas/formulario/descubrir",
            datos={"url": f"{lab.origen}/login", "confirmado": True},
        )

    assert (sin_autorizacion.estado, sin_autorizacion.codigo) == (422, "validacion")
    assert "autorización" in sin_autorizacion.cuerpo.decode("utf-8")
    assert registro.estado == 200, registro.cuerpo
    assert lectura.estado == 200, lectura.cuerpo
    assert lectura.datos["formularios"][0]["metodo"] == "POST"
    assert {c["nombre"] for c in lectura.datos["formularios"][0]["campos"]} == {
        "csrf_token",
        "usuario",
        "clave",
    }


# ----- Consulta de la autorización de un objetivo por su origen -------------------------------

ORIGEN_CONSULTADO = "http://127.0.0.1:8080"


def consultar_autorizacion(cliente: ClienteGui, origen: str) -> Respuesta:
    return cliente.pedir("GET", "/api/pruebas/autorizacion?" + urlencode({"origen": origen}))


def test_la_gui_consulta_un_objetivo_registrado_por_su_origen(admin: ClienteGui) -> None:
    assert registrar_objetivo(admin, ORIGEN_CONSULTADO).estado == 200

    respuesta = consultar_autorizacion(admin, ORIGEN_CONSULTADO)

    assert respuesta.estado == 200
    assert respuesta.datos["origen"] == ORIGEN_CONSULTADO
    assert respuesta.datos["estado"] == "sin_declaracion"


def test_la_gui_rechaza_un_origen_no_registrado_con_el_texto_del_servicio(
    admin: ClienteGui,
) -> None:
    respuesta = consultar_autorizacion(admin, "http://127.0.0.1:9999")

    assert respuesta.estado != 200
    assert respuesta.mensaje == "el objetivo no está registrado"


def test_la_consulta_exige_el_origen_y_no_admite_otros_campos(admin: ClienteGui) -> None:
    sin_origen = admin.pedir("GET", "/api/pruebas/autorizacion")
    con_campo_extra = admin.pedir(
        "GET",
        "/api/pruebas/autorizacion?" + urlencode({"origen": ORIGEN_CONSULTADO, "cuenta": "x"}),
    )

    assert sin_origen.estado == 422
    assert con_campo_extra.estado == 422


def test_la_consulta_de_autorizacion_exige_sesion(app: GuiApp) -> None:
    anonimo = ClienteGui(app)
    anonimo.pedir("GET", "/api/sesion")

    respuesta = consultar_autorizacion(anonimo, ORIGEN_CONSULTADO)

    assert respuesta.estado >= 400
    assert "estado" not in (respuesta.datos or {})
