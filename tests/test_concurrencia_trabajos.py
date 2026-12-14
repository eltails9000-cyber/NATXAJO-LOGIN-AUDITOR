"""Trabajos con concurrencia configurada por encima de 1 (corrección del hallazgo 1 de
docs/MEDICION_DURACION_TRABAJOS.md).

Un trabajo con credencial de continuidad envía sus peticiones en paralelo, hasta el límite configurado. Cada
petición revalida la credencial con la conexión SQLite de su propio hilo. Estas pruebas comprueban la
concurrencia real sin errores SQLite, la revalidación de cada petición, la revocación, el aislamiento entre
cuentas, la limpieza de transacciones e hilos al terminar y la auditoría de una denegación cuando la
auditoría falla. Las cuentas y contraseñas son sintéticas y el servidor es el de laboratorio en 127.0.0.1.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest

from natxajo_auditor.core.contracts import HTTP_RUN_PERMISSION
from natxajo_auditor.core.utilities import to_iso, utc_now
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.guard import OperationGuard
from natxajo_auditor.storage.audit import AuditLog
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.gui_cliente import PORT, ClienteGui
from tests.laboratorio_http import Escenario, LaboratorioHttp

CLAVE = "contraseña-de-prueba-7"
PLAZO_S = 60.0
# Suite validation con una cuenta: 6 casos y 2 peticiones por caso (CSRF y envío).
PETICIONES_VALIDATION = 12


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    # Límite guardado en 4: la concurrencia efectiva del trabajo con credencial también es 4.
    return arrancar(concurrencia=4)


@pytest.fixture
def app(plataforma: Kernel) -> Iterator[GuiApp]:
    gui = GuiApp(plataforma, PORT)
    yield gui
    gui.cerrar()


@pytest.fixture
def cuentas(plataforma: Kernel) -> None:
    plataforma.security.create_account("operador_prueba", CLAVE, ["operador"])
    plataforma.security.create_account("admin_segundo", CLAVE, ["administrador"])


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


def registrar_objetivo(cliente: ClienteGui, origen: str) -> None:
    respuesta = cliente.pedir(
        "POST",
        "/api/acciones/pruebas/objetivo",
        datos={
            "origen": origen,
            "autorizacion": "Laboratorio local: propietario de prueba",
            "confirmado": True,
        },
    )
    assert respuesta.estado == 200, respuesta.cuerpo


def ejecutar_validation(cliente: ClienteGui, origen: str) -> str:
    respuesta = cliente.pedir(
        "POST",
        "/api/acciones/pruebas/ejecutar",
        datos={
            "tipo": "suite",
            "nombre": "validation",
            "formulario": "login",
            "objetivo": origen,
            "cuentas": ["a"],
            "confirmado": True,
        },
    )
    assert respuesta.estado == 200, respuesta.cuerpo
    return str(respuesta.datos["trabajo"])


def esperar(
    cliente: ClienteGui,
    trabajo: str,
    listo: Callable[[dict[str, Any]], bool] = lambda estado: estado["estado"] != "en_curso",
) -> dict[str, Any]:
    fin = time.monotonic() + PLAZO_S
    while True:
        estado: dict[str, Any] = cliente.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}").datos
        if listo(estado):
            return estado
        if time.monotonic() > fin:
            pytest.fail(f"el trabajo no llegó a la condición esperada: {estado}")
        time.sleep(0.05)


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


def _sin_transaccion_abierta(kernel: Kernel) -> None:
    """Ninguna transacción retiene la base: una transacción nueva entra sin esperar."""
    otra = sqlite3.connect(kernel.services.fetch(DATABASE).path, timeout=0, isolation_level=None)
    try:
        otra.execute("BEGIN IMMEDIATE")
        otra.execute("ROLLBACK")
    finally:
        otra.close()


def _hilos_del_grupo() -> list[str]:
    return [
        hilo.name for hilo in threading.enumerate() if hilo.name.startswith("ThreadPoolExecutor")
    ]


def test_concurrencia_4_completa_el_trabajo_sin_errores_sqlite(
    admin: ClienteGui, plataforma: Kernel, context: RuntimeContext
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.2)) as lab:
        registrar_objetivo(admin, lab.origen)
        final = esperar(admin, ejecutar_validation(admin, lab.origen))
        peticiones, simultaneas = lab.peticiones, lab.maximo_simultaneas

    assert final["estado"] == "completado", final["error"]
    assert final["error"] is None
    assert [r["resultado"] for r in final["resultado"]["resultados"]] == ["PASS"] * 6
    assert peticiones == PETICIONES_VALIDATION
    # Concurrencia real: el laboratorio ha visto más de una petición a la vez, sin superar la configurada.
    assert 1 < simultaneas <= 4
    # La configuración guardada no cambia: sigue en 4.
    guardado = json.loads(
        (context.config_dir / "pruebas" / "limites.json").read_text(encoding="utf-8")
    )
    assert guardado["concurrencia"] == 4
    # Al terminar no queda ningún hilo del grupo ni ninguna transacción abierta.
    assert _hilos_del_grupo() == []
    _sin_transaccion_abierta(plataforma)


def test_cada_peticion_del_trabajo_revalida_la_credencial(
    admin: ClienteGui, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = OperationGuard.revalidar
    permisos: list[str] = []

    def contado(self: OperationGuard, credencial: Any, permiso: str) -> None:
        permisos.append(permiso)
        original(self, credencial, permiso)

    monkeypatch.setattr(OperationGuard, "revalidar", contado)
    with LaboratorioHttp(Escenario(retardo_s=0.2)) as lab:
        registrar_objetivo(admin, lab.origen)
        final = esperar(admin, ejecutar_validation(admin, lab.origen))
        peticiones = lab.peticiones

    assert final["estado"] == "completado"
    assert peticiones == PETICIONES_VALIDATION
    assert permisos == [HTTP_RUN_PERMISSION] * PETICIONES_VALIDATION


def test_el_trabajo_no_renueva_la_sesion_con_concurrencia_4(
    app: GuiApp, plataforma: Kernel, admin: ClienteGui
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.5)) as lab:
        registrar_objetivo(admin, lab.origen)
        trabajo = ejecutar_validation(admin, lab.origen)
        # La sesión queda inactiva más de su plazo mientras el trabajo sigue.
        inactiva = to_iso(utc_now() - timedelta(minutes=16))
        _actualizar_actividad(plataforma, ADMIN_USER, inactiva)
        assert _esperar_ejecucion_terminada(plataforma) == "completada"
        assert _actividad(plataforma, ADMIN_USER) == {inactiva}
        final = esperar(entrar(app, ADMIN_USER, ADMIN_PASSWORD), trabajo)

    assert final["estado"] == "completado"


def test_quitar_el_permiso_detiene_el_trabajo_con_concurrencia_4(
    app: GuiApp, plataforma: Kernel, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        registrar_objetivo(admin, lab.origen)
        otro = entrar(app, "admin_segundo")
        reautenticar(otro)
        trabajo = ejecutar_validation(otro, lab.origen)
        esperar(otro, trabajo, lambda estado: estado["run_id"] is not None)
        plataforma.security.accounts.set_roles("admin_segundo", ["auditor"])
        final = esperar(otro, trabajo)
        peticiones = lab.peticiones

    assert final["estado"] == "fallido"
    assert "sin permiso" in final["error"]
    assert peticiones < PETICIONES_VALIDATION


def test_otra_cuenta_no_consulta_ni_controla_el_trabajo(
    app: GuiApp, admin: ClienteGui, cuentas: None
) -> None:
    with LaboratorioHttp(Escenario(retardo_s=0.2)) as lab:
        registrar_objetivo(admin, lab.origen)
        trabajo = ejecutar_validation(admin, lab.origen)
        for ajeno in (entrar(app, "admin_segundo"), entrar(app, "operador_prueba")):
            consulta = ajeno.pedir("GET", f"/api/pruebas/trabajo?id={trabajo}")
            cancelacion = ajeno.pedir(
                "POST", "/api/pruebas/trabajo/cancelar", datos={"id": trabajo}
            )
            assert (consulta.estado, consulta.codigo) == (404, "no_encontrado")
            assert cancelacion.datos == {"cancelacion_pedida": False}
        final = esperar(admin, trabajo)

    assert final["estado"] == "completado"


def test_la_ejecucion_con_sesion_conserva_la_concurrencia_configurada(plataforma: Kernel) -> None:
    # Una ejecución directa con sesión usa la concurrencia configurada, igual que el trabajo con credencial.
    token = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)
    plataforma.security.reauthenticate(token, ADMIN_PASSWORD)
    with LaboratorioHttp(Escenario(retardo_s=0.5)) as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        ejecucion = plataforma.pruebas.ejecutar_suite(
            token,
            suite="validation",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
        simultaneas = lab.maximo_simultaneas

    assert ejecucion["estado"] == "completada"
    assert 2 <= simultaneas <= 4


def test_auditoria_fallida_conserva_la_denegacion_y_detiene_el_trabajo(
    app: GuiApp,
    plataforma: Kernel,
    admin: ClienteGui,
    cuentas: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    original = AuditLog.record

    def auditoria_que_falla(
        self: AuditLog, event_type: str, payload: Any, connection: Any = None, **kwargs: Any
    ) -> None:
        if event_type == "operation.denied":
            raise sqlite3.OperationalError("database is locked")
        original(self, event_type, payload, connection, **kwargs)

    monkeypatch.setattr(AuditLog, "record", auditoria_que_falla)
    caplog.set_level(logging.ERROR)
    with LaboratorioHttp(Escenario(retardo_s=1.0)) as lab:
        registrar_objetivo(admin, lab.origen)
        otro = entrar(app, "admin_segundo")
        reautenticar(otro)
        trabajo = ejecutar_validation(otro, lab.origen)
        esperar(otro, trabajo, lambda estado: estado["run_id"] is not None)
        plataforma.security.accounts.set_roles("admin_segundo", ["auditor"])
        final = esperar(otro, trabajo)
        peticiones = lab.peticiones

    # El motivo de parada sigue siendo la autorización, no el fallo de la auditoría.
    assert final["estado"] == "fallido"
    assert "sin permiso" in final["error"]
    assert peticiones < PETICIONES_VALIDATION
    # El fallo de la auditoría queda registrado a nivel ERROR.
    assert any(
        registro.levelno == logging.ERROR and "NO registrada" in registro.getMessage()
        for registro in caplog.records
    )
    # No se afirma una denegación auditada que no existe en la base.
    registradas = plataforma.services.fetch(DATABASE).fetchall(
        "SELECT COUNT(*) FROM event_outbox WHERE name = 'operation.denied' AND payload LIKE ?",
        ("%admin_segundo%",),
    )
    assert registradas == [(0,)]
    _sin_transaccion_abierta(plataforma)
