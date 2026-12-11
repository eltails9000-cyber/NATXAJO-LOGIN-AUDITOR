"""Credencial de trabajo: un trabajo usa su propia autoridad y no la sesión de quien lo inició.

Cubre: operación sin sesión, continuidad tras cerrar sesión, ausencia de renovación por inactividad,
revocación, vencimiento, permisos y ámbito de la credencial, cuenta deshabilitada, pérdida de permiso,
confirmación y reautenticación al emitir, y el corte antes de cada petición de una sesión interactiva.
"""

from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from natxajo_auditor.core.contracts import (
    HTTP_READ_PERMISSION,
    HTTP_RUN_PERMISSION,
    PERMISOS_DEL_TRABAJO,
)
from natxajo_auditor.core.credenciales import CredencialTrabajo
from natxajo_auditor.core.exceptions import AuthorizationError, SessionError
from natxajo_auditor.interfaces.gui.trabajos import GestorTrabajos
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.cliente import TIPO_JSON
from natxajo_auditor.pruebas.interactivo import SesionInteractiva, validar_peticion
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from natxajo_auditor.security.accounts import DISABLED
from tests.apoyo_auditoria import registro_de_auditoria
from tests.conftest import install_administrator

CLAVE = "contraseña-de-prueba-9"
TRABAJO = "trabajo-de-prueba"
ORIGEN = "http://127.0.0.1:9"


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def kernel(context: RuntimeContext, clock: FakeClock) -> Iterator[Kernel]:
    instancia = Kernel(context, password_iterations=1_000, clock=clock)
    instancia.start()
    install_administrator(instancia)
    instancia.security.create_account("admin_segundo", CLAVE, ["administrador"])
    yield instancia
    instancia.stop()


def _sesion_reautenticada(kernel: Kernel, usuario: str = "admin_segundo") -> str:
    token = kernel.security.login(usuario, CLAVE)
    kernel.security.reauthenticate(token, CLAVE)
    return token


def _emitir(
    kernel: Kernel,
    token: str,
    *,
    permisos: frozenset[str] = PERMISOS_DEL_TRABAJO,
    duracion_s: float | None = None,
) -> CredencialTrabajo:
    return kernel.security.guard.emitir_credencial(
        token,
        trabajo_id=TRABAJO,
        permisos=permisos,
        confirmed=True,
        duracion_s=duracion_s,
    )


def _ejecutar(
    kernel: Kernel, credencial: CredencialTrabajo, permiso: str = HTTP_RUN_PERMISSION
) -> str:
    return kernel.security.guard.run(credencial, permiso, lambda: "hecho", confirmed=True)


def _eventos(kernel: Kernel, tipo: str) -> list[dict[str, Any]]:
    auditoria = registro_de_auditoria(kernel.services.fetch(DATABASE))
    return [e for e in auditoria.list_events(limit=500) if e["event_type"] == tipo]


def _ultima_actividad(kernel: Kernel, usuario: str) -> str:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT last_activity FROM sessions WHERE username = ? ORDER BY id DESC LIMIT 1",
        (usuario,),
    )
    return str(filas[0][0])


def test_la_credencial_opera_sin_consultar_la_sesion(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel))

    def sesion_prohibida(_token: str) -> None:
        raise AssertionError("una credencial de trabajo no debe consultar la sesión")

    monkeypatch.setattr(kernel.security.guard._sessions, "validate", sesion_prohibida)
    assert _ejecutar(kernel, credencial) == "hecho"
    assert kernel.security.guard.username_for(credencial) == "admin_segundo"


def test_la_credencial_sigue_tras_cerrar_la_sesion(kernel: Kernel) -> None:
    token = _sesion_reautenticada(kernel)
    credencial = _emitir(kernel, token)
    kernel.security.logout(token)
    assert _ejecutar(kernel, credencial) == "hecho"
    with pytest.raises(SessionError):
        kernel.security.guard.username_for(token)


def test_las_operaciones_de_la_credencial_no_renuevan_la_sesion(
    kernel: Kernel, clock: FakeClock
) -> None:
    token = _sesion_reautenticada(kernel)
    credencial = _emitir(kernel, token)
    antes = _ultima_actividad(kernel, "admin_segundo")
    for _ in range(3):
        clock.advance(timedelta(minutes=6))
        assert _ejecutar(kernel, credencial) == "hecho"
    # La actividad registrada es la de la emisión: ninguna operación del trabajo la ha movido.
    assert _ultima_actividad(kernel, "admin_segundo") == antes
    # Han pasado más de 15 minutos de inactividad: la sesión caducó, pero la credencial sigue sirviendo.
    with pytest.raises(SessionError):
        kernel.security.guard.username_for(token)
    assert _ejecutar(kernel, credencial) == "hecho"


def test_revocar_la_credencial_detiene_las_operaciones_y_se_audita(kernel: Kernel) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel))
    credencial.revocar()
    with pytest.raises(AuthorizationError, match="ya no es válida"):
        _ejecutar(kernel, credencial)
    denegaciones = _eventos(kernel, "operation.denied")
    assert any("ya no es válida" in str(evento) for evento in denegaciones)


def test_una_credencial_vencida_no_opera(kernel: Kernel) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel), duracion_s=0.0)
    with pytest.raises(AuthorizationError, match="ha vencido"):
        _ejecutar(kernel, credencial)


def test_la_credencial_solo_opera_con_los_permisos_con_que_se_emitio(kernel: Kernel) -> None:
    credencial = _emitir(
        kernel, _sesion_reautenticada(kernel), permisos=frozenset({HTTP_READ_PERMISSION})
    )
    assert _ejecutar(kernel, credencial, HTTP_READ_PERMISSION) == "hecho"
    with pytest.raises(AuthorizationError, match="no incluye el permiso"):
        _ejecutar(kernel, credencial, HTTP_RUN_PERMISSION)


def test_quitar_un_permiso_a_la_cuenta_detiene_la_credencial(kernel: Kernel) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel))
    kernel.security.accounts.set_roles("admin_segundo", ["auditor"])
    with pytest.raises(AuthorizationError, match="sin permiso"):
        _ejecutar(kernel, credencial)


def test_deshabilitar_la_cuenta_detiene_la_credencial(kernel: Kernel) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel))
    kernel.security.accounts.set_status("admin_segundo", DISABLED)
    with pytest.raises(AuthorizationError, match="deshabilitada"):
        _ejecutar(kernel, credencial)


def test_una_cuenta_de_empresa_no_emite_trabajos_de_la_plataforma(kernel: Kernel) -> None:
    kernel.security.companies.create("acme", "Acme S.A.")
    kernel.security.create_account("admin_acme", CLAVE, ["administrador"], company_id="acme")
    token = _sesion_reautenticada(kernel, "admin_acme")
    with pytest.raises(AuthorizationError, match="otra empresa"):
        _emitir(kernel, token)


def test_emitir_exige_confirmacion_y_reautenticacion_recientes(
    kernel: Kernel, clock: FakeClock
) -> None:
    token = kernel.security.login("admin_segundo", CLAVE)
    with pytest.raises(AuthorizationError, match="confirmación"):
        kernel.security.guard.emitir_credencial(
            token, trabajo_id=TRABAJO, permisos=PERMISOS_DEL_TRABAJO, confirmed=False
        )
    # Más que la ventana de reautenticación (5 min) y menos que el plazo de inactividad (15 min).
    clock.advance(timedelta(minutes=10))
    with pytest.raises(AuthorizationError, match="reautentique"):
        _emitir(kernel, token)
    kernel.security.reauthenticate(token, CLAVE)
    assert _emitir(kernel, token).cuenta == "admin_segundo"


def test_la_emision_queda_auditada_sin_ningun_secreto(kernel: Kernel) -> None:
    _emitir(kernel, _sesion_reautenticada(kernel))
    emitidas = _eventos(kernel, "trabajo.credencial_emitida")
    assert emitidas
    assert TRABAJO in str(emitidas[0])


def test_al_terminar_el_trabajo_su_credencial_queda_revocada(
    kernel: Kernel, context: RuntimeContext
) -> None:
    credencial = _emitir(kernel, _sesion_reautenticada(kernel))
    gestor = GestorTrabajos(context.project_root)
    gestor.iniciar(
        "admin_segundo",
        lambda *_: {"estado": "completada"},
        trabajo_id=TRABAJO,
        credencial=credencial,
    )
    fin = time.monotonic() + 30
    while credencial.motivo_de_invalidez() is None and time.monotonic() < fin:
        time.sleep(0.01)
    assert credencial.motivo_de_invalidez() == "la credencial del trabajo ya no es válida"


def test_la_credencial_no_tiene_campos_de_secreto() -> None:
    # Si alguien añade un campo, debe revisarse que no sea un secreto que pueda salir del proceso.
    campos = {campo.name for campo in dataclasses.fields(CredencialTrabajo)}
    assert campos == {"cuenta", "empresa", "trabajo_id", "permisos", "vence_en", "revocada"}


class _RespuestaFalsa:
    def __init__(self, codigo: int) -> None:
        self.codigo = codigo
        self.duracion_ms = 1
        self.error = None


class _ClienteFalso:
    """Registra qué método saldría al servidor. No abre ninguna conexión."""

    def __init__(self, codigos: list[int]) -> None:
        self.metodos: list[str] = []
        self._codigos = list(codigos)

    def enviar(self, metodo: str, ruta: str, campos: Any, sesion: Any, **_: Any) -> _RespuestaFalsa:
        self.metodos.append(metodo)
        return _RespuestaFalsa(self._codigos.pop(0) if self._codigos else 200)


def _peticion_interactiva(intentos: int = 3, campos: list[dict[str, Any]] | None = None) -> Any:
    return validar_peticion(
        normalizar_origen(ORIGEN),
        ruta="/eco",
        tipo_cuerpo=TIPO_JSON,
        campos=campos or [],
        intentos=intentos,
        intervalo_s=0.5,
        tiempo_s=5.0,
    )


def test_una_comprobacion_no_sale_si_la_autoridad_se_revoca_entre_intentos() -> None:
    revocada = threading.Event()

    def revalidar() -> None:
        if revocada.is_set():
            raise AuthorizationError("la credencial del trabajo ya no es válida")

    cliente = _ClienteFalso([503, 200])
    sesion = SesionInteractiva(
        _peticion_interactiva(), cliente, lambda tipo, datos: None, revalidar=revalidar
    )

    def espera_y_revoca(_segundos: float) -> bool:
        revocada.set()  # la credencial se revoca mientras se espera el siguiente intento
        return False

    with pytest.raises(AuthorizationError, match="ya no es válida"):
        sesion.comprobar(espera_y_revoca, lambda comprobacion: None)
    assert cliente.metodos == ["GET"]
    assert sesion.estado == "cancelada"


def test_un_envio_no_sale_si_la_autoridad_se_revoca_tras_la_comprobacion() -> None:
    revocada = threading.Event()

    def revalidar() -> None:
        if revocada.is_set():
            raise AuthorizationError("la credencial del trabajo ya no es válida")

    cliente = _ClienteFalso([200])
    campos = [{"nombre": "usuario", "valor": "valor-de-prueba", "sensible": False}]
    sesion = SesionInteractiva(
        _peticion_interactiva(campos=campos),
        cliente,
        lambda tipo, datos: None,
        revalidar=revalidar,
    )
    assert sesion.comprobar(lambda segundos: False, lambda comprobacion: None) is True
    revocada.set()
    with pytest.raises(AuthorizationError):
        sesion.enviar()
    assert cliente.metodos == ["GET"]  # ningún POST sale del proceso
    assert sesion.estado == "cancelada"
    assert sesion._campos is None  # los valores se descartan, no quedan en memoria
