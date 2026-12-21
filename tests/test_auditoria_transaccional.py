"""Auditoría transaccional (fase 7): un fallo al registrar no oculta el error de la operación ni deja
una operación figurando como exitosa sin su evento.

Cada prueba provoca el fallo en el punto exacto (registro de la auditoría, constancia en el diario o
escritura del informe) y comprueba qué llega al llamador y qué queda en el estado.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.restauracion import EVENTO_COMPLETADO, EVENTO_FALLIDO
from tests.auditoria_datos import WEAK, copy_of
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.test_informes import AUTH, _evaluate, world  # noqa: F401 - fixture reutilizada
from tests.test_plugins_ciclo import PLUGIN, accounts, installed, make_package  # noqa: F401
from tests.test_restauracion_constancia import _base, _copia_de_la_base

CONFIRMACION = BACKUP_RESTORE_CONFIRMATION


@pytest.fixture
def sesion(kernel: Kernel, admin: tuple[str, str]) -> Iterator[str]:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    yield token
    with contextlib.suppress(Exception):
        kernel.security.logout(token)


def _falla_la_sustitucion(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base(kernel)
    sustituir = os.replace

    def fallo_al_sustituir(origen: str, destino: str) -> None:
        if Path(destino) == base:
            raise OSError(28, "disco lleno")
        sustituir(origen, destino)

    monkeypatch.setattr(os, "replace", fallo_al_sustituir)


def _falla_el_registro_de(registro: Any, tipo: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hace que registrar el evento `tipo` falle como lo haría una base bloqueada."""
    original = registro.record

    def record(event_type: str, payload: Any, *args: Any, **kwargs: Any) -> None:
        if event_type == tipo:
            raise sqlite3.OperationalError("database is locked")
        return original(event_type, payload, *args, **kwargs)

    monkeypatch.setattr(registro, "record", record)


def test_si_registrar_el_fallo_tambien_falla_se_relanza_el_error_original(
    kernel: Kernel,
    admin: tuple[str, str],
    sesion: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    copia = _copia_de_la_base(kernel)
    _falla_la_sustitucion(kernel, monkeypatch)
    _falla_el_registro_de(kernel.restauracion._audit, EVENTO_FALLIDO, monkeypatch)

    # El llamador ve el fallo real de la operación, no el de la auditoría que intentó anotarlo.
    with pytest.raises(OSError, match="disco lleno"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)


def test_si_el_diario_del_fallo_tambien_falla_se_relanza_el_error_original(
    kernel: Kernel,
    admin: tuple[str, str],
    sesion: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    copia = _copia_de_la_base(kernel)
    _falla_la_sustitucion(kernel, monkeypatch)
    servicio = kernel.restauracion
    original = servicio._diario

    def diario(evento: str, *args: Any, **kwargs: Any) -> None:
        if evento == EVENTO_FALLIDO:
            raise OSError(5, "E/S en el diario")
        return original(evento, *args, **kwargs)

    monkeypatch.setattr(servicio, "_diario", diario)

    with pytest.raises(OSError, match="disco lleno"):
        servicio.restaurar(sesion, copia, confirmacion=CONFIRMACION)


def test_una_restauracion_completada_sin_su_evento_no_figura_como_completada(
    kernel: Kernel,
    admin: tuple[str, str],
    sesion: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Si el evento de completado no se puede registrar, la restauración no se da por buena."""
    copia = _copia_de_la_base(kernel)
    _falla_el_registro_de(kernel.restauracion._audit, EVENTO_COMPLETADO, monkeypatch)

    with pytest.raises(sqlite3.OperationalError):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    assert kernel.audit.events_of_type(EVENTO_COMPLETADO) == []


# ----- Rechazo de plugins: la anotación no sustituye al motivo del rechazo ---------------------


def test_si_anotar_el_rechazo_de_un_plugin_falla_se_relanza_el_motivo_del_rechazo(
    installed: Kernel,  # noqa: F811
    platform_token: str,
    make_package: Callable[..., Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_package("alterado", "0.2.0")
    (source / "datos.txt").write_text("contenido cambiado", encoding="utf-8")
    _falla_el_registro_de(installed.audit, "plugin.rejected", monkeypatch)

    with pytest.raises(ValidationError):
        installed.plugins.update_package(platform_token, source, confirmed=True)

    assert installed.plugins.get(PLUGIN).version == "0.1.0"


# ----- Informes: el fallo de la exportación se relanza aunque su anotación falle ----------------


def test_si_anotar_la_exportacion_fallida_tambien_falla_se_relanza_el_error_de_exportacion(
    world: Kernel,  # noqa: F811
    platform_token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = _evaluate(world, platform_token, "acme", copy_of(WEAK))
    original = AuditLog.record

    def record(
        self: AuditLog, event_type: str, payload: Any, connection: Any = None, **kwargs: Any
    ) -> None:
        if event_type == "report.exported":
            raise RuntimeError("fallo simulado al registrar el informe")
        if event_type == "report.failed":
            raise sqlite3.OperationalError("database is locked")
        original(self, event_type, payload, connection, **kwargs)

    monkeypatch.setattr(AuditLog, "record", record)

    with pytest.raises(RuntimeError, match="fallo simulado"):
        world.reports.export(platform_token, "acme", run_id, "html")


# ----- Configuración: una restauración sin constancia vuelve a la versión anterior ---------------


def test_una_restauracion_sin_constancia_vuelve_a_la_configuracion_anterior(
    kernel: Kernel,
    admin: tuple[str, str],
    sesion: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kernel.configuration.set("general", "theme", "light")
    copia = kernel.configuration.backup()
    kernel.configuration.set("general", "theme", "contrast")
    _falla_el_registro_de(
        kernel.configuration_service._audit, "configuration.restored", monkeypatch
    )

    with pytest.raises(sqlite3.OperationalError):
        kernel.configuration_service.restore(sesion, copia, confirmed=True)

    # La restauración no queda: la configuración sigue como estaba antes de intentarla.
    assert kernel.configuration.get("general", "theme") == "contrast"
    assert kernel.audit.events_of_type("configuration.restored") == []
