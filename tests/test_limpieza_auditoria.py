"""Limpieza de temporales y auditoría: el inicio se registra antes de borrar.

Borrar un temporal no se puede deshacer. Por eso la limpieza registra primero su intención
(`maintenance.cleanup_started`): si la auditoría no puede escribirse, no se borra ningún archivo y el error
original llega sin cambios. Si el resultado no se puede registrar después de borrar, el error lo dice y el
inicio queda como constancia. No se devuelve éxito en ninguno de los dos casos.

Límite que queda y se documenta: un temporal borrado no se recupera. Un temporal abandonado por un proceso
interrumpido puede contener la única copia de una escritura no terminada.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.maintenance.service import EVENT_CLEANUP, EVENT_CLEANUP_STARTED
from natxajo_auditor.storage.audit import AuditLog

HACE_TRES_HORAS = 3 * 3600


@pytest.fixture
def mantenimiento(kernel: Kernel) -> Kernel:
    kernel.context.config_dir.mkdir(parents=True, exist_ok=True)
    return kernel


def _temporal_antiguo(carpeta: Path, nombre: str = "sesion.json.tmp") -> Path:
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta = carpeta / nombre
    ruta.write_text("resto de una escritura interrumpida", encoding="utf-8")
    pasado = time.time() - HACE_TRES_HORAS
    os.utime(ruta, (pasado, pasado))
    return ruta


def _falla_el_registro_de(
    audit: AuditLog, tipo: str, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    """Hace que el registro de un tipo concreto falle con `error`. Los demás registros siguen igual."""
    original = audit.record

    def record(event_type: str, payload: Any, *args: Any, **kwargs: Any) -> Any:
        if event_type == tipo:
            raise error
        return original(event_type, payload, *args, **kwargs)

    monkeypatch.setattr(audit, "record", record)


def test_sin_registro_de_inicio_no_se_borra_ningun_temporal(
    mantenimiento: Kernel, platform_token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    temporal = _temporal_antiguo(mantenimiento.context.config_dir)
    error = sqlite3.OperationalError("database is locked")
    _falla_el_registro_de(
        mantenimiento.maintenance._audit, EVENT_CLEANUP_STARTED, monkeypatch, error
    )

    with pytest.raises(sqlite3.OperationalError) as caso:
        mantenimiento.maintenance.apply_cleanup(platform_token, older_than_hours=1, confirmed=True)

    assert caso.value is error, "el error original debe llegar sin sustituir"
    assert temporal.exists()
    assert mantenimiento.audit.events_of_type(EVENT_CLEANUP) == []


def test_el_inicio_se_registra_antes_de_borrar(
    mantenimiento: Kernel, platform_token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    temporal = _temporal_antiguo(mantenimiento.context.config_dir)
    audit = mantenimiento.maintenance._audit
    original = audit.record
    existia_al_registrar: list[bool] = []

    def record(event_type: str, payload: Any, *args: Any, **kwargs: Any) -> Any:
        if event_type == EVENT_CLEANUP_STARTED:
            existia_al_registrar.append(temporal.exists())
        return original(event_type, payload, *args, **kwargs)

    monkeypatch.setattr(audit, "record", record)
    resultado = mantenimiento.maintenance.apply_cleanup(
        platform_token, older_than_hours=1, confirmed=True
    )

    assert existia_al_registrar == [True]
    assert not temporal.exists()
    assert resultado["eliminados"] == 1
    inicio = mantenimiento.audit.events_of_type(EVENT_CLEANUP_STARTED)
    assert len(inicio) == 1
    assert inicio[0]["payload"] == {"planned": 1, "older_than_hours": 1}
    final = mantenimiento.audit.events_of_type(EVENT_CLEANUP)
    assert len(final) == 1
    assert final[0]["payload"] == {"removed": 1, "failed": 0}


def test_si_el_resultado_no_se_registra_el_error_lo_dice_y_el_inicio_queda(
    mantenimiento: Kernel, platform_token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    temporal = _temporal_antiguo(mantenimiento.context.config_dir)
    error = sqlite3.OperationalError("disk I/O error")
    _falla_el_registro_de(mantenimiento.maintenance._audit, EVENT_CLEANUP, monkeypatch, error)

    with pytest.raises(StorageError, match="no se pudo registrar su resultado") as caso:
        mantenimiento.maintenance.apply_cleanup(platform_token, older_than_hours=1, confirmed=True)

    assert caso.value.__cause__ is error
    # Ya borrado: el límite está documentado. Lo que no puede pasar es un éxito sin constancia.
    assert not temporal.exists()
    assert len(mantenimiento.audit.events_of_type(EVENT_CLEANUP_STARTED)) == 1
    assert mantenimiento.audit.events_of_type(EVENT_CLEANUP) == []


def test_sin_temporales_la_limpieza_registra_inicio_y_resultado_en_cero(
    mantenimiento: Kernel, platform_token: str
) -> None:
    mantenimiento.context.config_dir.mkdir(parents=True, exist_ok=True)

    resultado = mantenimiento.maintenance.apply_cleanup(
        platform_token, older_than_hours=1, confirmed=True
    )

    assert resultado["planeados"] == 0
    inicio = mantenimiento.audit.events_of_type(EVENT_CLEANUP_STARTED)
    final = mantenimiento.audit.events_of_type(EVENT_CLEANUP)
    assert [e["payload"] for e in inicio] == [{"planned": 0, "older_than_hours": 1}]
    assert [e["payload"] for e in final] == [{"removed": 0, "failed": 0}]
