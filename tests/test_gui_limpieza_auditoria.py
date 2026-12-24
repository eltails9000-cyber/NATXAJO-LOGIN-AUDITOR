"""Limpieza desde la GUI: una operación que no queda auditada no se presenta como éxito (fase 9, punto 4).

La limpieza registra primero su intención. Si esa escritura falla, no borra nada y la API responde con un error.
Si el resultado no puede registrarse después de borrar, la API también responde con error y la operación no se
informa como completada. La página solo muestra un aviso verde cuando la limpieza termina sin archivos sin borrar.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from natxajo_auditor.storage.audit import AuditLog
from tests.conftest import ADMIN_PASSWORD
from tests.gui_cliente import ClienteGui
from tests.test_gui_acciones import admin, mundo  # noqa: F401  (fixtures reutilizadas)

RAIZ = Path(__file__).resolve().parent.parent
PAGINAS = RAIZ / "src" / "natxajo_auditor" / "interfaces" / "gui" / "static" / "pages.js"
EVENTO_INICIO = "maintenance.cleanup_started"


def test_si_no_se_puede_registrar_el_inicio_la_gui_no_informa_exito(
    admin: ClienteGui,  # noqa: F811  (fixture)
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reautenticado = admin.pedir(
        "POST", "/api/sesion/reautenticar", datos={"contrasena": ADMIN_PASSWORD}
    )
    assert reautenticado.estado == 200
    original = AuditLog.record

    def registro_que_falla(
        self: AuditLog, event_type: str, *args: object, **kwargs: object
    ) -> object:
        if event_type == EVENTO_INICIO:
            raise sqlite3.OperationalError("auditoría no disponible")
        return original(self, event_type, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AuditLog, "record", registro_que_falla)
    respuesta = admin.pedir(
        "POST", "/api/acciones/mantenimiento/limpiar", datos={"horas": 24, "confirmado": True}
    )
    # Un fallo no previsto se responde como error interno genérico: nunca como éxito con datos de limpieza,
    # y el mensaje no repite el texto de la excepción.
    assert respuesta.estado == 500
    assert respuesta.codigo == "interno"
    assert "eliminados" not in (respuesta.datos or {})
    assert "auditoría no disponible" not in respuesta.mensaje


def test_la_pagina_no_muestra_como_exito_una_limpieza_con_archivos_sin_borrar() -> None:
    texto = PAGINAS.read_text(encoding="utf-8")
    # Con archivos sin borrar el aviso es de tipo "aviso" y su título no dice que todo se aplicó.
    assert 'tipo: (r) => (r.fallidos ? "aviso" : "ok")' in texto
    assert '"Limpieza incompleta"' in texto
    assert 'typeof exito.titulo === "function"' in texto
