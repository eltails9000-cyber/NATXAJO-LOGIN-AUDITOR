"""Compatibilidad del argumento --excepcion-publica y del evento pruebas.excepcion_publica_autorizada.

Investigación (resumen, detalle en docs/PRUEBAS_HTTP.md):
- --excepcion-publica es la forma de la CLI para declarar la autorización de un destino público. El nombre induce
  a error («excepción»), pero es un comando público documentado en el CHANGELOG, y renombrarlo rompería los comandos
  ya escritos. No se cambia. Si se añade un nombre nuevo, el antiguo se conserva como alias.
- pruebas.excepcion_publica_autorizada está en el catálogo sin emisor desde la migración 17. El historial de
  auditoría puede contenerlo, así que se conserva en el catálogo con su especificación.

Estas pruebas fijan ambas cosas para que una limpieza futura no las rompa sin una decisión explícita.
"""

from __future__ import annotations

from natxajo_auditor.core.events import CATALOG
from natxajo_auditor.interfaces.cli.app import construir_parser

URL = "https://ejemplo.example"
AUTORIZACION = "Propietario: equipo de QA del ejemplo"
MOTIVO = "Laboratorio contratado, ticket 1234"
REFERENCIA = "TICKET-1234"


def test_la_cli_sigue_aceptando_excepcion_publica_con_su_destino() -> None:
    parser = construir_parser()
    args = parser.parse_args(
        [
            "targets",
            "add",
            URL,
            "--autorizacion",
            AUTORIZACION,
            "--excepcion-publica",
            MOTIVO,
            "--referencia",
            REFERENCIA,
        ]
    )
    assert args.excepcion_publica == MOTIVO
    assert args.referencia == REFERENCIA


def test_el_evento_heredado_sigue_declarado_con_su_especificacion() -> None:
    spec = CATALOG["pruebas.excepcion_publica_autorizada"]
    assert spec.required == frozenset({"origen", "motivo"})
    assert "motivo" in spec.free_text
