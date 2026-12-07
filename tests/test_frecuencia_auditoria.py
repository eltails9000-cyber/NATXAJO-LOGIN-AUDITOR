"""Coherencia entre AUT-016/017 y los límites reales, y compatibilidad de los snapshots v1.

El umbral de AUT-017 sale de core/limites.py: no existe una segunda configuración que pueda
divergir. El esquema del documento sigue en la versión 1, así que un documento v1 se valida y se
huella igual que antes del cambio. La huella fijada aquí se calculó con el código anterior.
"""

from __future__ import annotations

from typing import Any

import pytest

from natxajo_auditor.auditing.catalog import RULES_BY_ID, Status
from natxajo_auditor.auditing.engine import evaluate
from natxajo_auditor.auditing.snapshot import SCHEMA_VERSION, parse_snapshot
from natxajo_auditor.core.limites import LIMITE_INICIO_TOTAL

# Huella canónica de un documento v1 de referencia, calculada antes de este cambio.
HUELLA_V1 = "062a91c2a771b325f70d62c10aa5b3e5d3a980fd8775e7cd7e78a101a5d63235"


def _documento_v1(solicitudes: int) -> dict[str, Any]:
    return {
        "esquema": 1,
        "frecuencia": {"habilitado": True, "solicitudes_por_minuto": solicitudes},
        "contrasenas": {"longitud_minima": 12},
    }


def test_aut_017_toma_su_umbral_del_limite_real_de_inicio() -> None:
    assert RULES_BY_ID["AUT-017"].maximum == LIMITE_INICIO_TOTAL


def test_aut_016_y_017_siguen_siendo_reglas_de_la_seccion_de_frecuencia() -> None:
    assert RULES_BY_ID["AUT-016"].section == "frecuencia"
    assert RULES_BY_ID["AUT-017"].section == "frecuencia"


def test_el_esquema_de_snapshot_sigue_en_la_version_1() -> None:
    # Sin cambio de esquema: no hay migración de documentos ni lector nuevo que mantener.
    assert SCHEMA_VERSION == 1


def test_un_documento_v1_conserva_su_huella() -> None:
    assert parse_snapshot(_documento_v1(LIMITE_INICIO_TOTAL)).canonical_sha256() == HUELLA_V1


@pytest.mark.parametrize(
    ("solicitudes", "estado"),
    [
        (LIMITE_INICIO_TOTAL, Status.CUMPLE),
        (LIMITE_INICIO_TOTAL + 1, Status.NO_CUMPLE),
    ],
)
def test_aut_017_evalua_el_limite_real_sobre_un_documento_v1(
    solicitudes: int, estado: Status
) -> None:
    (resultado,) = evaluate(parse_snapshot(_documento_v1(solicitudes)), (RULES_BY_ID["AUT-017"],))
    assert resultado.status is estado


def test_un_documento_v1_sin_frecuencia_no_es_evaluable_para_aut_017() -> None:
    documento = {"esquema": 1, "contrasenas": {"longitud_minima": 12}}
    (resultado,) = evaluate(parse_snapshot(documento), (RULES_BY_ID["AUT-017"],))
    assert resultado.status is Status.NO_EVALUABLE
