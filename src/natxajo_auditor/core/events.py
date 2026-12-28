"""Contratos de eventos: catálogo cerrado, categoría y claves de carga de cada tipo.

Un evento solo puede publicarse si su nombre está en el catálogo y su carga tiene exactamente
las claves declaradas (obligatorias y opcionales). Los valores son escalares JSON o listas de
texto. Las claves que parecen secretos se rechazan aunque el catálogo no las declare.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.secretos import tiene_forma_etiquetada, tiene_fragmento_sin_etiqueta
from natxajo_auditor.core.utilities import to_iso

COMPANY_ID = re.compile(r"[a-z][a-z0-9-]{2,39}")
_SECRET_HINTS = ("password", "contrase", "token", "secret", "clave", "ficha")


class Category(StrEnum):
    OPERATIONAL = "operativo"
    SECURITY = "seguridad"


@dataclass(frozen=True)
class EventSpec:
    category: Category
    required: frozenset[str]
    optional: frozenset[str] = frozenset()
    # Campos de texto libre: pueden llevar una credencial sin etiqueta. Además de la forma etiquetada,
    # se rechaza cualquier fragmento con forma de credencial. No se usa en hashes ni identificadores.
    free_text: frozenset[str] = frozenset()


def _spec(
    category: Category,
    required: str = "",
    optional: str = "",
    free_text: str = "",
) -> EventSpec:
    return EventSpec(
        category=category,
        required=frozenset(required.split()),
        optional=frozenset(optional.split()),
        free_text=frozenset(free_text.split()),
    )


_OP = Category.OPERATIONAL
_SEC = Category.SECURITY

CATALOG: Mapping[str, EventSpec] = {
    "kernel.started": _spec(_OP, "version"),
    "kernel.stopped": _spec(_OP),
    "module.enabled": _spec(_OP, "module"),
    "module.disabled": _spec(_OP, "module"),
    "version.activated": _spec(_OP, "from to reason"),
    "plugin.installed": _spec(_OP, "plugin version publisher trust_level"),
    "plugin.rejected": _spec(_SEC, "source reason"),
    "plugin.enabled": _spec(_OP, "plugin version"),
    "plugin.disabled": _spec(_OP, "plugin", "reason"),
    "plugin.uninstalled": _spec(_OP, "plugin version"),
    "plugin.reviewed": _spec(_SEC, "plugin version reviewer decision", "integrity"),
    "plugin.publisher_registered": _spec(_SEC, "publisher trust_level username"),
    "plugin.publisher_revoked": _spec(_SEC, "publisher disabled username"),
    "account.created": _spec(_SEC, "username roles"),
    "account.login_failed": _spec(_SEC, "username locked"),
    "account.login_blocked": _spec(_SEC, "username"),
    "account.authenticated": _spec(_SEC, "username"),
    "account.status_changed": _spec(_SEC, "username status"),
    "account.password_changed": _spec(_SEC, "username"),
    "account.roles_changed": _spec(_SEC, "username roles"),
    "session.opened": _spec(_SEC, "username"),
    "session.expired": _spec(_SEC, "username"),
    "security.rate_limited": _spec(_SEC, "scope username"),
    "session.closed": _spec(_SEC, "username"),
    "session.closed_all": _spec(_SEC, "username"),
    "session.reauthenticated": _spec(_SEC, "username"),
    "session.limit_reached": _spec(_SEC, "username"),
    "grant.requested": _spec(_SEC, "grant username permission"),
    "grant.approved": _spec(_SEC, "grant approver permission"),
    "grant.rejected": _spec(_SEC, "grant actor"),
    "grant.revoked": _spec(_SEC, "grant actor"),
    "operation.denied": _spec(_SEC, "username permission reason", "empresa_destino"),
    "operation.executed": _spec(_SEC, "username permission critical"),
    "operation.failed": _spec(_SEC, "username permission critical error"),
    "trabajo.credencial_emitida": _spec(_SEC, "username trabajo permisos"),
    "installation.code_issued": _spec(_SEC),
    "installation.code_rejected": _spec(_SEC, "intentos"),
    "installation.completed": _spec(_SEC, "username"),
    # Recuperación de contraseña. Ninguno de estos eventos lleva el código, su hash ni la contraseña.
    "recovery.requested": _spec(_SEC, "solicitud username"),
    "recovery.request_ignored": _spec(_SEC, "motivo", "username"),
    "recovery.approved": _spec(_SEC, "solicitud username aprobada_por minutos"),
    "recovery.rejected": _spec(_SEC, "solicitud username decidida_por"),
    "recovery.expired": _spec(_SEC, "solicitud username"),
    "recovery.code_rejected": _spec(_SEC, "solicitud username intentos"),
    "recovery.blocked": _spec(_SEC, "solicitud username"),
    "recovery.completed": _spec(_SEC, "solicitud username"),
    # Clave de recuperación de un administrador. Los nombres de campo no llevan «clave»: el catálogo los rechaza.
    "recovery_key.issued": _spec(_SEC, "username identificador vence_en"),
    "recovery_key.checked": _spec(_SEC, "username valida"),
    "recovery_key.revoked": _spec(_SEC, "username identificador motivo"),
    "recovery_key.expired": _spec(_SEC, "username identificador"),
    "recovery_key.rejected": _spec(_SEC, "motivo", "username"),
    "recovery_key.used": _spec(_SEC, "username identificador"),
    "company.created": _spec(_SEC, "empresa nombre"),
    "audit.run_recorded": _spec(_OP, "run_id profile passed failed not_evaluable risk"),
    "report.exported": _spec(_OP, "run_id report_id format"),
    "report.failed": _spec(_OP, "run_id format reason"),
    "maintenance.cleanup_started": _spec(_OP, "planned", "older_than_hours"),
    "maintenance.cleanup_applied": _spec(_OP, "removed", "failed"),
    "event.requeued": _spec(_SEC, "event_id name"),
    "configuration.restored": _spec(_SEC, "archivo"),
    "backup.restore_started": _spec(_SEC, "archivo sha256"),
    "backup.restore_completed": _spec(_SEC, "archivo sha256 copia_previa"),
    "backup.restore_failed": _spec(_SEC, "archivo fase motivo"),
    "plugin.quarantined": _spec(_SEC, "plugin version reason username"),
    "plugin.quarantine_released": _spec(_SEC, "plugin version username"),
    "plugin.updated": _spec(_OP, "plugin from to publisher username"),
    "plugin.rolled_back": _spec(_OP, "plugin from to username"),
    "pruebas.objetivo_registrado": _spec(_SEC, "origen autorizacion", free_text="autorizacion"),
    "pruebas.formulario_descubierto": _spec(
        _SEC, "origen codigo formularios desafios", "error", free_text="error"
    ),
    "pruebas.excepcion_publica_autorizada": _spec(_SEC, "origen motivo", free_text="motivo"),
    "pruebas.autorizacion_caducada": _spec(_SEC, "origen autorizacion_id expira_en"),
    "pruebas.autorizacion_declarada": _spec(
        _SEC,
        "origen autorizacion_id expira_en referencia motivo",
        "evidencia_sha256",
        free_text="referencia motivo",
    ),
    "pruebas.autorizacion_revocada": _spec(
        _SEC, "origen autorizacion_id motivo", free_text="motivo"
    ),
    "pruebas.autorizacion_verificada": _spec(
        _SEC, "origen autorizacion_id verificacion_id desafio_id metodo direcciones"
    ),
    # El token del desafío nunca se registra: ni en estos eventos ni en ningún otro.
    "pruebas.verificacion_iniciada": _spec(_SEC, "origen desafio_id metodo expira_en"),
    "pruebas.verificacion_fallida": _spec(
        _SEC, "origen desafio_id metodo motivo", free_text="motivo"
    ),
    "pruebas.ejecucion_con_destino_publico": _spec(
        _SEC, "run_id origen autorizacion_id verificacion_id expira_en direcciones"
    ),
    "pruebas.formulario_guardado": _spec(
        _SEC, "formulario accion respaldo huella_anterior huella_nueva"
    ),
    "pruebas.ejecucion_iniciada": _spec(_SEC, "run_id suite origen formulario casos"),
    "pruebas.ejecucion_terminada": _spec(
        _SEC, "run_id estado motivo_cierre pass fail blocked error skipped requests"
    ),
    "pruebas.ejecucion_recuperada": _spec(_OP, "run_id resultados solicitudes"),
    "pruebas.informe_exportado": _spec(_OP, "run_id formato sha256"),
    "pruebas.interactiva_iniciada": _spec(_SEC, "sesion origen tipo_cuerpo campos"),
    "pruebas.interactiva_disponibilidad": _spec(_OP, "sesion intentos disponible ultimo_codigo"),
    "pruebas.interactiva_enviada": _spec(
        _SEC, "sesion metodo confirmacion codigo duracion_ms resultado"
    ),
    "pruebas.interactiva_cancelada": _spec(_SEC, "sesion motivo", free_text="motivo"),
}

JsonValue = str | int | bool | None | list[str]


@dataclass(frozen=True)
class Event:
    event_id: str
    name: str
    category: Category
    occurred_at: str
    company_id: str | None
    actor: str | None
    payload: dict[str, JsonValue]


def build_event(
    name: str,
    payload: Mapping[str, Any],
    *,
    event_id: str,
    occurred_at: datetime,
    company_id: str | None = None,
    actor: str | None = None,
) -> Event:
    """Valida un evento contra el catálogo y devuelve su versión inmutable."""
    spec = CATALOG.get(name)
    if spec is None:
        raise ValidationError(f"evento no declarado en el catálogo: {name}")
    keys = set(payload)
    missing = sorted(spec.required - keys)
    if missing:
        raise ValidationError(f"evento {name}: faltan claves {missing}")
    extra = sorted(keys - spec.required - spec.optional)
    if extra:
        raise ValidationError(f"evento {name}: claves no declaradas {extra}")
    for key in keys:
        if any(hint in key.lower() for hint in _SECRET_HINTS):
            raise ValidationError(f"evento {name}: la clave {key} parece sensible")
        for texto in _textos(payload[key]):
            if tiene_forma_etiquetada(texto):
                raise ValidationError(f"evento {name}: el valor de {key} parece sensible")
            if key in spec.free_text and tiene_fragmento_sin_etiqueta(texto):
                raise ValidationError(
                    f"evento {name}: el valor de {key} parece contener un secreto"
                )
    if company_id is not None and not COMPANY_ID.fullmatch(company_id):
        raise ValidationError(f"identificador de empresa no válido: {company_id}")
    return Event(
        event_id=event_id,
        name=name,
        category=spec.category,
        occurred_at=to_iso(occurred_at),
        company_id=company_id,
        actor=actor,
        payload={key: _normalize(name, key, payload[key]) for key in sorted(keys)},
    )


def _textos(valor: object) -> list[str]:
    """Las cadenas de un valor admitido: el texto mismo o los elementos de una lista de texto."""
    if isinstance(valor, str):
        return [valor]
    if isinstance(valor, (list, tuple)):
        return [item for item in valor if isinstance(item, str)]
    return []


def _normalize(name: str, key: str, value: object) -> JsonValue:
    """Convierte un valor admitido en su forma JSON. Cualquier otro tipo se rechaza."""
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return [str(item) for item in value]
    raise ValidationError(f"evento {name}: valor no admitido en {key}")
