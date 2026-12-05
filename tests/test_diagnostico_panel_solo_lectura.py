"""Pruebas del diagnóstico de solo lectura. Usan bases temporales con el esquema real de la aplicación.

Ninguna prueba toca storage/, config/ ni reports/ del repositorio.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.interfaces.gui.readmodels import HIGH_SEVERITY_EVENTS, severity_of
from natxajo_auditor.security import sessions
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations

RUTA_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "diagnostico_panel_solo_lectura.py"
NOMBRE_MODULO = "diagnostico_panel_solo_lectura"
# Valores sintéticos y distintivos: ninguno debe aparecer en la salida.
USUARIO = "usuario-canario-7Q"
HASH_DE_CONTRASENA = "pbkdf2$canario-de-hash-QZ91"
TOKEN = "token-canario-Kx82-no-debe-salir"
RAZON_CON_RUTA = "C:\\Usuarios\\usuario-canario-7Q\\AppData\\plugin.zip"
CUENTA_HASH = hashlib.sha256(USUARIO.encode("utf-8")).hexdigest()[:8]

CASOS_CLASIFICACION = [
    ("operation.denied", "rechazo esperado"),
    ("plugin.rejected", "rechazo esperado"),
    ("installation.code_rejected", "rechazo esperado"),
    ("plugin.quarantined", "bloqueo"),
    ("plugin.publisher_revoked", "bloqueo"),
    ("account.login_blocked", "bloqueo"),
    ("report.failed", "error"),
]
OTROS_EVENTOS = [
    ("session.limit_reached", "seguridad"),
    ("account.login_failed", "seguridad"),
    ("operation.executed", "seguridad"),
    ("operation.failed", "seguridad"),
    ("session.expired", "seguridad"),
    ("plugin.enabled", "operativo"),
    ("report.exported", "operativo"),
    ("installation.completed", "seguridad"),
]


def _modulo() -> ModuleType:
    if NOMBRE_MODULO in sys.modules:
        return sys.modules[NOMBRE_MODULO]
    especificacion = importlib.util.spec_from_file_location(NOMBRE_MODULO, RUTA_SCRIPT)
    assert especificacion is not None and especificacion.loader is not None
    modulo = importlib.util.module_from_spec(especificacion)
    # Se registra antes de ejecutarlo: dataclasses busca el módulo en sys.modules.
    sys.modules[NOMBRE_MODULO] = modulo
    especificacion.loader.exec_module(modulo)
    return modulo


def _ejecutar(ruta: Path) -> int:
    return int(_modulo().main(["--base", str(ruta)]))


def _crear_base(ruta: Path) -> None:
    database = Database(ruta)
    database.open()
    try:
        apply_migrations(database)
    finally:
        database.close()


@pytest.fixture
def base(tmp_path: Path) -> Path:
    """Base temporal con las migraciones reales de la aplicación."""
    ruta = tmp_path / "natxajo.db"
    _crear_base(ruta)
    return ruta


@contextmanager
def _sqlite(ruta: Path) -> Iterator[sqlite3.Connection]:
    conexion = sqlite3.connect(ruta)
    try:
        yield conexion
        conexion.commit()
    finally:
        conexion.close()


def _cuenta(ruta: Path, usuario: str = USUARIO) -> None:
    with _sqlite(ruta) as conexion:
        conexion.execute(
            "INSERT INTO accounts (username, password_hash, status) VALUES (?, ?, 'active')",
            (usuario, HASH_DE_CONTRASENA),
        )


def _evento(
    ruta: Path,
    tipo: str,
    *,
    categoria: str = "seguridad",
    payload: dict[str, Any] | None = None,
) -> None:
    with _sqlite(ruta) as conexion:
        conexion.execute(
            "INSERT INTO audit_events (event_id, event_type, payload, category, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                tipo,
                json.dumps(payload or {}),
                categoria,
                to_iso(datetime.now(UTC)),
            ),
        )


def _sesion(
    ruta: Path,
    *,
    token: str,
    ultima: datetime,
    expira: datetime,
    usuario: str = USUARIO,
    revocada: datetime | None = None,
) -> None:
    with _sqlite(ruta) as conexion:
        conexion.execute(
            "INSERT INTO sessions (token_hash, username, created_at, last_activity, expires_at, "
            "revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                hashlib.sha256(token.encode("utf-8")).hexdigest(),
                usuario,
                to_iso(ultima),
                to_iso(ultima),
                to_iso(expira),
                None if revocada is None else to_iso(revocada),
            ),
        )


def _sha256(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def test_el_archivo_no_cambia_ni_aparecen_archivos_nuevos(
    base: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _cuenta(base)
    _evento(base, "operation.denied", payload={"permission": "accounts.manage"})
    antes = _sha256(base)
    listado_antes = sorted(p.name for p in base.parent.iterdir())

    assert _ejecutar(base) == 0

    assert _sha256(base) == antes
    assert sorted(p.name for p in base.parent.iterdir()) == listado_antes
    assert "ALERTAS DE GRAVEDAD ALTA: 1" in capsys.readouterr().out


def test_la_conexion_no_permite_escribir(base: Path) -> None:
    conexion = _modulo().abrir_solo_lectura(base)
    try:
        with pytest.raises(sqlite3.OperationalError):
            conexion.execute("CREATE TABLE prueba (x INTEGER)")
    finally:
        conexion.close()


@pytest.mark.parametrize(("tipo", "resultado"), CASOS_CLASIFICACION)
def test_cada_tipo_de_gravedad_alta_tiene_su_resultado(
    base: Path, capsys: pytest.CaptureFixture[str], tipo: str, resultado: str
) -> None:
    _evento(base, tipo)

    assert _ejecutar(base) == 0

    salida = capsys.readouterr().out
    assert f"tipo={tipo}" in salida
    assert f"resultado={resultado}" in salida
    assert f"acción={tipo.split('.', 1)[1]}" in salida


def test_el_conjunto_coincide_con_la_gravedad_alta_de_readmodels() -> None:
    modulo = _modulo()
    assert set(modulo.RESULTADO_POR_TIPO) == set(HIGH_SEVERITY_EVENTS)
    assert {tipo for tipo, _ in CASOS_CLASIFICACION} == set(HIGH_SEVERITY_EVENTS)
    for tipo in HIGH_SEVERITY_EVENTS:
        assert severity_of(tipo, "seguridad") == "alta"


def test_eventos_de_otras_gravedades_no_aparecen(
    base: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for tipo, _ in CASOS_CLASIFICACION:
        _evento(base, tipo, categoria="seguridad")
    for tipo, categoria in OTROS_EVENTOS:
        assert severity_of(tipo, categoria) != "alta"
        _evento(base, tipo, categoria=categoria)

    assert _ejecutar(base) == 0

    salida = capsys.readouterr().out
    assert f"ALERTAS DE GRAVEDAD ALTA: {len(CASOS_CLASIFICACION)} en total" in salida
    assert salida.count("   tipo=") == len(CASOS_CLASIFICACION)
    for tipo, _ in OTROS_EVENTOS:
        assert f"tipo={tipo}" not in salida


def test_muestra_las_ultimas_50_y_el_total(base: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for numero in range(55):
        _evento(base, "operation.denied", payload={"permission": f"permiso-{numero:03d}"})

    assert _ejecutar(base) == 0

    salida = capsys.readouterr().out
    assert "ALERTAS DE GRAVEDAD ALTA: 55 en total; se muestran las últimas 50." in salida
    assert salida.count("   tipo=operation.denied") == 50
    assert "permission=permiso-054" in salida
    assert "permission=permiso-004" not in salida


def test_la_salida_no_revela_tokens_payload_usuarios_ni_hashes(
    base: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _cuenta(base)
    _evento(
        base,
        "plugin.rejected",
        payload={"source": USUARIO, "reason": RAZON_CON_RUTA},
    )
    _evento(
        base,
        "operation.denied",
        payload={"username": USUARIO, "permission": "accounts.manage", "reason": "sin permiso"},
    )
    ahora = datetime.now(UTC)
    _sesion(
        base,
        token=TOKEN,
        ultima=ahora - timedelta(minutes=1),
        expira=ahora + timedelta(hours=7),
    )

    assert _ejecutar(base) == 0

    captura = capsys.readouterr()
    salida = captura.out + captura.err
    secretos = [
        USUARIO,
        "canario",
        HASH_DE_CONTRASENA,
        TOKEN,
        hashlib.sha256(TOKEN.encode("utf-8")).hexdigest(),
        "AppData",
        "sin permiso",
        "reason",
        "username",
    ]
    for secreto in secretos:
        assert secreto not in salida
    assert "permission=accounts.manage" in salida
    assert f"cuenta={CUENTA_HASH}" in salida


def test_base_inexistente_no_se_crea(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ruta = tmp_path / "carpeta-inexistente" / "natxajo.db"

    assert _ejecutar(ruta) == 1

    assert not ruta.exists()
    assert not ruta.parent.exists()
    assert "No se encuentra la base de datos" in capsys.readouterr().err


def test_base_sin_esquema_se_rechaza_sin_modificarla(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ruta = tmp_path / "vacia.db"
    ruta.touch()

    assert _ejecutar(ruta) == 1

    assert ruta.stat().st_size == 0
    assert "falta la tabla audit_events" in capsys.readouterr().err


def test_una_sesion_caducada_se_marca_como_expirada(
    base: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _cuenta(base)
    ahora = datetime.now(UTC)
    _sesion(
        base,
        token="sesion-vigente",
        ultima=ahora - timedelta(minutes=1),
        expira=ahora + timedelta(hours=7),
    )
    _sesion(
        base,
        token="sesion-inactiva",
        ultima=ahora - timedelta(minutes=20),
        expira=ahora + timedelta(hours=7),
    )
    _sesion(
        base,
        token="sesion-absoluta",
        ultima=ahora - timedelta(minutes=1),
        expira=ahora - timedelta(seconds=30),
    )
    _sesion(
        base,
        token="sesion-revocada",
        ultima=ahora - timedelta(minutes=1),
        expira=ahora + timedelta(hours=7),
        revocada=ahora,
    )

    assert _ejecutar(base) == 0

    salida = capsys.readouterr().out
    assert salida.count("sesión=") == 3
    assert "estado: vigente" in salida
    assert salida.count("estado: caducada") == 2
    assert "caducada: más de 15 min sin actividad" in salida
    assert "caducada: pasó la caducidad absoluta" in salida
    assert "Sesiones sin revocar: 3 (vigentes: 1, caducadas: 2)" in salida
    assert "Sesiones expiradas que siguen marcadas como activas: 2" in salida


def test_mas_de_tres_sesiones_vigentes_de_una_cuenta_se_senalan(
    base: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _cuenta(base)
    ahora = datetime.now(UTC)
    for numero in range(4):
        _sesion(
            base,
            token=f"sesion-{numero}",
            ultima=ahora,
            expira=ahora + timedelta(hours=7),
        )

    assert _ejecutar(base) == 0

    salida = capsys.readouterr().out
    assert (
        f"AVISO: cuentas con más de 3 sesiones vigentes (hash de cuenta): {CUENTA_HASH}" in salida
    )


def test_la_ruta_con_espacios_se_abre(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ruta = tmp_path / "copia de seguridad" / "natxajo.db"
    ruta.parent.mkdir()
    _crear_base(ruta)
    _evento(ruta, "report.failed", payload={"format": "pdf", "reason": RAZON_CON_RUTA})

    assert _ejecutar(ruta) == 0

    salida = capsys.readouterr().out
    assert "tipo=report.failed" in salida
    assert "format=pdf" in salida
    assert "usuario-canario" not in salida


@pytest.mark.parametrize(
    ("ultima_menos", "expira_mas", "esperado_vigente"),
    [
        (timedelta(minutes=15), timedelta(hours=1), True),
        (timedelta(minutes=15, seconds=1), timedelta(hours=1), False),
        (timedelta(minutes=1), timedelta(seconds=0), False),
        (timedelta(minutes=1), timedelta(hours=1), True),
    ],
)
def test_estado_de_sesion_coincide_con_la_aplicacion(
    ultima_menos: timedelta, expira_mas: timedelta, esperado_vigente: bool
) -> None:
    ahora = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    ultima = to_iso(ahora - ultima_menos)
    expira = to_iso(ahora + expira_mas)

    estado = _modulo().estado_de_sesion(ultima, expira, ahora)

    assert (estado == "vigente") is esperado_vigente
    assert sessions._is_live(ultima, expira, ahora) is esperado_vigente


def test_las_reglas_de_sesion_coinciden_con_la_aplicacion() -> None:
    modulo = _modulo()
    assert modulo.INACTIVIDAD_MAXIMA == sessions.IDLE_TIMEOUT
    assert modulo.CADUCIDAD_ABSOLUTA == sessions.ABSOLUTE_TIMEOUT
    assert modulo.SESIONES_MAXIMAS_POR_CUENTA == sessions.MAX_CONCURRENT_SESSIONS
    assert modulo.LIMITE_ALERTAS == 50
