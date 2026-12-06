"""Manifiestos de copias: qué campos se exigen, cuáles son compatibles y qué no puede validar.

Campos: `sha256` es obligatorio. `backup` (nombre de la copia) es opcional solo para los manifiestos
anteriores, que no lo tienen: se acepta la ausencia de la clave, nunca un valor nulo ni de otro tipo.
`source` y `created_at` son informativos y no se validan. Las pruebas usan carpetas temporales.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from natxajo_auditor.storage import backups as backups_modulo
from natxajo_auditor.storage.backups import MANIFEST_SUFFIX, BackupManager

INSTANTE = "20260101T000000000000Z"


@pytest.fixture
def instante_fijo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backups_modulo, "utc_stamp", lambda: INSTANTE)


def _origen(tmp_path: Path, filas: tuple[str, ...] = ("a",)) -> Path:
    """Base de origen con las filas dadas. Sustituye la anterior; las copias ya hechas no cambian."""
    ruta = tmp_path / "origen.db"
    ruta.unlink(missing_ok=True)
    with contextlib.closing(sqlite3.connect(ruta)) as conexion:
        conexion.execute("CREATE TABLE t (valor TEXT)")
        for valor in filas:
            conexion.execute("INSERT INTO t VALUES (?)", (valor,))
        conexion.commit()
    return ruta


def _manifiesto(copia: Path) -> Path:
    return copia.with_name(copia.name + MANIFEST_SUFFIX)


def _editar(manifiesto: Path, cambios: dict[str, object], quitar: tuple[str, ...] = ()) -> None:
    datos = json.loads(manifiesto.read_text(encoding="utf-8"))
    datos.update(cambios)
    for clave in quitar:
        del datos[clave]
    manifiesto.write_text(json.dumps(datos), encoding="utf-8")


def test_un_manifiesto_actual_tiene_los_cuatro_campos(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    datos = json.loads(_manifiesto(copia).read_text(encoding="utf-8"))
    assert set(datos) == {"source", "backup", "sha256", "created_at"}
    assert datos["backup"] == copia.name


def test_un_manifiesto_sin_nombre_de_copia_se_valida_por_hash(
    tmp_path: Path, instante_fijo: None
) -> None:
    # Compatibilidad: así eran los manifiestos anteriores. Sin `backup`, solo el hash decide.
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    _editar(_manifiesto(copia), {}, quitar=("backup",))
    assert gestor.problem(copia) is None


def test_un_manifiesto_sin_hash_no_valida_ninguna_copia(
    tmp_path: Path, instante_fijo: None
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    _editar(_manifiesto(copia), {}, quitar=("sha256",))
    assert gestor.problem(copia) == "el manifiesto no contiene sha256"


def test_un_nombre_de_copia_nulo_no_es_ausencia(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    _editar(_manifiesto(copia), {"backup": None})
    assert gestor.problem(copia) == "el manifiesto no corresponde a esta copia"


def test_un_nombre_de_copia_de_otro_tipo_no_es_ausencia(
    tmp_path: Path, instante_fijo: None
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    _editar(_manifiesto(copia), {"backup": 7})
    assert gestor.problem(copia) == "el manifiesto no corresponde a esta copia"


def test_el_manifiesto_de_una_copia_no_valida_otra_con_distinto_contenido(
    tmp_path: Path, instante_fijo: None
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    origen = _origen(tmp_path, ("a",))
    primera = gestor.create(origen, label="a")
    _origen(tmp_path, ("a", "b"))
    segunda = gestor.create(origen, label="b")
    # El manifiesto de la primera, copiado sobre la segunda, nombra otra copia.
    shutil.copy2(_manifiesto(primera), _manifiesto(segunda))
    assert gestor.problem(segunda) == "el manifiesto no corresponde a esta copia"
    # Y aunque se quite el nombre, el hash no coincide con el contenido distinto.
    _editar(_manifiesto(segunda), {}, quitar=("backup",))
    assert gestor.problem(segunda) == "el hash no coincide: la copia fue alterada"
    assert gestor.problem(primera) is None


def test_una_copia_renombrada_con_su_manifiesto_deja_de_superar_la_verificacion(
    tmp_path: Path, instante_fijo: None
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    nueva = copia.with_name("otro-nombre.db")
    shutil.move(copia, nueva)
    shutil.move(_manifiesto(copia), _manifiesto(nueva))
    assert gestor.problem(nueva) == "el manifiesto no corresponde a esta copia"
