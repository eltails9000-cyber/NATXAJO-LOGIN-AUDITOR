"""Copias: nombres únicos, nunca sobrescritura y manifiestos que corresponden a su copia.

Las pruebas usan carpetas temporales. Ninguna toca la base real.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage import backups as backups_modulo
from natxajo_auditor.storage.backups import MANIFEST_SUFFIX, BackupManager

INSTANTE = "20260101T000000000000Z"


@pytest.fixture
def instante_fijo(monkeypatch: pytest.MonkeyPatch) -> None:
    """Todas las copias de la prueba reciben el mismo instante: la colisión más difícil."""
    monkeypatch.setattr(backups_modulo, "utc_stamp", lambda: INSTANTE)


def _origen(tmp_path: Path) -> Path:
    ruta = tmp_path / "origen.db"
    with contextlib.closing(sqlite3.connect(ruta)) as conexion:
        conexion.execute("CREATE TABLE t (valor TEXT)")
        conexion.execute("INSERT INTO t VALUES ('a')")
        conexion.commit()
    return ruta


def _manifiesto(copia: Path) -> Path:
    return copia.with_name(copia.name + MANIFEST_SUFFIX)


def test_el_primer_nombre_sigue_el_formato_de_siempre(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    assert copia.name == f"{INSTANTE}-antes-origen.db"
    assert gestor.problem(copia) is None


def test_dos_copias_con_el_mismo_instante_no_se_pisan(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    origen = _origen(tmp_path)
    primera = gestor.create(origen, label="antes")
    contenido = primera.read_bytes()
    manifiesto = _manifiesto(primera).read_bytes()

    segunda = gestor.create(origen, label="antes")

    assert segunda.name == f"{INSTANTE}-antes-2-origen.db"
    assert primera.read_bytes() == contenido
    assert _manifiesto(primera).read_bytes() == manifiesto
    assert gestor.problem(primera) is None
    assert gestor.problem(segunda) is None
    assert gestor.integrity()["status"] == "healthy"


def test_un_fallo_al_crear_no_borra_la_copia_existente(
    tmp_path: Path, instante_fijo: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    origen = _origen(tmp_path)
    primera = gestor.create(origen, label="antes")
    contenido = primera.read_bytes()
    manifiesto = _manifiesto(primera).read_bytes()

    def falla(_origen: Path, _destino: Path) -> None:
        raise sqlite3.DatabaseError("fallo simulado")

    monkeypatch.setattr(backups_modulo, "_copiar_sqlite", falla)
    with pytest.raises(StorageError, match="No se pudo crear la copia"):
        gestor.create(origen, label="antes")

    # La copia que ya existía sigue intacta, con su manifiesto.
    assert primera.read_bytes() == contenido
    assert _manifiesto(primera).read_bytes() == manifiesto
    # Y no queda ningún resto del intento fallido.
    assert not (gestor.backup_dir / f"{INSTANTE}-antes-2-origen.db").exists()
    assert not _manifiesto(gestor.backup_dir / f"{INSTANTE}-antes-2-origen.db").exists()


def test_un_manifiesto_huerfano_no_se_sobrescribe(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    gestor.backup_dir.mkdir(parents=True)
    huerfano = _manifiesto(gestor.backup_dir / f"{INSTANTE}-antes-origen.db")
    huerfano.write_text('{"sha256": "x", "backup": "otra"}', encoding="utf-8")
    contenido = huerfano.read_bytes()

    copia = gestor.create(_origen(tmp_path), label="antes")

    assert copia.name == f"{INSTANTE}-antes-2-origen.db"
    assert huerfano.read_bytes() == contenido
    assert gestor.problem(copia) is None


def test_un_manifiesto_de_otra_copia_no_valida_esta(tmp_path: Path, instante_fijo: None) -> None:
    gestor = BackupManager(tmp_path / "copias")
    origen = _origen(tmp_path)
    a = gestor.create(origen, label="a")
    b = gestor.create(origen, label="b")
    # Los dos contenidos son iguales, así que solo el nombre distingue los manifiestos.
    shutil.copy2(_manifiesto(a), _manifiesto(b))

    assert gestor.problem(b) == "el manifiesto no corresponde a esta copia"
    assert gestor.problem(a) is None
    assert gestor.integrity()["status"] == "degraded"


def test_un_manifiesto_anterior_sin_nombre_se_valida_por_hash(
    tmp_path: Path, instante_fijo: None
) -> None:
    gestor = BackupManager(tmp_path / "copias")
    copia = gestor.create(_origen(tmp_path), label="antes")
    datos = json.loads(_manifiesto(copia).read_text(encoding="utf-8"))
    del datos["backup"]
    _manifiesto(copia).write_text(json.dumps(datos), encoding="utf-8")

    assert gestor.problem(copia) is None

    with copia.open("ab") as salida:
        salida.write(b"alterada")
    assert gestor.problem(copia) == "el hash no coincide: la copia fue alterada"
