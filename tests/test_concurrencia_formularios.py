"""Concurrencia en la edición de formularios (fase 6, F6-2).

Regresiones de: guardados simultáneos que se pisan entre sí; un guardado que se intercala entre el cambio del
archivo y su evento de auditoría; una reversión que pisa un cambio posterior; y la exclusión entre procesos.
La exclusión entre procesos se prueba solo en POSIX: en Windows no se ha ejecutado.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError, ValidationError
from natxajo_auditor.core.utilities import sha256_bytes
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import editor
from tests.test_editor_formularios import _admin, _archivo, _formulario, mundo  # noqa: F401

SRC = Path(__file__).resolve().parents[1] / "src"
CODIGO_OTRO_PROCESO = (
    "import sys\n"
    "from pathlib import Path\n"
    "from natxajo_auditor.core.exceptions import ValidationError\n"
    "from natxajo_auditor.pruebas import editor\n"
    "try:\n"
    "    with editor.bloqueo(Path(sys.argv[1]), espera=0.3):\n"
    "        print('obtenido')\n"
    "except ValidationError:\n"
    "    print('ocupado')\n"
)


def _ids_en_archivo(carpeta: Path) -> list[str]:
    datos = json.loads((carpeta / "formularios.json").read_text(encoding="utf-8"))
    return sorted(entrada["id"] for entrada in datos["formularios"])


# ----- Guardados simultáneos ------------------------------------------------------------------


def test_guardados_simultaneos_no_pierden_ningun_formulario(tmp_path: Path) -> None:
    ids = [f"form-h{h}-i{i}" for h in range(8) for i in range(5)]
    errores: list[BaseException] = []

    def trabajar(lote: list[str]) -> None:
        for identificador in lote:
            try:
                editor.guardar(tmp_path, _formulario(id=identificador), "crear")
            except BaseException as exc:  # noqa: BLE001 - se recoge para comprobarlo en el hilo principal
                errores.append(exc)

    hilos = [threading.Thread(target=trabajar, args=(ids[h * 5 : (h + 1) * 5],)) for h in range(8)]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(timeout=60)

    assert errores == []
    assert _ids_en_archivo(tmp_path) == sorted(ids)


def test_un_bloqueo_retenido_por_otro_hilo_hace_esperar_y_luego_falla(tmp_path: Path) -> None:
    retenido = threading.Event()
    liberar = threading.Event()

    def retener() -> None:
        with editor.bloqueo(tmp_path):
            retenido.set()
            liberar.wait(timeout=30)

    hilo = threading.Thread(target=retener)
    hilo.start()
    try:
        assert retenido.wait(timeout=10)
        with (
            pytest.raises(ValidationError, match="sigue en curso"),
            editor.bloqueo(tmp_path, espera=0.2),
        ):
            pass
    finally:
        liberar.set()
        hilo.join(timeout=30)

    with editor.bloqueo(tmp_path, espera=5):
        pass


def test_el_mismo_hilo_puede_entrar_de_nuevo_sin_bloquearse(tmp_path: Path) -> None:
    with editor.bloqueo(tmp_path, espera=1):
        editor.guardar(tmp_path, _formulario(id="dentro"), "crear")
        with editor.bloqueo(tmp_path, espera=1):
            editor.guardar(tmp_path, _formulario(id="anidado"), "crear")
    assert _ids_en_archivo(tmp_path) == ["anidado", "dentro"]


def test_el_bloqueo_crea_la_carpeta_si_todavia_no_existe(tmp_path: Path) -> None:
    carpeta = tmp_path / "pruebas" / "nueva"
    assert not carpeta.exists()
    with editor.bloqueo(carpeta, espera=1):
        pass
    assert (carpeta / f"{editor.ARCHIVO_FORMULARIOS}.lock").is_file()


@pytest.mark.skipif(
    sys.platform == "win32", reason="la exclusión entre procesos no se ha ejecutado en Windows"
)
def test_el_bloqueo_es_exclusivo_entre_procesos(tmp_path: Path) -> None:
    entorno = {**os.environ, "PYTHONPATH": str(SRC)}

    def otro_proceso() -> str:
        resultado = subprocess.run(
            [sys.executable, "-c", CODIGO_OTRO_PROCESO, str(tmp_path)],
            env=entorno,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        return resultado.stdout.strip()

    with editor.bloqueo(tmp_path):
        assert otro_proceso() == "ocupado"
    assert otro_proceso() == "obtenido"


def test_el_nombre_de_cada_copia_es_distinto() -> None:
    nombres = {editor._nombre_respaldo() for _ in range(500)}
    assert len(nombres) == 500


# ----- Reversión ------------------------------------------------------------------------------


def test_deshacer_no_pisa_un_cambio_posterior_al_guardado(tmp_path: Path) -> None:
    resultado = editor.guardar(tmp_path, _formulario(id="primero"), "crear")
    cambio_externo = b'{"version": 1, "formularios": []}\n'
    (tmp_path / "formularios.json").write_bytes(cambio_externo)

    with pytest.raises(ValidationError, match="cambió después del guardado"):
        editor.deshacer(tmp_path, resultado)

    assert (tmp_path / "formularios.json").read_bytes() == cambio_externo


def test_deshacer_revierte_un_guardado_intacto(tmp_path: Path) -> None:
    editor.guardar(tmp_path, _formulario(id="base"), "crear")
    antes = (tmp_path / "formularios.json").read_bytes()
    resultado = editor.guardar(tmp_path, _formulario(id="nuevo"), "crear")

    editor.deshacer(tmp_path, resultado)

    assert (tmp_path / "formularios.json").read_bytes() == antes
    if resultado.respaldo is not None:
        assert not (tmp_path / resultado.respaldo).exists()


# ----- Servicio: archivo, evento y reversión van juntos ---------------------------------------


def test_el_ultimo_evento_coincide_con_el_contenido_del_archivo(mundo: Kernel) -> None:  # noqa: F811
    token = _admin(mundo)
    mundo.pruebas.guardar_formulario(token, _formulario(id="uno"), modo="crear", confirmed=True)
    mundo.pruebas.guardar_formulario(token, _formulario(id="dos"), modo="crear", confirmed=True)

    eventos = mundo.audit.events_of_type("pruebas.formulario_guardado")
    contenido = _archivo(mundo).read_bytes()
    assert len(eventos) == 2
    assert eventos[-1]["payload"]["huella_nueva"] == sha256_bytes(contenido)


def test_si_fallan_la_auditoria_y_la_reversion_se_dice_que_revisar(
    mundo: Kernel,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _admin(mundo)
    archivo = _archivo(mundo)

    def auditoria_caida(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("auditoría no disponible")

    def reversion_caida(*_args: object, **_kwargs: object) -> None:
        raise OSError("disco de solo lectura")

    monkeypatch.setattr(mundo.pruebas._audit, "record", auditoria_caida)
    monkeypatch.setattr(editor, "deshacer", reversion_caida)
    with pytest.raises(StorageError, match="no se pudo registrar ni revertir"):
        mundo.pruebas.guardar_formulario(
            token, _formulario(id="nuevo"), modo="crear", confirmed=True
        )
    monkeypatch.undo()

    # El cambio sigue en el archivo porque la reversión falló: el error lo dice y no se oculta.
    assert "nuevo" in archivo.read_text(encoding="utf-8")


def test_guardados_simultaneos_en_el_servicio_dejan_un_evento_por_cambio(
    mundo: Kernel,  # noqa: F811
) -> None:
    token = _admin(mundo)
    errores: list[BaseException] = []
    ids = [f"svc-{i}" for i in range(4)]

    def guardar(identificador: str) -> None:
        try:
            mundo.pruebas.guardar_formulario(
                token, _formulario(id=identificador), modo="crear", confirmed=True
            )
        except BaseException as exc:  # noqa: BLE001 - se recoge para comprobarlo en el hilo principal
            errores.append(exc)

    hilos = [threading.Thread(target=guardar, args=(i,)) for i in ids]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(timeout=120)

    assert errores == []
    eventos = mundo.audit.events_of_type("pruebas.formulario_guardado")
    assert sorted(
        e["payload"]["formulario"] for e in eventos if e["payload"]["formulario"] in ids
    ) == sorted(ids)
    assert all(i in _archivo(mundo).read_text(encoding="utf-8") for i in ids)
