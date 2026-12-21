"""Redacción de secretos, saneado de texto y almacenamiento de informes (fase 6, F6-1).

Regresiones de: valores con forma de secreto que llegan a un informe por un campo de texto libre; caracteres
de control en el TXT; hashes e identificadores que la redacción no debe tocar; permisos del archivo y de la
carpeta en POSIX; recuperación cuando falla la escritura; y un informe sustituido por un enlace fuera de la
carpeta de informes.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import uuid
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.secretos import MARCA_REDACCION, redactar_texto, tiene_forma_de_secreto
from natxajo_auditor.core.textos import escapar_control
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.informes import FORMATOS, renderizar
from natxajo_auditor.reporting.formats import FORMATS as FORMATOS_AUDITORIA
from natxajo_auditor.reporting.formats import render
from tests.test_informes import META, _crafted
from tests.test_pruebas_fiabilidad import _ejecucion_huerfana
from tests.test_pruebas_http import _admin

SECRETO_ETIQUETADO = "Zq7LmP2xVb9Kd4Wt"
SECRETO_BEARER = "eyJhbGciOiJIUzI1NiJ9"
SECRETO_FRAGMENTO = "Xq8LmZ2pRt7vWb4nKc9d"
SECRETO_CORTO = "Xy7!kLmN9p"
SECRETOS = (SECRETO_ETIQUETADO, SECRETO_BEARER, SECRETO_FRAGMENTO, SECRETO_CORTO)
META_HTTP: dict[str, Any] = {
    "solicitado_por": "admin",
    "generado_en": "2026-12-19T10:00:00Z",
    "version_plataforma": "prueba",
}


def _resultado(**campos: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "posicion": 1,
        "caso": "caso-uno",
        "formulario": "login",
        "tipo": "validacion",
        "cuenta": "cuenta-a",
        "resultado": "PASS",
        "esperado": "ACEPTADA",
        "observado": "ACEPTADA",
        "codigo_http": 200,
        "duracion_ms": 12,
        "motivo": "comportamiento esperado",
    }
    base.update(campos)
    return base


def _ejecucion(resultados: list[dict[str, Any]] | None = None, **cabecera: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "suite": "validation",
        "origen": "https://lab.local",
        "solicitado_por": "admin",
        "estado": "terminada",
        "motivo_cierre": "completa",
        "esquema_sha256": hashlib.sha256(b"esquema").hexdigest(),
        "resultados": resultados if resultados is not None else [_resultado()],
    }
    base.update(cabecera)
    return base


# ----- Redacción de texto ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("texto", "secreto"),
    [
        (f"password={SECRETO_ETIQUETADO} fin", SECRETO_ETIQUETADO),
        (f'{{"token": "{SECRETO_ETIQUETADO}"}}', SECRETO_ETIQUETADO),
        (f"access_token={SECRETO_ETIQUETADO}", SECRETO_ETIQUETADO),
        (f"/cb?code={SECRETO_ETIQUETADO}&estado=ok", SECRETO_ETIQUETADO),
        (f"Authorization: Bearer {SECRETO_BEARER}", SECRETO_BEARER),
        (f"sesion {SECRETO_FRAGMENTO} ok", SECRETO_FRAGMENTO),
        (f"clave {SECRETO_CORTO} fin", SECRETO_CORTO),
    ],
)
def test_redactar_oculta_el_valor_y_deja_una_marca(texto: str, secreto: str) -> None:
    assert tiene_forma_de_secreto(texto)
    salida = redactar_texto(texto)
    assert secreto not in salida
    assert MARCA_REDACCION in salida


@pytest.mark.parametrize(
    "texto",
    [
        "el servidor rechazó la solicitud (HTTP 403)",
        "AUT-001 HTTP 403 ms=12",
        "redirige fuera del formulario de inicio de sesión",
        "bloqueo observado: el servidor limitó la solicitud (HTTP 429)",
    ],
)
def test_el_texto_normal_no_se_altera(texto: str) -> None:
    assert not tiene_forma_de_secreto(texto)
    assert redactar_texto(texto) == texto


def test_la_redaccion_altera_un_hash_y_por_eso_no_se_aplica_a_los_hashes() -> None:
    # Un SHA-256 hexadecimal pasa la regla sin etiqueta. Por eso los campos de la lista de texto libre
    # excluyen los hashes: la huella de integridad debe quedar intacta en el informe.
    digest = hashlib.sha256(b"esquema").hexdigest()
    assert redactar_texto(digest) != digest


@pytest.mark.parametrize(
    ("texto", "esperado"),
    [
        ("a\tb", "a\\x09b"),
        ("linea\nsiguiente", "linea\\x0asiguiente"),
        ("\x00\x7f", "\\x00\\x7f"),
        ("\x9b", "\\x9b"),
        ("ñandú: sí", "ñandú: sí"),
    ],
)
def test_escapar_control_convierte_los_caracteres_de_control(texto: str, esperado: str) -> None:
    assert escapar_control(texto) == esperado


# ----- Informes de ejecuciones HTTP -----------------------------------------------------------


@pytest.mark.parametrize("formato", FORMATOS)
def test_ningun_formato_http_muestra_un_secreto_en_texto_libre(formato: str) -> None:
    ejecucion = _ejecucion(
        resultados=[
            _resultado(
                motivo=f"token={SECRETO_ETIQUETADO} rechazado",
                observado=f"Bearer {SECRETO_BEARER}",
                cuenta=f"cuenta {SECRETO_FRAGMENTO}",
                esperado=f"clave: {SECRETO_CORTO}",
            )
        ],
        suite=f"password: {SECRETO_CORTO}",
    )
    salida = renderizar(ejecucion, META_HTTP, formato)
    for secreto in SECRETOS:
        assert secreto.encode() not in salida
    assert b"caso-uno" in salida


@pytest.mark.parametrize("formato", ("json", "html"))
def test_los_hashes_y_los_identificadores_llegan_intactos(formato: str) -> None:
    ejecucion = _ejecucion()
    salida = renderizar(ejecucion, META_HTTP, formato)
    assert ejecucion["esquema_sha256"].encode() in salida
    assert ejecucion["id"].encode() in salida


def test_el_txt_no_deja_caracteres_de_control_ni_lineas_falsas() -> None:
    ejecucion = _ejecucion(resultados=[_resultado(motivo="linea\nRESULTADO: PASS\x1b[2J\rfin")])
    salida = renderizar(ejecucion, META_HTTP, "txt").decode("utf-8")
    assert "\x1b" not in salida
    assert "\r" not in salida
    assert "\nRESULTADO: PASS" not in salida
    assert "linea\\x0aRESULTADO: PASS\\x1b[2J\\x0dfin" in salida


def test_el_csv_conserva_la_neutralizacion_de_formulas() -> None:
    ejecucion = _ejecucion(resultados=[_resultado(motivo="=HYPERLINK(1)")])
    fila = renderizar(ejecucion, META_HTTP, "csv").decode("utf-8").splitlines()[1]
    assert "'=HYPERLINK(1)" in fila


# ----- Informes de auditoría de configuración -------------------------------------------------


@pytest.mark.parametrize("formato", FORMATOS_AUDITORIA)
def test_el_informe_de_auditoria_no_muestra_un_secreto(formato: str) -> None:
    run = _crafted(f"token={SECRETO_ETIQUETADO}")
    assert SECRETO_ETIQUETADO.encode() not in render(run, META, formato)


def test_el_informe_de_auditoria_json_conserva_la_huella_del_documento() -> None:
    run = _crafted("valor cualquiera")
    salida = render(run, META, "json").decode("utf-8")
    assert run.snapshot_sha256 in salida


# ----- Permisos, recuperación e integridad de archivos ----------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="los permisos POSIX no existen en Windows")
def test_el_informe_exportado_solo_lo_lee_su_propietario(arrancar: Any) -> None:
    kernel: Kernel = arrancar()
    token = _admin(kernel)
    run_id = _ejecucion_huerfana(kernel, resultados=1, solicitudes=1)
    kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)

    informe = kernel.pruebas.exportar(token, run_id, "json")

    ruta = Path(informe["ruta"])
    assert stat.S_IMODE(ruta.stat().st_mode) == 0o600
    assert stat.S_IMODE(ruta.parent.stat().st_mode) == 0o700


def test_un_fallo_al_escribir_no_deja_archivo_ni_registro(
    arrancar: Any, context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    kernel: Kernel = arrancar()
    token = _admin(kernel)
    run_id = _ejecucion_huerfana(kernel, resultados=1, solicitudes=1)
    kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)

    def reemplazo_fallido(origen: object, destino: object) -> None:
        raise OSError(errno.ENOSPC, "no queda espacio")

    monkeypatch.setattr(os, "replace", reemplazo_fallido)
    with pytest.raises(OSError, match="no queda espacio"):
        kernel.pruebas.exportar(token, run_id, "json")
    monkeypatch.undo()

    carpeta = context.reports_dir / "pruebas"
    archivos = list(carpeta.glob("*")) if carpeta.exists() else []
    assert archivos == []
    assert kernel.pruebas.verificar_informes(token) == []


@pytest.mark.skipif(
    os.name != "posix", reason="los enlaces simbólicos requieren permisos en Windows"
)
def test_un_informe_sustituido_por_un_enlace_fuera_de_la_carpeta_no_es_correcto(
    arrancar: Any, tmp_path: Path
) -> None:
    kernel: Kernel = arrancar()
    token = _admin(kernel)
    run_id = _ejecucion_huerfana(kernel, resultados=1, solicitudes=1)
    kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)
    informe = kernel.pruebas.exportar(token, run_id, "json")
    ruta = Path(informe["ruta"])

    # El contenido es idéntico: si se siguiera el enlace, la huella coincidiría. Solo la comprobación de
    # ruta impide darlo por correcto.
    fuera = tmp_path / "fuera.json"
    fuera.write_bytes(ruta.read_bytes())
    ruta.unlink()
    ruta.symlink_to(fuera)

    estados = [e["estado"] for e in kernel.pruebas.verificar_informes(token)]
    assert estados == ["fuera_de_carpeta"]
