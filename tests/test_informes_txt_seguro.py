"""El TXT de informes de pruebas se lee en terminal: no debe llevar secuencias de control.

Un campo de texto libre (caso, motivo, cuenta) puede traer escapes ANSI o de control de terminal.
Esta prueba negativa comprueba que el TXT los elimina antes de escribir el informe.
"""

from __future__ import annotations

from typing import Any

from natxajo_auditor.pruebas.informes import renderizar

META = {
    "solicitado_por": "admin",
    "generado_en": "2026-11-27T00:00:00Z",
    "version_plataforma": "0.1.0",
}


def _ejecucion(caso: str, motivo: str) -> dict[str, Any]:
    resultado: dict[str, Any] = {
        "posicion": 1,
        "caso": caso,
        "formulario": "login",
        "tipo": "usuario_contrasena",
        "cuenta": "a",
        "resultado": "PASS",
        "esperado": "rechazada",
        "observado": "rechazada",
        "codigo_http": 400,
        "duracion_ms": 4,
        "motivo": motivo,
    }
    return {
        "id": "run-1",
        "suite": "validation",
        "origen": "http://127.0.0.1:1",
        "estado": "completada",
        "solicitudes": 4,
        "resultados": [resultado],
    }


def test_el_txt_no_lleva_escapes_ansi_ni_de_control() -> None:
    ejecucion = _ejecucion(
        caso="validacion\x1b[31m-roja",
        motivo="\x1b[2J\x1b]0;titulo\x07 fin\x08",
    )
    contenido = renderizar(ejecucion, META, "txt").decode("utf-8")
    assert "\x1b" not in contenido
    assert "\x07" not in contenido
    assert "\x08" not in contenido
    # El texto legible sobrevive: solo se neutraliza el control.
    assert "validacion" in contenido
    assert "fin" in contenido
