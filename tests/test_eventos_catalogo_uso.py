"""Todo evento que emite el código está declarado en el catálogo, y todo evento declarado tiene emisor (F6-5).

`build_event` rechaza un nombre no declarado, pero solo cuando la ruta que lo emite se ejecuta. Esta
comprobación recorre el código fuente y busca los nombres de evento como argumento literal de cualquier
llamada (record, helpers de pruebas interactivas, etc.). Así un evento nuevo sin declarar, o mal escrito,
falla aunque ningún test ejecute esa ruta.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from natxajo_auditor.core.events import CATALOG

SRC = Path(__file__).resolve().parents[1] / "src" / "natxajo_auditor"
# Forma de un nombre de evento: prefijo de dominio, punto y nombre en minúsculas con guiones bajos.
_FORMA_EVENTO = re.compile(r"^[a-z_]+\.[a-z_]+$")
_PREFIJOS = frozenset(nombre.split(".", 1)[0] for nombre in CATALOG)
# Declarado pero sin emisor, con motivo. Cualquier otro caso debe emitirse o quitarse del catálogo.
SIN_EMISOR_CONOCIDO: dict[str, str] = {
    "pruebas.excepcion_publica_autorizada": (
        "resto del modelo de excepción pública (migración 17, tabla http_public_exceptions). Nada escribe ya "
        "en esa tabla; se conserva para que el historial anterior siga siendo legible. Decisión pendiente."
    ),
}


def _eventos_en_el_codigo() -> set[tuple[str, str]]:
    encontrados: set[tuple[str, str]] = set()
    for ruta in SRC.rglob("*.py"):
        arbol = ast.parse(ruta.read_text(encoding="utf-8"), filename=str(ruta))
        for nodo in ast.walk(arbol):
            if not isinstance(nodo, ast.Call):
                continue
            for argumento in nodo.args:
                if (
                    isinstance(argumento, ast.Constant)
                    and isinstance(argumento.value, str)
                    and _FORMA_EVENTO.match(argumento.value)
                    and argumento.value.split(".", 1)[0] in _PREFIJOS
                ):
                    encontrados.add((str(ruta.relative_to(SRC)), argumento.value))
    return encontrados


def test_todo_evento_del_codigo_esta_declarado_en_el_catalogo() -> None:
    encontrados = _eventos_en_el_codigo()
    assert encontrados, "no se encontró ningún evento en el código: revise el recorrido"
    no_declarados = sorted(
        f"{ruta}: {nombre}" for ruta, nombre in encontrados if nombre not in CATALOG
    )
    assert no_declarados == []


def test_todo_evento_de_pruebas_declarado_tiene_emisor_o_motivo() -> None:
    usados = {nombre for _, nombre in _eventos_en_el_codigo()}
    declarados = {nombre for nombre in CATALOG if nombre.startswith("pruebas.")}
    sin_emisor = sorted(declarados - usados - set(SIN_EMISOR_CONOCIDO))
    assert sin_emisor == [], f"eventos de pruebas declarados sin emisor: {sin_emisor}"


def test_las_excepciones_conocidas_siguen_sin_emisor() -> None:
    # Si alguien empieza a emitir una de estas, la excepción sobra: debe quitarse de SIN_EMISOR_CONOCIDO.
    usados = {nombre for _, nombre in _eventos_en_el_codigo()}
    emitidos_ahora = sorted(nombre for nombre in SIN_EMISOR_CONOCIDO if nombre in usados)
    assert emitidos_ahora == []
