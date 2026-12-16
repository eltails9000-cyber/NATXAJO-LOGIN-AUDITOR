"""Dependencias (P-17): los rangos declarados, el bloqueo y la política de ejecución son coherentes.

Estas pruebas no instalan nada. Comprueban que el bloqueo cumple los rangos del proyecto y que la única
dependencia de ejecución (dnspython) está declarada con rango y fijada en el bloqueo.
"""

import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]


def _project() -> dict[str, object]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _project_table() -> dict[str, object]:
    table = _project()["project"]
    assert isinstance(table, dict)
    return table


def _development_requirements() -> list[Requirement]:
    extras = _project_table()["optional-dependencies"]
    assert isinstance(extras, dict)
    values = extras["dev"]
    assert isinstance(values, list)
    return [Requirement(str(value)) for value in values]


def _lock_pins() -> dict[str, Version]:
    pins: dict[str, Version] = {}
    for raw in (ROOT / "requirements-dev.lock").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        requirement = Requirement(line)
        specifiers = list(requirement.specifier)
        assert len(specifiers) == 1 and specifiers[0].operator == "==", line
        name = canonicalize_name(requirement.name)
        assert name not in pins, f"entrada duplicada en el bloqueo: {name}"
        pins[name] = Version(specifiers[0].version)
    return pins


def test_the_only_runtime_dependency_is_dnspython_and_the_lock_pins_it() -> None:
    dependencias = _project_table()["dependencies"]
    assert isinstance(dependencias, list)
    assert dependencias == ["dnspython>=2.9.2,<3"]
    requisito = Requirement(str(dependencias[0]))
    assert canonicalize_name(requisito.name) == "dnspython"
    pins = _lock_pins()
    assert "dnspython" in pins, "el bloqueo no fija dnspython"
    assert requisito.specifier.contains(pins["dnspython"])


def test_the_minimum_python_is_311() -> None:
    assert _project_table()["requires-python"] == ">=3.11"


def test_every_development_requirement_has_an_upper_bound() -> None:
    for requirement in _development_requirements():
        operators = {specifier.operator for specifier in requirement.specifier}
        assert "<" in operators or "<=" in operators, requirement


def test_the_lock_pins_every_declared_development_tool_within_its_range() -> None:
    pins = _lock_pins()
    for requirement in _development_requirements():
        name = canonicalize_name(requirement.name)
        assert name in pins, f"el bloqueo no fija {name}"
        assert requirement.specifier.contains(pins[name]), f"{name} {pins[name]} fuera del rango"


def test_the_lock_only_pins_exact_versions() -> None:
    # _lock_pins falla si una línea no es exactamente una restricción ==, o si repite un paquete.
    assert _lock_pins()


def _gui_requirements() -> list[Requirement]:
    extras = _project_table()["optional-dependencies"]
    assert isinstance(extras, dict)
    values = extras["pruebas-gui"]
    assert isinstance(values, list)
    return [Requirement(str(value)) for value in values]


def test_the_gui_extra_is_optional_and_never_a_runtime_dependency() -> None:
    names = {canonicalize_name(requirement.name) for requirement in _development_requirements()}
    assert "playwright" not in names
    assert [canonicalize_name(requirement.name) for requirement in _gui_requirements()] == [
        "playwright"
    ]
    runtime = {
        canonicalize_name(Requirement(str(value)).name)
        for value in _project_table()["dependencies"]
    }
    assert "playwright" not in runtime


def test_the_gui_extra_is_pinned_to_one_exact_version_in_the_lock() -> None:
    pins = _lock_pins()
    for requirement in _gui_requirements():
        operators = [(specifier.operator, specifier.version) for specifier in requirement.specifier]
        assert len(operators) == 1 and operators[0][0] == "==", requirement
        name = canonicalize_name(requirement.name)
        assert pins[name] == Version(operators[0][1]), f"el bloqueo no coincide para {name}"


def test_the_lock_pins_the_transitive_dependencies_of_the_gui_extra() -> None:
    # Playwright exige pyee y greenlet. Sin fijarlos, el bloqueo no reproduce el entorno probado.
    pins = _lock_pins()
    for name in ("playwright", "pyee", "greenlet"):
        assert name in pins, f"el bloqueo no fija {name}"
