"""Autoridades propias para TLS en laboratorios autorizados.

Sin configuración, el motor usa el almacén de confianza del sistema y el certificado de un laboratorio
autofirmado debe fallar. Con una autoridad propia configurada para su origen, el certificado se verifica
contra esa autoridad y no contra el sistema. Una configuración inválida impide la ejecución: nunca se
cae a una verificación más débil ni se desactiva la verificación.
"""

from __future__ import annotations

import json
import shutil
import ssl
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.autoridades import (
    ARCHIVO_AUTORIDADES,
    cargar_autoridades,
    contexto_para,
)
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import (
    Escenario,
    LaboratorioHttp,
    OpensslNoDisponible,
    generar_certificado,
)


@pytest.fixture(scope="module")
def certificado(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    try:
        return generar_certificado(tmp_path_factory.mktemp("laboratorio"))
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


@pytest.fixture(scope="module")
def otra_autoridad(tmp_path_factory: pytest.TempPathFactory) -> Path:
    try:
        return generar_certificado(tmp_path_factory.mktemp("otra"))[0]
    except OpensslNoDisponible as exc:
        pytest.skip(str(exc))


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _carpeta(context: RuntimeContext) -> Path:
    carpeta = context.config_dir / "pruebas"
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta


def _copiar(origen: Path, carpeta: Path, nombre: str = "ca-laboratorio.pem") -> str:
    shutil.copyfile(origen, carpeta / nombre)
    return nombre


def _configurar(carpeta: Path, entradas: list[dict[str, Any]], version: int = 1) -> None:
    datos = {"version": version, "autoridades": entradas}
    (carpeta / ARCHIVO_AUTORIDADES).write_text(json.dumps(datos), encoding="utf-8")


def _tls(kernel: Kernel, token: str, lab: LaboratorioHttp) -> dict[str, dict[str, Any]]:
    ejecucion = kernel.pruebas.ejecutar_procedimiento(
        token,
        nombre="tls",
        objetivo=lab.origen,
        formulario_id="login",
        cuenta="a",
        confirmed=True,
    )
    return {r["caso"]: r for r in ejecucion["resultados"]}


# ----- Comportamiento con y sin autoridad propia --------------------------------------------------


def test_sin_autoridad_propia_el_certificado_autofirmado_no_se_acepta(
    arrancar: Callable[..., Kernel], certificado: tuple[Path, Path]
) -> None:
    kernel = arrancar()
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        token = _admin(kernel)
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        controles = _tls(kernel, token, lab)

    assert controles["tls-verificacion"]["resultado"] == "FAIL"
    assert "autofirmado" in controles["tls-verificacion"]["motivo"]


def test_con_autoridad_propia_el_certificado_se_verifica_contra_ella(
    arrancar: Callable[..., Kernel],
    certificado: tuple[Path, Path],
    context: RuntimeContext,
) -> None:
    kernel = arrancar()
    carpeta = _carpeta(context)
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        _configurar(
            carpeta,
            [{"origen": lab.origen, "archivo": _copiar(certificado[0], carpeta)}],
        )
        token = _admin(kernel)
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        controles = _tls(kernel, token, lab)

    assert controles["tls-verificacion"]["resultado"] == "PASS"
    assert "autoridad propia configurada" in controles["tls-verificacion"]["motivo"]
    assert controles["tls-protocolo"]["resultado"] == "PASS"


def test_una_autoridad_que_no_firma_el_certificado_no_se_acepta(
    arrancar: Callable[..., Kernel],
    certificado: tuple[Path, Path],
    otra_autoridad: Path,
    context: RuntimeContext,
) -> None:
    kernel = arrancar()
    carpeta = _carpeta(context)
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        _configurar(
            carpeta,
            [{"origen": lab.origen, "archivo": _copiar(otra_autoridad, carpeta)}],
        )
        token = _admin(kernel)
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        controles = _tls(kernel, token, lab)

    assert controles["tls-verificacion"]["resultado"] == "FAIL"
    assert controles["tls-verificacion"]["motivo"].startswith("certificado no verificado")


def test_la_autoridad_solo_aplica_a_su_origen(
    arrancar: Callable[..., Kernel],
    certificado: tuple[Path, Path],
    context: RuntimeContext,
) -> None:
    kernel = arrancar()
    carpeta = _carpeta(context)
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        _configurar(
            carpeta,
            [{"origen": "https://127.0.0.1:1", "archivo": _copiar(certificado[0], carpeta)}],
        )
        token = _admin(kernel)
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        controles = _tls(kernel, token, lab)

    assert controles["tls-verificacion"]["resultado"] == "FAIL"


# ----- Configuración inválida: la ejecución se impide, nunca se degrada ---------------------------


@pytest.mark.parametrize(
    ("nombre_caso", "entradas_o_version", "mensaje"),
    [
        ("archivo_inexistente", [{"archivo": "no-existe.pem"}], "no existe"),
        ("ruta_relativa", [{"archivo": "../ca.pem"}], "debe ser un nombre .pem"),
        ("ruta_absoluta", [{"archivo": "/etc/ca.pem"}], "debe ser un nombre .pem"),
        ("sin_certificado", [{"archivo": "texto.pem"}], "no contiene un certificado PEM"),
        ("pem_roto", [{"archivo": "roto.pem"}], "no es un certificado PEM válido"),
        ("version_distinta", 2, r'"version": 1'),  # lo valida el cargador común de configuración
        ("clave_desconocida", [{"archivo": "ca.pem", "extra": True}], "claves no admitidas"),
    ],
)
def test_una_configuracion_invalida_impide_la_ejecucion(
    arrancar: Callable[..., Kernel],
    certificado: tuple[Path, Path],
    context: RuntimeContext,
    nombre_caso: str,
    entradas_o_version: Any,
    mensaje: str,
) -> None:
    kernel = arrancar()
    carpeta = _carpeta(context)
    _copiar(certificado[0], carpeta, "ca.pem")
    (carpeta / "texto.pem").write_text("esto no es un certificado", encoding="utf-8")
    (carpeta / "roto.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", encoding="utf-8"
    )
    with LaboratorioHttp(Escenario(certificado=certificado)) as lab:
        if isinstance(entradas_o_version, int):
            _configurar(carpeta, [], version=entradas_o_version)
        else:
            entradas = [{"origen": lab.origen, **entrada} for entrada in entradas_o_version]
            _configurar(carpeta, entradas)
        token = _admin(kernel)
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        with pytest.raises(ValidationError, match=mensaje):
            kernel.pruebas.ejecutar_procedimiento(
                token,
                nombre="tls",
                objetivo=lab.origen,
                formulario_id="login",
                cuenta="a",
                confirmed=True,
            )

    assert kernel.pruebas.historial(token) == [], nombre_caso


def test_una_autoridad_para_http_se_rechaza(
    arrancar: Callable[..., Kernel], certificado: tuple[Path, Path], context: RuntimeContext
) -> None:
    arrancar()
    carpeta = _carpeta(context)
    _configurar(
        carpeta, [{"origen": "http://127.0.0.1:1", "archivo": _copiar(certificado[0], carpeta)}]
    )

    with pytest.raises(ValidationError, match="solo aplica a orígenes https"):
        cargar_autoridades(carpeta)


def test_una_autoridad_repetida_se_rechaza(
    arrancar: Callable[..., Kernel], certificado: tuple[Path, Path], context: RuntimeContext
) -> None:
    arrancar()
    carpeta = _carpeta(context)
    nombre = _copiar(certificado[0], carpeta)
    entrada = {"origen": "https://127.0.0.1:443", "archivo": nombre}
    _configurar(carpeta, [entrada, dict(entrada)])

    with pytest.raises(ValidationError, match="origen repetido"):
        cargar_autoridades(carpeta)


# ----- Unidades ---------------------------------------------------------------------------------


def test_sin_archivo_de_autoridades_no_hay_configuracion(context: RuntimeContext) -> None:
    assert cargar_autoridades(_carpeta(context)) == {}


def test_el_contexto_solo_existe_para_el_origen_configurado(
    certificado: tuple[Path, Path], context: RuntimeContext
) -> None:
    carpeta = _carpeta(context)
    nombre = _copiar(certificado[0], carpeta)
    autoridades = {"https://127.0.0.1:9443": carpeta / nombre}

    assert contexto_para("https://127.0.0.1:9443", autoridades) is not None
    assert contexto_para("https://127.0.0.1:9444", autoridades) is None


def test_la_verificacion_de_nombre_sigue_activa_con_autoridad_propia(
    certificado: tuple[Path, Path], context: RuntimeContext
) -> None:
    carpeta = _carpeta(context)
    nombre = _copiar(certificado[0], carpeta)
    contexto = contexto_para("https://127.0.0.1:9443", {"https://127.0.0.1:9443": carpeta / nombre})

    assert contexto is not None
    assert contexto.verify_mode == ssl.CERT_REQUIRED
    assert contexto.check_hostname is True
