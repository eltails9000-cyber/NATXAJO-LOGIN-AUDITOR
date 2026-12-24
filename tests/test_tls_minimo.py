"""Contrato del contexto TLS de las pruebas HTTP: verificación completa y TLS 1.2 como mínimo fijado.

La prueba comprueba el valor configurado, no el comportamiento de un servidor TLS 1.1: ese servidor no
puede levantarse con OpenSSL 3 en esta validación, así que no se afirma que se haya probado.
"""

from __future__ import annotations

import ssl
from pathlib import Path

from natxajo_auditor.pruebas.autoridades import contexto_para
from natxajo_auditor.pruebas.cliente import _contexto_por_defecto
from tests.laboratorio_http import generar_certificado


def test_contexto_de_autoridad_propia_tambien_fija_tls_1_2(tmp_path: Path) -> None:
    certificado, _clave = generar_certificado(tmp_path)
    origen = "https://127.0.0.1:9443"
    contexto = contexto_para(origen, {origen: certificado})
    assert contexto is not None
    assert contexto.verify_mode == ssl.CERT_REQUIRED
    assert contexto.minimum_version == ssl.TLSVersion.TLSv1_2


def test_contexto_exige_certificado_y_nombre_valido() -> None:
    contexto = _contexto_por_defecto()
    assert contexto.verify_mode == ssl.CERT_REQUIRED
    assert contexto.check_hostname is True


def test_contexto_fija_tls_1_2_como_minimo() -> None:
    contexto = _contexto_por_defecto()
    assert contexto.minimum_version == ssl.TLSVersion.TLSv1_2
