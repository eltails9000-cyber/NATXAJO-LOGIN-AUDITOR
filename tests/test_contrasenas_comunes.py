"""Lista de contraseñas comunes: el alta, el cambio y la instalación aplican la misma regla."""

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.contrasenas_comunes import CONTRASENAS_COMUNES
from natxajo_auditor.security.passwords import MIN_LENGTH, validate_policy
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

MENSAJE = "la contraseña es demasiado común"
USUARIO = "usuario_prueba"
COMUNES = ["qwerty123456", "password2024", "contraseña1234"]
NO_COMUNE = "trueno-ocaso"  # 12 caracteres, con guion y no está en la lista
SOLO_MINUSCULAS = "tormentaazul"  # 12 letras minúsculas, sin dígitos ni símbolos


@pytest.mark.parametrize("password", COMUNES)
def test_comun_de_doce_o_mas_caracteres_se_rechaza(password: str) -> None:
    assert len(password) >= MIN_LENGTH
    with pytest.raises(ValidationError, match=MENSAJE):
        validate_policy(password, USUARIO)


@pytest.mark.parametrize(
    "password",
    ["QWERTY123456", "Password2024", "  qwerty123456  ", "\tcontraseña1234\n"],
)
def test_comun_se_rechaza_tambien_con_mayusculas_y_espacios_en_los_extremos(
    password: str,
) -> None:
    with pytest.raises(ValidationError, match=MENSAJE):
        validate_policy(password, USUARIO)


def test_no_comun_de_doce_caracteres_se_acepta() -> None:
    assert len(NO_COMUNE) == MIN_LENGTH
    validate_policy(NO_COMUNE, USUARIO)


def test_doce_minusculas_sin_digitos_ni_simbolos_se_aceptan() -> None:
    # Sin requisitos de composición: solo la longitud, la lista y las reglas previas importan.
    assert len(SOLO_MINUSCULAS) == MIN_LENGTH
    assert SOLO_MINUSCULAS.isalpha() and SOLO_MINUSCULAS.islower()
    validate_policy(SOLO_MINUSCULAS, USUARIO)


def test_el_mensaje_no_repite_la_contrasena() -> None:
    with pytest.raises(ValidationError) as aviso:
        validate_policy("  Qwerty123456  ", USUARIO)
    texto = str(aviso.value)
    assert texto == MENSAJE
    assert "qwerty123456" not in texto.lower()


def test_la_lista_tiene_el_tamano_y_el_formato_previstos() -> None:
    assert 300 <= len(CONTRASENAS_COMUNES) <= 1000
    assert all(c == c.strip().lower() and len(c) >= MIN_LENGTH for c in CONTRASENAS_COMUNES)


def test_instalacion_alta_y_cambio_aplican_la_misma_regla(kernel: Kernel) -> None:
    installer = kernel.security.installer
    codigo = installer.issue_code()
    with pytest.raises(ValidationError, match=MENSAJE):
        installer.check_account(ADMIN_USER, "Password2024")
    with pytest.raises(ValidationError, match=MENSAJE):
        installer.complete(codigo, ADMIN_USER, "Password2024")
    # La contraseña rechazada no consume el código: se puede completar con una válida.
    installer.complete(codigo, ADMIN_USER, ADMIN_PASSWORD)
    assert not installer.is_pending()

    with pytest.raises(ValidationError, match=MENSAJE):
        kernel.security.create_account("auditor_prueba", "Password2024", ["auditor"])
    assert kernel.security.accounts.find("auditor_prueba") is None

    with pytest.raises(ValidationError, match=MENSAJE):
        kernel.security.accounts.change_password(ADMIN_USER, "contraseña1234")
    assert kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_el_alta_en_la_instalacion_inicial_no_depende_de_la_lista(kernel: Kernel) -> None:
    # Control negativo: una contraseña no común de 12 caracteres sí completa la instalación.
    install_administrator(kernel, password=NO_COMUNE)
    assert kernel.security.login(ADMIN_USER, NO_COMUNE)
