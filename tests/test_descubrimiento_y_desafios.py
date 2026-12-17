"""Descubrimiento de formularios, desafíos humanos (CAPTCHA) y autorización del propietario.

Las pruebas de red usan el laboratorio local (127.0.0.1). Ninguna contacta con un destino real.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.clasificacion import clasificar, evaluar
from natxajo_auditor.pruebas.cliente import Respuesta
from natxajo_auditor.pruebas.desafios import desafios_en, hay_desafio
from natxajo_auditor.pruebas.descubrimiento import analizar_pagina, separar_url
from natxajo_auditor.pruebas.formulario import campos_ocultos
from natxajo_auditor.pruebas.modelo import Observado, ReglasRespuesta, Resultado
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import Escenario, LaboratorioHttp

AUTORIZACION = "Laboratorio local: propietario de prueba"

PAGINA = """<html><body>
<form method="POST" action="sesion/entrar?x=1">
  <input type="hidden" name="csrf_token" value="SECRETO-NO-DEBE-SALIR">
  <input name="usuario" type="text">
  <input name="clave" type="password">
  <button>Entrar</button>
</form>
<form action="https://otro.ejemplo.test/recibe"><input name="dato"></form>
<form><input name="buscar" type="search"></form>
</body></html>"""


@pytest.fixture
def plataforma(arrancar: Callable[..., Kernel]) -> Kernel:
    return arrancar()


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _objetivo(kernel: Kernel, lab: LaboratorioHttp) -> str:
    token = _admin(kernel)
    kernel.pruebas.registrar_objetivo(token, lab.origen, confirmed=True, autorizacion=AUTORIZACION)
    return token


def _suite(kernel: Kernel, token: str, lab: LaboratorioHttp, suite: str) -> dict[str, Any]:
    return kernel.pruebas.ejecutar_suite(
        token,
        suite=suite,
        objetivo=lab.origen,
        formulario_id="login",
        cuentas=["a"],
        confirmed=True,
        cancelacion=None,
    )


# ----- Desafíos humanos ------------------------------------------------------------------------


def test_los_widgets_de_verificacion_se_detectan_con_su_nombre() -> None:
    assert desafios_en('<div class="g-recaptcha"></div>') == ("reCAPTCHA",)
    assert desafios_en('<div class="h-captcha" data-sitekey="k"></div>') == ("hCaptcha",)
    assert desafios_en('<div class="cf-turnstile"></div>') == ("Turnstile",)
    assert hay_desafio('<input name="captcha_codigo">')


def test_reclaptcha_v3_y_enlaces_de_proveedores_no_son_desafios() -> None:
    # reCAPTCHA v3 solo puntúa en segundo plano y nunca muestra un desafío; un enlace a la
    # política de un proveedor tampoco es una verificación. Tomarlos por desafíos detendría
    # la prueba de una página de acceso normal.
    v3 = (
        '<script src="https://www.google.com/recaptcha/api.js?render=clave-publica"></script>'
        "<script>grecaptcha.execute('clave-publica', {action: 'login'});</script>"
    )
    enlace = '<a href="https://www.hcaptcha.com/privacy">Privacidad</a>'
    script_turnstile = (
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async></script>'
    )
    for pagina in (v3, enlace, script_turnstile):
        assert not hay_desafio(pagina)
        assert desafios_en(pagina) == ()


def test_un_formulario_normal_no_se_toma_por_desafio() -> None:
    pagina = '<form><input name="usuario"><input type="password" name="clave"></form>'
    assert not hay_desafio(pagina)
    assert desafios_en(pagina) == ()


def test_una_respuesta_con_desafio_es_bloqueo_aunque_contenga_un_marcador_de_exito() -> None:
    reglas = ReglasRespuesta(
        exito=("Bienvenido",), fallo=("Credenciales",), bloqueo=(), ruta_login="/login"
    )
    respuesta = Respuesta(
        codigo=200,
        ubicacion=None,
        cuerpo='Bienvenido <div class="g-recaptcha"></div>',
        duracion_ms=1,
        cookies=(),
    )

    observado, motivo = clasificar(respuesta, reglas)
    resultado, detalle = evaluar(Observado.ACEPTADA, observado, motivo)

    assert observado is Observado.BLOQUEADA
    assert resultado is Resultado.BLOCKED
    assert "no intenta resolverla" in detalle


def test_un_desafio_en_la_pagina_de_acceso_detiene_la_ejecucion_sin_enviar_credenciales(
    plataforma: Kernel,
) -> None:
    with LaboratorioHttp(Escenario(desafio=True, widget_en_pagina=True)) as lab:
        token = _objetivo(plataforma, lab)
        ejecucion = _suite(plataforma, token, lab, "validation")

    assert lab.campos_recibidos == []
    assert ejecucion["resultados"], "la ejecución debe registrar sus casos"
    assert {r["resultado"] for r in ejecucion["resultados"]} == {"SKIPPED"}
    assert all("verificación humana" in r["motivo"] for r in ejecucion["resultados"])


def test_un_desafio_en_la_respuesta_bloquea_ese_caso_y_detiene_los_siguientes(
    plataforma: Kernel,
) -> None:
    with LaboratorioHttp(Escenario(desafio=True)) as lab:
        token = _objetivo(plataforma, lab)
        ejecucion = _suite(plataforma, token, lab, "validation")

    # Una sola solicitud de credenciales: la primera, que recibe el desafío.
    assert len(lab.campos_recibidos) == 1
    resultados = [r["resultado"] for r in ejecucion["resultados"]]
    assert resultados[0] == "BLOCKED"
    assert set(resultados[1:]) <= {"SKIPPED"}
    assert "SKIPPED" in resultados


# ----- Destinos y URL de la página -------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8080/login?siguiente=/",
        "http://127.0.0.1:8080/login#seccion",
        "http://usuario:clave-secreta@127.0.0.1:8080/login",
        "ftp://127.0.0.1/login",
        "http://127.0.0.1:8080/login/%20",
        "",
    ],
)
def test_separar_url_rechaza_consulta_fragmento_credenciales_y_esquemas(url: str) -> None:
    with pytest.raises(ValidationError) as aviso:
        separar_url(url)
    assert "clave-secreta" not in str(aviso.value)


def test_separar_url_devuelve_origen_canonico_y_ruta() -> None:
    origen, ruta = separar_url("http://127.0.0.1:8080/login")
    assert origen.texto == "http://127.0.0.1:8080"
    assert ruta == "/login"
    assert separar_url("https://127.0.0.1")[1] == "/"


# ----- Análisis de la página --------------------------------------------------------------------


def test_analizar_pagina_describe_metodo_destino_y_campos_sin_mostrar_valores() -> None:
    pagina = analizar_pagina(PAGINA, "http://127.0.0.1:8080/cuenta/login")
    primero, externo, sin_accion = pagina.formularios

    assert primero.metodo == "POST"
    assert primero.destino == "/cuenta/sesion/entrar"
    assert primero.consulta is True
    assert primero.utilizable
    sugeridos = {campo.nombre: campo.sugerido_como for campo in primero.campos}
    assert sugeridos == {"csrf_token": "csrf", "usuario": "identidad", "clave": "contrasena"}
    assert "SECRETO" not in repr(pagina)
    assert pagina.desafios == ()

    assert externo.metodo == "GET"
    assert externo.destino is None
    assert not externo.utilizable
    assert externo.motivo_no_utilizable == "el destino no pertenece al origen del objetivo"

    assert sin_accion.destino == "/cuenta/login"
    assert sin_accion.campos[0].sugerido_como is None


# ----- Descubrimiento contra el laboratorio ----------------------------------------------------


def test_descubrir_lee_el_formulario_sin_exponer_valores(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _objetivo(plataforma, lab)
        valor_oculto = campos_ocultos(
            urllib.request.urlopen(f"{lab.origen}/login", timeout=5).read().decode()
        )["csrf_token"]
        antes = lab.peticiones
        resultado = plataforma.pruebas.descubrir_formulario(
            token, f"{lab.origen}/login", confirmed=True
        )
        enviadas = lab.peticiones - antes

    assert enviadas == 1, "el descubrimiento envía una única petición GET"
    assert resultado["codigo_http"] == 200
    assert resultado["desafios"] == []
    (formulario,) = resultado["formularios"]  # type: ignore[misc]
    assert formulario["metodo"] == "POST"
    assert formulario["destino"] == "/login"
    assert formulario["utilizable"] is True
    sugeridos = {c["nombre"]: c["sugerido_como"] for c in formulario["campos"]}
    assert sugeridos == {"csrf_token": "csrf", "usuario": "identidad", "clave": "contrasena"}
    assert valor_oculto not in json.dumps(resultado, ensure_ascii=False)
    eventos = plataforma.audit.events_of_type("pruebas.formulario_descubierto")
    assert len(eventos) == 1
    assert eventos[0]["payload"]["formularios"] == 1


def test_descubrir_rechaza_un_origen_no_registrado_sin_enviar_nada(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _admin(plataforma)
        with pytest.raises(AuthorizationError, match="no está registrado"):
            plataforma.pruebas.descubrir_formulario(token, f"{lab.origen}/login", confirmed=True)
        assert lab.peticiones == 0


def test_descubrir_rechaza_una_url_con_consulta_sin_enviar_nada(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _objetivo(plataforma, lab)
        with pytest.raises(ValidationError, match="sin consulta"):
            plataforma.pruebas.descubrir_formulario(
                token, f"{lab.origen}/login?siguiente=/", confirmed=True
            )
        assert lab.peticiones == 0


def test_descubrir_con_un_desafio_lo_informa_y_no_lo_resuelve(plataforma: Kernel) -> None:
    with LaboratorioHttp(Escenario(widget_en_pagina=True)) as lab:
        token = _objetivo(plataforma, lab)
        resultado = plataforma.pruebas.descubrir_formulario(
            token, f"{lab.origen}/login", confirmed=True
        )

    assert "reCAPTCHA" in resultado["desafios"]
    assert lab.campos_recibidos == []


# ----- Autorización del propietario -------------------------------------------------------------


def test_registrar_un_objetivo_exige_la_autorizacion_del_propietario(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _admin(plataforma)
        with pytest.raises(ValidationError, match="autorización"):
            plataforma.pruebas.registrar_objetivo(token, lab.origen, confirmed=True)
        with pytest.raises(ValidationError, match="entre 10 y 300"):
            plataforma.pruebas.registrar_objetivo(
                token, lab.origen, confirmed=True, autorizacion="corta"
            )
        assert plataforma.pruebas.objetivos(token) == []


def test_la_autorizacion_queda_en_la_auditoria_del_registro(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _admin(plataforma)
        plataforma.pruebas.registrar_objetivo(
            token, lab.origen, confirmed=True, autorizacion=AUTORIZACION
        )

    eventos = plataforma.audit.events_of_type("pruebas.objetivo_registrado")
    assert len(eventos) == 1
    assert eventos[0]["payload"]["autorizacion"] == AUTORIZACION


def test_descubrir_exige_confirmacion_y_reautenticacion_recientes(plataforma: Kernel) -> None:
    with LaboratorioHttp() as lab:
        token = _objetivo(plataforma, lab)
        sin_reauth = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)
        with pytest.raises(AuthorizationError, match="confirmación"):
            plataforma.pruebas.descubrir_formulario(token, f"{lab.origen}/login", confirmed=False)
        with pytest.raises(AuthorizationError, match="reautentique"):
            plataforma.pruebas.descubrir_formulario(
                sin_reauth, f"{lab.origen}/login", confirmed=True
            )
        assert lab.peticiones == 0


def test_descubrir_describe_cookies_y_cabeceras_sin_mostrar_valores(plataforma: Kernel) -> None:
    escenario = Escenario(cabeceras_seguridad=True, cookie_en_login=True)
    with LaboratorioHttp(escenario) as lab:
        token = _objetivo(plataforma, lab)
        resultado = plataforma.pruebas.descubrir_formulario(
            token, f"{lab.origen}/login", confirmed=True
        )

    cabeceras = {nombre.lower() for nombre in resultado["cabeceras_de_seguridad"]}  # type: ignore
    assert {"content-security-policy", "x-frame-options"} <= cabeceras
    (cookie,) = resultado["cookies"]  # type: ignore[misc]
    assert cookie["nombre"] == "preferencias"
    assert cookie["httponly"] is True
    assert "SECRETO-DE-COOKIE" not in json.dumps(resultado, ensure_ascii=False)


def test_una_ruta_con_caracteres_no_admitidos_dice_cual_es_el_problema() -> None:
    # Un espacio no es un secreto: el mensaje debe decir qué no se admite, no hablar de secretos.
    with pytest.raises(ValidationError, match="solo admite letras, números"):
        separar_url("https://app.ejemplo.test/a b")
    with pytest.raises(ValidationError, match="solo admite letras, números"):
        separar_url("https://app.ejemplo.test/" + "a" * 200)


def test_una_ruta_con_forma_de_secreto_sigue_rechazandose_como_secreto() -> None:
    token = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    with pytest.raises(ValidationError, match="forma de secreto"):
        separar_url(f"https://app.ejemplo.test/sesion/{token}")


@pytest.mark.parametrize(
    ("url", "motivo"),
    [
        ("", "la URL está vacía"),
        ("https://app.ejemplo.test/" + "a" * 600, "la URL supera los 600 caracteres"),
        ("app.ejemplo.test/login", "falta el esquema: escriba la URL con http:// o https://"),
        ("https://app.ejemplo.test/login?", "sin consulta ni fragmento"),
        ("https://app.ejemplo.test/login#", "sin consulta ni fragmento"),
        ("ftp://app.ejemplo.test/login", "debe empezar por http:// o https://"),
    ],
)
def test_separar_url_da_el_motivo_preciso_de_cada_rechazo(url: str, motivo: str) -> None:
    with pytest.raises(ValidationError, match=motivo):
        separar_url(url)
