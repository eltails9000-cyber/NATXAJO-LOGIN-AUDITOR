"""Petición HTTP interactiva: comprobación, confirmación manual, envío POST, redacción y auditoría.

Todo ocurre contra el servidor de laboratorio de este repositorio o contra un puerto local cerrado. Nunca se
contacta un sistema externo. Las pruebas del trabajo usan el gestor real con su propio núcleo.
"""

from __future__ import annotations

import json
import logging
import socket
import time
import webbrowser
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces.gui.actions import Actions, _abrir_navegador_predeterminado
from natxajo_auditor.interfaces.gui.trabajos import GestorTrabajos
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.cliente import TIPO_FORMULARIO, TIPO_JSON, Respuesta
from natxajo_auditor.pruebas.interactivo import (
    NO_DISPONIBLE,
    REDACCION,
    VISTA_BYTES,
    descripcion_codigo,
    redactar,
    validar_peticion,
)
from natxajo_auditor.pruebas.objetivos import normalizar_origen
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import LIMITES_PRUEBA, LaboratorioHttp, escribir_configuracion

SECRETO = "MARCADOR-SENSIBLE-interactiva-5d1e-SINTETICO"
DATO = "dato-no-sensible-visible"


@pytest.fixture
def plataforma(context: RuntimeContext) -> Iterator[Kernel]:
    escribir_configuracion(context.config_dir, limites=LIMITES_PRUEBA)
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    yield kernel
    kernel.stop()


def _token(kernel: Kernel) -> str:
    sesion = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(sesion, ADMIN_PASSWORD)
    return sesion


def _puerto_cerrado() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _campos(*pares: tuple[str, str, bool]) -> list[dict[str, object]]:
    return [{"nombre": n, "valor": v, "sensible": s} for n, v, s in pares]


def _sesion(kernel: Kernel, token: str, origen: str, **cambios: Any) -> Any:
    datos: dict[str, Any] = {
        "objetivo": origen,
        "ruta": "/eco",
        "tipo_cuerpo": TIPO_JSON,
        "campos": _campos(("usuario", DATO, False), ("clave", SECRETO, True)),
        "intentos": 3,
        "intervalo_s": 0.5,
        "tiempo_s": 5.0,
        "confirmed": True,
    }
    datos.update(cambios)
    return kernel.pruebas.interactiva(token, **datos)


# ----- Validación ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cambios", "mensaje"),
    [
        ({"ruta": "/eco?clave=1"}, "consulta"),
        ({"ruta": "sin-barra"}, "empezar por /"),
        ({"tipo_cuerpo": "text/plain"}, "tipo de contenido"),
        ({"intentos": 0}, "intentos"),
        ({"intentos": 21}, "intentos"),
        ({"intervalo_s": 0.1}, "intervalo"),
        ({"tiempo_s": 60.0}, "tiempo máximo"),
    ],
)
def test_un_parametro_fuera_de_rango_se_rechaza(cambios: dict[str, Any], mensaje: str) -> None:
    datos: dict[str, Any] = {
        "ruta": "/eco",
        "tipo_cuerpo": TIPO_JSON,
        "campos": [],
        "intentos": 3,
        "intervalo_s": 1.0,
        "tiempo_s": 5.0,
    }
    datos.update(cambios)
    origen = normalizar_origen("http://127.0.0.1:8080")
    with pytest.raises(ValidationError, match=mensaje):
        validar_peticion(origen, **datos)


def test_los_campos_se_validan_sin_repetir_el_valor_en_el_error() -> None:
    origen = normalizar_origen("http://127.0.0.1:8080")
    casos = [
        ([{"nombre": "1mal", "valor": "x", "sensible": False}], "nombre"),
        (
            [
                {"nombre": "a", "valor": "x", "sensible": False},
                {"nombre": "a", "valor": "y", "sensible": False},
            ],
            "repetido",
        ),
        ([{"nombre": "a", "valor": SECRETO * 40, "sensible": True}], "supera"),
        ([{"nombre": "a", "valor": 7, "sensible": False}], "texto"),
        ([{"nombre": "a", "valor": "x", "sensible": "si"}], "verdadero o falso"),
        ([{"nombre": f"c{i}", "valor": "x", "sensible": False} for i in range(21)], "máximo 20"),
    ]
    for campos, mensaje in casos:
        with pytest.raises(ValidationError, match=mensaje) as informe:
            validar_peticion(
                origen,
                ruta="/eco",
                tipo_cuerpo=TIPO_JSON,
                campos=campos,
                intentos=1,
                intervalo_s=1.0,
                tiempo_s=5.0,
            )
        assert SECRETO not in str(informe.value)


def test_redactar_sustituye_cada_valor_sensible() -> None:
    texto = f"hola {SECRETO} y {DATO} y otra vez {SECRETO}"
    assert redactar(texto, [SECRETO]) == f"hola {REDACCION} y {DATO} y otra vez {REDACCION}"


def test_los_codigos_se_describen_sin_inventar() -> None:
    assert descripcion_codigo(200) == "OK"
    assert descripcion_codigo(0) == "sin respuesta"
    assert descripcion_codigo(999) == "código no estándar"


# ----- Comprobación del servidor ---------------------------------------------------------------------


def test_un_servidor_que_responde_se_da_por_disponible_al_primer_intento(
    plataforma: Kernel,
) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        assert sesion.comprobar(lambda s: False, lambda c: None) is True

    assert len(sesion.comprobaciones) == 1
    assert sesion.comprobaciones[0].codigo == 200
    assert sesion.estado == "disponible"


def test_un_error_de_cliente_es_definitivo_y_no_se_reintenta(plataforma: Kernel) -> None:
    # /registro no admite GET: el servidor responde 404. Responde, así que está disponible y no se reintenta.
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen, ruta="/registro", intentos=5)
        assert sesion.comprobar(lambda s: False, lambda c: None) is True

    assert len(sesion.comprobaciones) == 1
    assert sesion.comprobaciones[0].codigo == 404


def test_un_servidor_no_disponible_agota_los_intentos_y_no_envia(plataforma: Kernel) -> None:
    token = _token(plataforma)
    origen = f"http://127.0.0.1:{_puerto_cerrado()}"
    plataforma.pruebas.registrar_objetivo(
        token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    sesion = _sesion(plataforma, token, origen, intentos=3, intervalo_s=0.5)

    intervalos: list[float] = []

    def espera(segundos: float) -> bool:
        intervalos.append(segundos)
        return False

    assert sesion.comprobar(espera, lambda c: None) is False
    assert len(sesion.comprobaciones) == 3
    assert all(c.codigo == 0 and c.error for c in sesion.comprobaciones)
    assert intervalos == [0.5, 0.5]
    assert sesion.estado == NO_DISPONIBLE
    with pytest.raises(
        ValidationError, match="no está confirmada o el servidor no está disponible"
    ):
        sesion.enviar()


def test_cancelar_durante_la_espera_detiene_las_comprobaciones(plataforma: Kernel) -> None:
    token = _token(plataforma)
    origen = f"http://127.0.0.1:{_puerto_cerrado()}"
    plataforma.pruebas.registrar_objetivo(
        token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    sesion = _sesion(plataforma, token, origen, intentos=10)

    assert sesion.comprobar(lambda s: True, lambda c: None) is False
    assert len(sesion.comprobaciones) == 1
    assert sesion.estado == "cancelada"


# ----- Envío, cancelación y formatos -----------------------------------------------------------------


def test_cancelar_no_envia_ningun_post_y_descarta_los_valores(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.cancelar("cancelada_por_usuario")
        assert lab.cuerpos_recibidos == []
        assert lab.peticiones == 1  # Solo la comprobación GET.

    assert sesion.estado == "cancelada"
    assert all("valor" not in campo for campo in sesion.campos_para_mostrar())
    # Ningún valor permanece en memoria, ni en la petición ni en la sesión.
    assert all(c.valor == "" for c in sesion.peticion.campos)
    assert sesion._campos is None
    with pytest.raises(ValidationError):
        sesion.enviar()


def test_el_post_json_envia_los_campos_y_redacta_el_secreto_en_la_respuesta(
    plataforma: Kernel,
) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        sesion.comprobar(lambda s: False, lambda c: None)
        respuesta = sesion.enviar()
        recibido = lab.cuerpos_recibidos[-1]

    tipo, crudo = recibido
    assert tipo == TIPO_JSON
    assert json.loads(crudo) == {"usuario": DATO, "clave": SECRETO}
    assert respuesta.codigo == 200
    assert respuesta.tipo_contenido == "text/plain"
    assert SECRETO not in respuesta.cuerpo
    assert REDACCION in respuesta.cuerpo
    assert DATO in respuesta.cuerpo


def test_el_post_de_formulario_usa_codificacion_de_formulario(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen, tipo_cuerpo=TIPO_FORMULARIO)
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.enviar()
        tipo, crudo = lab.cuerpos_recibidos[-1]

    assert tipo == TIPO_FORMULARIO
    assert "usuario=" in crudo and "clave=" in crudo


def test_la_vista_previa_se_acota_y_la_completa_queda_disponible_bajo_solicitud(
    plataforma: Kernel,
) -> None:
    token = _token(plataforma)
    largo = "A" * 500
    campos = _campos(*[(f"c{i}", largo, False) for i in range(10)])
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen, campos=campos)
        sesion.comprobar(lambda s: False, lambda c: None)
        respuesta = sesion.enviar()

    assert respuesta.truncado is True
    assert len(respuesta.cuerpo.encode("utf-8")) <= VISTA_BYTES
    completa = sesion.cuerpo_completo()
    assert completa is not None and len(completa.encode("utf-8")) > VISTA_BYTES


# ----- Auditoría ------------------------------------------------------------------------------------


def test_la_auditoria_registra_cada_paso_y_ningun_valor(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.enviar()
        otra = _sesion(plataforma, token, lab.origen)
        otra.comprobar(lambda s: False, lambda c: None)
        otra.cancelar("cancelada_por_usuario")

    tipos = {
        "pruebas.interactiva_iniciada",
        "pruebas.interactiva_disponibilidad",
        "pruebas.interactiva_enviada",
        "pruebas.interactiva_cancelada",
    }
    eventos = [e for t in tipos for e in plataforma.audit.events_of_type(t)]
    assert {e["payload"].get("sesion") for e in eventos} >= {sesion.id, otra.id}
    assert SECRETO not in repr(eventos)
    assert all(SECRETO not in str(e) for e in eventos)


def test_la_auditoria_no_admite_campos_no_declarados_como_una_contrasena(
    plataforma: Kernel,
) -> None:
    # Control: el catálogo solo acepta las claves declaradas. Un campo como «clave» no puede entrar en la
    # auditoría aunque alguien intente añadirlo desde código.
    with pytest.raises(ValidationError, match="no declaradas"):
        plataforma.audit.record(
            "pruebas.interactiva_cancelada", {"sesion": "x", "motivo": "m", "clave": SECRETO}
        )


# ----- Autorización ---------------------------------------------------------------------------------


def test_un_origen_no_registrado_se_rechaza_antes_de_nada(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with pytest.raises(AuthorizationError, match="no está registrado"):
        plataforma.pruebas.validar_interactiva(
            token,
            objetivo="http://127.0.0.1:9",
            ruta="/eco",
            tipo_cuerpo=TIPO_JSON,
            campos=[],
            intentos=1,
            intervalo_s=1.0,
            tiempo_s=5.0,
            confirmed=True,
        )


def test_sin_confirmacion_o_sin_reautenticacion_no_hay_sesion(plataforma: Kernel) -> None:
    sin_reauth = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            _token(plataforma),
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        with pytest.raises(AuthorizationError, match="reautentique"):
            _sesion(plataforma, sin_reauth, lab.origen)
        with pytest.raises(AuthorizationError, match="confirmación"):
            _sesion(plataforma, _token(plataforma), lab.origen, confirmed=False)


# ----- Trabajo con decisión manual (gestor real) ----------------------------------------------------


def _esperar(
    trabajos: GestorTrabajos,
    trabajo: str,
    usuario: str,
    condicion: Callable[[dict[str, object]], bool],
    segundos: float = 20.0,
) -> dict[str, object]:
    limite = time.monotonic() + segundos
    while time.monotonic() < limite:
        estado = trabajos.estado(trabajo, usuario)
        assert estado is not None
        if condicion(estado):
            return estado
        time.sleep(0.05)
    raise AssertionError(
        f"el trabajo no llegó al estado esperado: {trabajos.estado(trabajo, usuario)}"
    )


def test_el_trabajo_espera_la_decision_y_envia_solo_al_confirmar(
    plataforma: Kernel, context: RuntimeContext
) -> None:
    token = _token(plataforma)
    usuario = plataforma.security.guard.username_for(token)
    abiertas: list[str] = []
    trabajos = GestorTrabajos(context.project_root)
    acciones = Actions(plataforma, navegador=lambda url: abiertas.append(url) or True)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        try:
            trabajo = acciones.iniciar_interactiva(
                token,
                trabajos,
                objetivo=lab.origen,
                ruta="/eco",
                tipo_cuerpo=TIPO_JSON,
                campos=_campos(("usuario", DATO, False), ("clave", SECRETO, True)),
                intentos=3,
                intervalo_s=0.5,
                tiempo_s=5.0,
                confirmed=True,
            )["trabajo"]
            assert isinstance(trabajo, str)
            pendiente = _esperar(trabajos, trabajo, usuario, lambda e: e["puede_decidir"] is True)
            assert pendiente["fase"] == "esperando_confirmacion"
            assert abiertas == [lab.origen + "/eco"]
            assert lab.cuerpos_recibidos == []  # Aún no hay POST.
            assert SECRETO not in repr(pendiente)
            assert trabajos.decidir(trabajo, usuario, "confirmar") is True
            final = _esperar(trabajos, trabajo, usuario, lambda e: e["estado"] == "completado")
        finally:
            trabajos.cerrar(espera_s=10.0)

    resultado = final["resultado"]
    assert isinstance(resultado, dict)
    assert resultado["estado"] == "completada"
    assert len(lab.cuerpos_recibidos) == 1
    assert SECRETO not in repr(final)
    assert REDACCION in str(resultado["respuesta"])


def test_cancelar_en_el_trabajo_no_envia_y_queda_registrado(
    plataforma: Kernel, context: RuntimeContext
) -> None:
    token = _token(plataforma)
    usuario = plataforma.security.guard.username_for(token)
    trabajos = GestorTrabajos(context.project_root)
    acciones = Actions(plataforma, navegador=lambda url: False)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        try:
            trabajo = acciones.iniciar_interactiva(
                token,
                trabajos,
                objetivo=lab.origen,
                ruta="/eco",
                tipo_cuerpo=TIPO_JSON,
                campos=_campos(("clave", SECRETO, True)),
                intentos=2,
                intervalo_s=0.5,
                tiempo_s=5.0,
                confirmed=True,
            )["trabajo"]
            assert isinstance(trabajo, str)
            _esperar(trabajos, trabajo, usuario, lambda e: e["puede_decidir"] is True)
            assert trabajos.decidir(trabajo, usuario, "cancelar") is True
            final = _esperar(trabajos, trabajo, usuario, lambda e: e["estado"] == "cancelado")
        finally:
            trabajos.cerrar(espera_s=10.0)

    assert lab.cuerpos_recibidos == []
    resultado = final["resultado"]
    assert isinstance(resultado, dict)
    assert resultado["motivo"] == "cancelada_por_usuario"
    assert final["fase"] == "esperando_confirmacion"
    assert trabajos.decidir(trabajo, usuario, "confirmar") is False


def test_otra_cuenta_no_puede_decidir_sobre_el_trabajo(
    plataforma: Kernel, context: RuntimeContext
) -> None:
    token = _token(plataforma)
    usuario = plataforma.security.guard.username_for(token)
    trabajos = GestorTrabajos(context.project_root)
    acciones = Actions(plataforma, navegador=lambda url: False)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        try:
            trabajo = acciones.iniciar_interactiva(
                token,
                trabajos,
                objetivo=lab.origen,
                ruta="/eco",
                tipo_cuerpo=TIPO_JSON,
                campos=[],
                intentos=2,
                intervalo_s=0.5,
                tiempo_s=5.0,
                confirmed=True,
            )["trabajo"]
            assert isinstance(trabajo, str)
            _esperar(trabajos, trabajo, usuario, lambda e: e["puede_decidir"] is True)
            assert trabajos.decidir(trabajo, "otra-cuenta", "confirmar") is False
            assert trabajos.estado(trabajo, "otra-cuenta") is None
            trabajos.decidir(trabajo, usuario, "cancelar")
            _esperar(trabajos, trabajo, usuario, lambda e: e["estado"] == "cancelado")
        finally:
            trabajos.cerrar(espera_s=10.0)


def test_un_fallo_al_abrir_el_navegador_no_detiene_la_comprobacion(
    plataforma: Kernel, context: RuntimeContext
) -> None:
    token = _token(plataforma)
    usuario = plataforma.security.guard.username_for(token)
    trabajos = GestorTrabajos(context.project_root)

    def navegador_roto(url: str) -> bool:
        raise OSError("sin navegador en este entorno")

    acciones = Actions(plataforma, navegador=navegador_roto)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        try:
            trabajo = acciones.iniciar_interactiva(
                token,
                trabajos,
                objetivo=lab.origen,
                ruta="/eco",
                tipo_cuerpo=TIPO_JSON,
                campos=[],
                intentos=2,
                intervalo_s=0.5,
                tiempo_s=5.0,
                confirmed=True,
            )["trabajo"]
            assert isinstance(trabajo, str)
            pendiente = _esperar(trabajos, trabajo, usuario, lambda e: e["puede_decidir"] is True)
            assert any(
                p.get("abierto") is False for p in pendiente["progreso"] if isinstance(p, dict)
            )
            trabajos.decidir(trabajo, usuario, "cancelar")
            _esperar(trabajos, trabajo, usuario, lambda e: e["estado"] == "cancelado")
        finally:
            trabajos.cerrar(espera_s=10.0)


# ----- Descarte de valores y redacción completa (revisión de filtraciones) ------------------------


def test_cancelar_durante_la_comprobacion_descarta_los_valores_y_queda_auditado(
    plataforma: Kernel,
) -> None:
    token = _token(plataforma)
    origen = f"http://127.0.0.1:{_puerto_cerrado()}"
    plataforma.pruebas.registrar_objetivo(
        token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    sesion = _sesion(plataforma, token, origen, intentos=10)

    assert sesion.comprobar(lambda s: True, lambda c: None) is False

    assert sesion.estado == "cancelada"
    assert sesion._campos is None
    cancelaciones = plataforma.audit.events_of_type("pruebas.interactiva_cancelada")
    assert [c["payload"]["motivo"] for c in cancelaciones] == ["cancelada_durante_comprobacion"]
    assert SECRETO not in json.dumps(cancelaciones)


def test_un_servidor_no_disponible_descarta_los_valores(plataforma: Kernel) -> None:
    token = _token(plataforma)
    origen = f"http://127.0.0.1:{_puerto_cerrado()}"
    plataforma.pruebas.registrar_objetivo(
        token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    sesion = _sesion(plataforma, token, origen, intentos=2)

    assert sesion.comprobar(lambda s: False, lambda c: None) is False

    assert sesion.estado == NO_DISPONIBLE
    assert sesion._campos is None
    disponibilidad = plataforma.audit.events_of_type("pruebas.interactiva_disponibilidad")
    assert SECRETO not in json.dumps(disponibilidad)


def test_la_ubicacion_y_las_cabeceras_tambien_se_redactan(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        assert sesion.comprobar(lambda s: False, lambda c: None) is True

        def envio_simulado(*_args: object, **_kwargs: object) -> Respuesta:
            # Un servidor que refleja la contraseña en la ruta de redirección y en una cabecera de seguridad.
            return Respuesta(
                codigo=302,
                ubicacion=f"/inicio/{SECRETO}",
                cuerpo="",
                duracion_ms=3,
                cookies=(),
                seguridad=(
                    ("content-security-policy", f"default-src 'none'; report-uri /v/{SECRETO}"),
                ),
            )

        monkeypatch.setattr(sesion._cliente, "enviar", envio_simulado)
        respuesta = sesion.enviar()

    assert respuesta.ubicacion == f"/inicio/{REDACCION}"
    assert respuesta.cabeceras
    assert all(SECRETO not in valor for _, valor in respuesta.cabeceras)
    assert any(REDACCION in valor for _, valor in respuesta.cabeceras)
    assert SECRETO not in json.dumps(respuesta.como_dato())


def test_ningun_registro_del_sistema_contiene_el_marcador_sensible(
    plataforma: Kernel, caplog: pytest.LogCaptureFixture
) -> None:
    token = _token(plataforma)
    caplog.set_level(logging.DEBUG)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen, campos=_campos(("clave", SECRETO, True)))
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.enviar()
        # Un valor demasiado largo se rechaza: el mensaje no debe repetirlo.
        with pytest.raises(ValidationError) as rechazo:
            _sesion(
                plataforma, token, lab.origen, campos=_campos(("clave", SECRETO + "x" * 600, True))
            )

    assert SECRETO not in str(rechazo.value)
    assert SECRETO not in caplog.text


def test_la_auditoria_de_envio_declara_metodo_confirmacion_y_codigo(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(plataforma, token, lab.origen)
        sesion.comprobar(lambda s: False, lambda c: None)
        sesion.enviar()

    enviada = plataforma.audit.events_of_type("pruebas.interactiva_enviada")[-1]["payload"]
    assert enviada["metodo"] == "POST"
    assert enviada["confirmacion"] == "confirmada"
    assert enviada["codigo"] > 0
    disponible = plataforma.audit.events_of_type("pruebas.interactiva_disponibilidad")[-1][
        "payload"
    ]
    assert disponible["ultimo_codigo"] > 0
    assert SECRETO not in json.dumps(enviada)


def test_una_respuesta_html_se_entrega_como_texto_sin_interpretar(plataforma: Kernel) -> None:
    token = _token(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        sesion = _sesion(
            plataforma,
            token,
            lab.origen,
            ruta="/html",
            tipo_cuerpo=TIPO_FORMULARIO,
            campos=_campos(("usuario", DATO, False)),
        )
        assert sesion.comprobar(lambda s: False, lambda c: None) is True
        respuesta = sesion.enviar()

    assert respuesta.codigo == 200
    assert (respuesta.tipo_contenido or "").startswith("text/html")
    # El texto llega tal cual: no se interpreta ni se ejecuta.
    assert "<script>alert('sintetico')</script>" in respuesta.cuerpo


def test_el_tiempo_maximo_corta_una_respuesta_que_no_llega(plataforma: Kernel) -> None:
    token = _token(plataforma)
    # Un servidor que acepta la conexión pero nunca responde: el tiempo máximo debe cortar la espera.
    servidor = socket.socket()
    servidor.bind(("127.0.0.1", 0))
    servidor.listen(5)
    try:
        origen = f"http://127.0.0.1:{servidor.getsockname()[1]}"
        plataforma.pruebas.registrar_objetivo(
            token, origen, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
        )
        sesion = _sesion(plataforma, token, origen, intentos=1, tiempo_s=1.0)
        inicio = time.monotonic()
        assert sesion.comprobar(lambda s: False, lambda c: None) is False
        duracion = time.monotonic() - inicio
    finally:
        servidor.close()

    assert sesion.comprobaciones[0].error is not None
    assert "tiempo" in sesion.comprobaciones[0].error
    assert duracion < 5.0


def test_abrir_el_navegador_predeterminado_usa_la_direccion_del_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llamadas: list[tuple[str, int]] = []

    def navegador_falso(url: str, new: int = 0) -> bool:
        llamadas.append((url, new))
        return True

    monkeypatch.setattr(webbrowser, "open", navegador_falso)

    assert _abrir_navegador_predeterminado("http://127.0.0.1:8080/registro") is True
    assert llamadas == [("http://127.0.0.1:8080/registro", 2)]
