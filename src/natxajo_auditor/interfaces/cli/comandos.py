"""Manejadores de comandos de la CLI. Cada uno llama a un método del servicio de pruebas.

Ningún manejador decide permisos: el servicio aplica el guardián, la confirmación y la
reautenticación. Aquí solo se eligen valores por defecto (objetivo único, primera cuenta, última
ejecución cerrada) y se da forma al resultado. Los valores por defecto nunca amplían el alcance de
una operación crítica: un objetivo ambiguo o una cuenta sin configurar se rechazan.
"""

from __future__ import annotations

import argparse
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, TextIO, cast

from natxajo_auditor.core.contracts import (
    MOTIVO_DETENCION_POR_DESAFIO,
    DeclaracionAutorizacion,
    declaracion_desde_campos,
)
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.textos import lista_legible, texto_estado_autorizacion
from natxajo_auditor.interfaces.archivo_clave import ArchivoReservado, leer_clave
from natxajo_auditor.interfaces.cli import salida
from natxajo_auditor.kernel.kernel import Kernel

CODIGO_OK: Final = 0
CODIGO_FALLOS: Final = 1
CODIGO_USO: Final = 2
CODIGO_AUTORIZACION: Final = 3
CODIGO_TECNICO: Final = 4

# Catálogos que la CLI necesita antes de iniciar sesión. Coinciden con los del motor (ver pruebas).
SUITES_FORMULARIOS: Final = ("validation", "format", "login-validation", "custom-fields")
SUITES_CUENTAS: Final = ("credentials", "synthetic-accounts")
SUITES_TODAS: Final = (*SUITES_FORMULARIOS, *SUITES_CUENTAS)
FORMATOS: Final = ("json", "csv", "html", "txt")
LIMITE_HISTORIAL: Final = 20


@dataclass
class Contexto:
    kernel: Kernel
    token: str
    cancelacion: threading.Event
    # Solo en el cambio de contraseña propia. No se muestran en representaciones ni en registros.
    contrasena_actual: str = field(default="", repr=False)
    contrasena_nueva: str = field(default="", repr=False)
    # Solo en las operaciones de recuperación: lectura oculta y entrada estándar.
    leer_secreto: Callable[[str], str] | None = field(default=None, repr=False)
    entrada: TextIO | None = field(default=None, repr=False)
    desde_entrada: bool = False


@dataclass(frozen=True)
class Salida:
    datos: Any
    texto: str
    codigo: int = CODIGO_OK


# ----- Formularios -----------------------------------------------------------------------------


def formularios_listar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.formularios(ctx.token)
    texto = salida.tabla(
        ("id", "tipo", "ruta", "csrf", "mfa"),
        [(f["id"], f["tipo"], f["ruta"], f["csrf"], f["mfa"]) for f in datos],
    )
    return Salida(datos, texto)


def formulario_inspeccionar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.formulario(ctx.token, args.formulario)
    campos = cast(list[Mapping[str, Any]], datos.get("campos_personalizados", []))
    resumen = {clave: valor for clave, valor in datos.items() if clave != "campos_personalizados"}
    texto = salida.pares(resumen)
    if campos:
        filas = [
            (
                campo["id"],
                campo["nombre"],
                campo["etiqueta"],
                campo["tipo"],
                campo["obligatorio"],
                campo["activo"],
                campo["orden"],
            )
            for campo in sorted(campos, key=lambda c: int(c["orden"]))
        ]
        texto += "\n\nCampos personalizados:\n" + salida.tabla(
            ("id", "nombre", "etiqueta", "tipo", "obligatorio", "activo", "orden"), filas
        )
    return Salida(datos, texto)


def formulario_validar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    controles = ctx.kernel.pruebas.validar(ctx.token, args.formulario)
    texto = salida.tabla(
        ("control", "estado", "detalle"),
        [(c["control"], c["estado"], c["detalle"]) for c in controles],
    )
    codigo = CODIGO_FALLOS if any(c["estado"] == "FAIL" for c in controles) else CODIGO_OK
    return Salida(controles, texto, codigo)


def formulario_descubrir(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.descubrir_formulario(
        ctx.token, args.url, confirmed=bool(args.confirmar)
    )
    codigo = CODIGO_TECNICO if datos["error"] else CODIGO_OK
    return Salida(datos, _texto_descubrimiento(datos), codigo)


def _texto_descubrimiento(datos: Mapping[str, Any]) -> str:
    resumen = salida.pares(
        {
            "url": datos["url"],
            "código HTTP": datos["codigo_http"],
            "duración (ms)": datos["duracion_ms"],
            "redirección": datos["ubicacion"] or "ninguna",
            "tipo de contenido": datos["tipo_contenido"] or "desconocido",
            "desafíos humanos": ", ".join(cast(list[str], datos["desafios"])) or "ninguno",
            "error": datos["error"] or "ninguno",
        }
    )
    cabeceras = sorted(cast(Mapping[str, str], datos["cabeceras_de_seguridad"]))
    cookies = cast(list[Mapping[str, Any]], datos["cookies"])
    partes = [
        resumen,
        "Cabeceras de seguridad: " + (", ".join(cabeceras) or "ninguna"),
        "Cookies: " + ("; ".join(_describir_cookie(c) for c in cookies) or "ninguna"),
    ]
    formularios = cast(list[Mapping[str, Any]], datos["formularios"])
    if formularios:
        filas = [
            (
                f["posicion"],
                f["metodo"],
                f["destino"] or "—",
                "sí" if f["utilizable"] else f["motivo_no_utilizable"],
                _describir_campos(cast(list[Mapping[str, Any]], f["campos"])),
            )
            for f in formularios
        ]
        partes.append(salida.tabla(("n.º", "método", "destino", "utilizable", "campos"), filas))
    else:
        partes.append("No hay formularios en la página.")
    partes.append(str(datos["nota"]))
    return "\n\n".join(partes)


def _describir_cookie(cookie: Mapping[str, Any]) -> str:
    atributos = [
        "HttpOnly" if cookie["httponly"] else "sin HttpOnly",
        "Secure" if cookie["secure"] else "sin Secure",
        f"SameSite={cookie['samesite']}" if cookie["samesite"] else "sin SameSite",
    ]
    return f"{cookie['nombre']} ({', '.join(atributos)})"


def _describir_campos(campos: Sequence[Mapping[str, Any]]) -> str:
    if not campos:
        return "sin campos"
    descripciones = []
    for campo in campos:
        detalle = [str(campo["tipo"])]
        if campo["oculto"]:
            detalle.append("oculto, sin valor mostrado")
        if campo["sugerido_como"]:
            detalle.append(f"sugerido: {campo['sugerido_como']}")
        descripciones.append(f"{campo['nombre']} ({'; '.join(detalle)})")
    return ", ".join(descripciones)


def formularios_probar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    _exigir_suite(args.suite, SUITES_FORMULARIOS, "forms test")
    return _ejecutar_suite(ctx, args, args.suite, args.formulario or "login")


# ----- Autenticación ---------------------------------------------------------------------------


def auth_probar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    _exigir_suite(args.suite, SUITES_CUENTAS, "auth test")
    return _ejecutar_suite(ctx, args, args.suite, args.formulario or "login")


def auth_politica(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.politica(ctx.token, args.formulario or "login")
    return Salida(datos, salida.pares(datos))


def auth_mfa(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "mfa", args.formulario or "mfa")


def auth_sesiones(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "sessions", args.formulario or "login")


# ----- Seguridad -------------------------------------------------------------------------------


def seguridad_limite(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "rate-limit", args.formulario or "login")


def seguridad_csrf(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "csrf", args.formulario or "login")


def seguridad_consistencia(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "response-check", args.formulario or "login")


def seguridad_cabeceras(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "security-headers", args.formulario or "login")


def seguridad_tls(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "tls", args.formulario or "login")


def seguridad_tiempos(ctx: Contexto, args: argparse.Namespace) -> Salida:
    return _ejecutar_procedimiento(ctx, args, "timing", args.formulario or "login")


# ----- Solicitudes -----------------------------------------------------------------------------


def solicitudes_historial(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.historial(ctx.token, args.limite)
    texto = salida.tabla(
        (
            "id",
            "suite",
            "origen",
            "solicitado_por",
            "estado",
            "casos",
            "solicitudes",
            "iniciado_en",
        ),
        [
            (
                e["id"],
                e["suite"],
                e["origen"],
                e["solicitado_por"],
                e["estado"],
                e["casos"],
                e["solicitudes"],
                e["iniciado_en"],
            )
            for e in datos
        ],
    )
    return Salida(datos, texto)


def solicitudes_inspeccionar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    run = args.run or _ultima_cerrada(ctx)
    ejecucion = ctx.kernel.pruebas.inspeccionar(ctx.token, run)
    resultados = cast(Sequence[Mapping[str, Any]], ejecucion["resultados"])
    texto = salida.resumen_ejecucion(ejecucion) + "\n\n" + salida.tabla_resultados(resultados)
    if salida.hay_fallos(resultados):
        codigo = CODIGO_FALLOS
    else:
        codigo = _codigo_sin_fallos(resultados)
    if _detenida_por_desafio(resultados):
        texto += _NOTA_DETENIDA
    return Salida(ejecucion, texto, codigo)


# ----- Informes --------------------------------------------------------------------------------


def solicitudes_recuperar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    recuperadas = ctx.kernel.pruebas.recuperar_interrumpidas(
        ctx.token, confirmed=bool(args.confirmar)
    )
    if not recuperadas:
        return Salida([], "No hay ejecuciones interrumpidas que recuperar.")
    texto = salida.tabla(
        ("ejecución", "resultados", "solicitudes"),
        [(r["run_id"], r["resultados"], r["solicitudes"]) for r in recuperadas],
    )
    return Salida(recuperadas, texto)


def informes_generar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    run = args.run or _ultima_cerrada(ctx)
    exportados = [ctx.kernel.pruebas.exportar(ctx.token, run, formato) for formato in FORMATOS]
    texto = salida.tabla(
        ("formato", "tamaño_bytes", "sha256", "ruta"),
        [(e["formato"], e["tamano_bytes"], e["sha256"], e["ruta"]) for e in exportados],
    )
    return Salida(exportados, texto)


def informes_exportar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    run = args.run or _ultima_cerrada(ctx)
    exportado = ctx.kernel.pruebas.exportar(ctx.token, run, args.formato)
    return Salida(exportado, salida.pares(exportado))


def informes_verificar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.verificar_informes(ctx.token)
    texto = salida.tabla(
        ("estado", "formato", "ejecución", "creado_en", "ruta"),
        [(d["estado"], d["formato"], d["run_id"], d["creado_en"], d["ruta"]) for d in datos],
    )
    codigo = CODIGO_OK if all(d["estado"] == "correcto" for d in datos) else CODIGO_FALLOS
    return Salida(datos, texto or "No hay informes exportados.", codigo)


# ----- Catálogo y suites -----------------------------------------------------------------------


def catalogo_listar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    catalogo = ctx.kernel.pruebas.catalogo(ctx.token)
    suites = cast(Mapping[str, str], catalogo["suites"])
    procedimientos = cast(Mapping[str, str], catalogo["procedimientos"])
    texto = (
        "Suites:\n"
        + salida.tabla(("suite", "descripción"), list(suites.items()))
        + "\n\nProcedimientos:\n"
        + salida.tabla(("procedimiento", "descripción"), list(procedimientos.items()))
    )
    return Salida({"suites": dict(suites), "procedimientos": dict(procedimientos)}, texto)


def suites_ejecutar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    _exigir_suite(args.suite, SUITES_TODAS, "test suites run")
    return _ejecutar_suite(ctx, args, args.suite, args.formulario or "login")


# ----- Objetivos y cuentas ---------------------------------------------------------------------


def objetivos_listar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.objetivos(ctx.token)
    texto = salida.tabla(
        ("origen", "registrado_en", "registrado_por"),
        [(o["origen"], o["registrado_en"], o["registrado_por"]) for o in datos],
    )
    return Salida(datos, texto or "No hay objetivos registrados.")


def objetivos_registrar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    declaracion = None
    if args.excepcion_publica is not None:
        declaracion = _declaracion(args, args.excepcion_publica)
    # Una URL completa se separa: se registra su origen y la ruta se indica aparte.
    destino = ctx.kernel.pruebas.separar_destino(ctx.token, args.origen)
    datos = ctx.kernel.pruebas.registrar_objetivo(
        ctx.token,
        str(destino["origen"]),
        confirmed=bool(args.confirmar),
        autorizacion=args.autorizacion,
        declaracion=declaracion,
    )
    ruta = str(destino["ruta"])
    datos = {**datos, "ruta": ruta}
    aviso = (
        " (autorización declarada: falta su verificación técnica)"
        if datos["autorizacion_declarada"]
        else ""
    )
    nota = f"; la ruta {ruta} se indica aparte, en el endpoint" if ruta not in ("", "/") else ""
    return Salida(datos, f"Objetivo registrado: {datos['origen']}{aviso}{nota}")


def objetivos_estado(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.estado_autorizacion(ctx.token, args.origen)
    return Salida(datos, texto_estado_autorizacion(datos))


def objetivos_revocar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.revocar_autorizacion(
        ctx.token, args.origen, args.motivo, confirmed=bool(args.confirmar)
    )
    return Salida(
        datos,
        f"Autorización revocada para {args.origen}. Las peticiones siguientes se detienen.",
    )


def objetivos_verificar_iniciar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.iniciar_verificacion(
        ctx.token, args.origen, args.metodo, confirmed=bool(args.confirmar)
    )
    cabecera = (
        f"Desafío {datos['desafio_id']} para {datos['origen']} ({datos['metodo']}), "
        f"válido hasta {datos['expira_en']}."
    )
    lineas = [cabecera, "Publique este valor en el objetivo. El token solo se muestra ahora:"]
    instrucciones = datos["instrucciones"]
    if isinstance(instrucciones, dict):
        lineas += [f"  {clave}: {valor}" for clave, valor in instrucciones.items()]
    lineas.append(
        "No se ha contactado el objetivo. Complete la verificación cuando lo haya publicado."
    )
    return Salida(datos, "\n".join(lineas))


def objetivos_verificar_completar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.completar_verificacion(
        ctx.token,
        args.origen,
        args.desafio,
        confirmed=bool(args.confirmar),
        contacto_confirmado=bool(args.contacto_confirmado),
    )
    return Salida(
        datos,
        f"Control técnico verificado para {datos['origen']} ({datos['metodo']}): "
        f"{lista_legible(datos['direcciones'])}. Esto prueba el control del destino, no el permiso "
        "para auditarlo: la declaración de autorización sigue siendo necesaria.",
    )


def objetivos_autorizar_publico(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.declarar_autorizacion(
        ctx.token,
        args.origen,
        _declaracion(args, args.motivo),
        confirmed=bool(args.confirmar),
    )
    return Salida(
        datos,
        f"Autorización declarada para {datos['origen']} (referencia {datos['referencia']}), "
        f"válida hasta {datos['expira_en']}. Falta su verificación técnica.",
    )


def _declaracion(args: argparse.Namespace, motivo: str) -> DeclaracionAutorizacion:
    if not args.referencia:
        raise ValidationError("declarar una autorización exige --referencia")
    return declaracion_desde_campos(args.referencia, motivo, args.dias or "", args.evidencia or "")


def cuentas_listar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    datos = ctx.kernel.pruebas.cuentas(ctx.token)
    texto = salida.tabla(
        ("id", "usuario", "correo", "contraseña_en_entorno", "mfa_en_entorno"),
        [
            (c["id"], c["usuario"], c["correo"], c["contrasena_en_entorno"], c["mfa_en_entorno"])
            for c in datos
        ],
    )
    return Salida(datos, texto or "No hay cuentas sintéticas configuradas.")


def cuentas_cambiar_contrasena(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Cambia la contraseña de la cuenta de la sesión. La actual ya se verificó al entrar: el servicio
    la comprueba otra vez dentro del cambio, con el mismo contador de intentos.

    No recibe ninguna cuenta: la CLI no puede cambiar la contraseña de otra persona por este comando.
    """
    ctx.kernel.security.change_own_password(
        ctx.token,
        ctx.contrasena_actual,
        ctx.contrasena_nueva,
        confirmed=bool(args.confirmar),
    )
    return Salida(
        {"cambiada": True, "sesiones_cerradas": True},
        "Contraseña cambiada. Se han cerrado las sesiones de esta cuenta: entre de nuevo con la "
        "contraseña nueva.",
    )


# ----- Ejecución compartida --------------------------------------------------------------------


def _ejecutar_suite(ctx: Contexto, args: argparse.Namespace, suite: str, formulario: str) -> Salida:
    ejecucion = ctx.kernel.pruebas.ejecutar_suite(
        ctx.token,
        suite=suite,
        objetivo=_objetivo(ctx, args.objetivo),
        formulario_id=formulario,
        cuentas=_cuentas(ctx, args.cuenta, todas=suite == "synthetic-accounts"),
        confirmed=bool(args.confirmar),
        cancelacion=ctx.cancelacion,
    )
    return _salida_ejecucion(ejecucion)


def _ejecutar_procedimiento(
    ctx: Contexto, args: argparse.Namespace, nombre: str, formulario: str
) -> Salida:
    if args.cuenta and len(args.cuenta) > 1:
        raise ValidationError("este procedimiento usa una sola cuenta: indique un único --cuenta")
    ejecucion = ctx.kernel.pruebas.ejecutar_procedimiento(
        ctx.token,
        nombre=nombre,
        objetivo=_objetivo(ctx, args.objetivo),
        formulario_id=formulario,
        cuenta=_cuentas(ctx, args.cuenta, todas=False)[0],
        confirmed=bool(args.confirmar),
        cancelacion=ctx.cancelacion,
    )
    return _salida_ejecucion(ejecucion)


def _salida_ejecucion(ejecucion: Mapping[str, Any]) -> Salida:
    resultados = cast(Sequence[Mapping[str, Any]], ejecucion["resultados"])
    texto = salida.resumen_ejecucion(ejecucion) + "\n\n" + salida.tabla_resultados(resultados)
    if ejecucion["estado"] == "cancelada":
        codigo = CODIGO_TECNICO
        texto += "\n\nLa ejecución se canceló: los resultados ya evaluados quedan registrados."
    elif salida.hay_fallos(resultados):
        codigo = CODIGO_FALLOS
    else:
        codigo = _codigo_sin_fallos(resultados)
    if _detenida_por_desafio(resultados):
        texto += _NOTA_DETENIDA
    return Salida(dict(ejecucion), texto, codigo)


_NOTA_DETENIDA: Final = (
    "\n\nLa ejecución se detuvo porque el objetivo exige verificación humana: "
    "los casos restantes no se evaluaron."
)


def _detenida_por_desafio(resultados: Sequence[Mapping[str, Any]]) -> bool:
    return any(
        r["resultado"] == "SKIPPED" and r.get("motivo") == MOTIVO_DETENCION_POR_DESAFIO
        for r in resultados
    )


def _codigo_sin_fallos(resultados: Sequence[Mapping[str, Any]]) -> int:
    # Una ejecución detenida por verificación humana no evaluó sus casos: no sale como éxito.
    return CODIGO_TECNICO if _detenida_por_desafio(resultados) else CODIGO_OK


def _objetivo(ctx: Contexto, indicado: str | None) -> str:
    if indicado:
        return indicado
    registrados = ctx.kernel.pruebas.objetivos(ctx.token)
    if not registrados:
        raise ValidationError(
            "no hay objetivos registrados: use «natxajo targets add <origen> --confirmar»"
        )
    if len(registrados) > 1:
        raise ValidationError("hay varios objetivos registrados: indique --objetivo")
    return str(registrados[0]["origen"])


def _cuentas(ctx: Contexto, indicadas: Sequence[str] | None, *, todas: bool) -> list[str]:
    if indicadas:
        return list(indicadas)
    configuradas = [str(c["id"]) for c in ctx.kernel.pruebas.cuentas(ctx.token)]
    if not configuradas:
        raise ValidationError("no hay cuentas sintéticas configuradas")
    return configuradas if todas else configuradas[:1]


def _ultima_cerrada(ctx: Contexto) -> str:
    for ejecucion in ctx.kernel.pruebas.historial(ctx.token, LIMITE_HISTORIAL):
        if ejecucion["estado"] != "en_curso":
            return str(ejecucion["id"])
    raise ValidationError("no hay ejecuciones terminadas; ejecute una prueba primero")


def _exigir_suite(suite: str, permitidas: Sequence[str], comando: str) -> None:
    if suite not in permitidas:
        opciones = ", ".join(permitidas)
        raise ValidationError(f"«{comando}» acepta: {opciones}")


# ----- Recuperación de contraseña -----------------------------------------------------------------

MENSAJE_SOLICITUD_RECUPERACION: Final = (
    "Si la cuenta puede recuperarse, se ha registrado una solicitud. Un administrador la revisará y le "
    "facilitará un código de un solo uso por un canal seguro."
)
MENSAJE_CONTRASENA_RECUPERADA: Final = "Contraseña cambiada. Inicie sesión con la nueva contraseña."
AVISO_CLAVE_GASTADA: Final = (
    "La clave de recuperación ya no sirve: al entrar, genere otra y guárdela fuera del equipo."
)
PREGUNTA_CODIGO_RECUPERACION: Final = "Código de recuperación: "
PREGUNTA_NUEVA_RECUPERACION: Final = "Contraseña nueva: "
PREGUNTA_REPETIDA_RECUPERACION: Final = "Repita la contraseña nueva: "
# En Windows, lo que llega por una tubería puede no ser lo que se escribió: PowerShell 5.1 cambia por «?» cada
# letra con tilde o eñe, y otras codificaciones añaden una marca inicial o alteran esas letras. Las dos copias de
# la contraseña se alteran igual, así que compararlas no lo detecta y la cuenta quedaría con otra contraseña.
EN_WINDOWS: Final[bool] = sys.platform == "win32"
SECRETO_ALTERADO: Final = (
    "la entrada contiene «?» o caracteres no ASCII, y Windows puede alterarlos en una tubería: no se ha "
    "cambiado nada y el código sigue valiendo. Repita el comando sin --contrasena-desde-entrada y escriba "
    "los datos cuando se los pida"
)


def recuperacion_solicitar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Pide la recuperación. No necesita sesión y responde igual exista la cuenta o no."""
    ctx.kernel.security.request_recovery(_usuario_de_recuperacion(args))
    return Salida({"mensaje": MENSAJE_SOLICITUD_RECUPERACION}, MENSAJE_SOLICITUD_RECUPERACION)


def recuperacion_completar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Cambia la contraseña con el código. El código y las contraseñas se piden por entrada oculta, o por la
    entrada estándar con --contrasena-desde-entrada (código, nueva y repetición, una por línea)."""
    usuario = _usuario_de_recuperacion(args)
    codigo, nueva, repetida = _secretos_de_recuperacion(ctx)
    if nueva != repetida:
        raise ValidationError("las contraseñas nuevas no coinciden")
    ctx.kernel.security.complete_recovery(usuario, codigo, nueva)
    return Salida({"usuario": usuario, "cambiada": True}, MENSAJE_CONTRASENA_RECUPERADA)


def recuperacion_pendientes(ctx: Contexto, args: argparse.Namespace) -> Salida:
    actor = ctx.kernel.security.guard.actor_for(ctx.token)
    empresa = None if actor.is_platform else actor.company_id
    filas = ctx.kernel.security.list_recoveries(ctx.token, company_id=empresa)
    datos = [
        {
            "solicitud": fila.id,
            "usuario": fila.username,
            "empresa": fila.company_id,
            "estado": fila.status,
            "solicitada": fila.requested_at,
            "plazo_solicitud": fila.request_expires_at,
        }
        for fila in filas
    ]
    if not filas:
        return Salida(datos, "No hay solicitudes de recuperación abiertas.")
    lineas = [
        f"{fila.id}  {fila.username}  {fila.status}  solicitada {fila.requested_at}"
        for fila in filas
    ]
    return Salida(datos, "\n".join(lineas))


def recuperacion_aprobar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Autoriza la recuperación y muestra el código una sola vez, por la salida estándar. No se guarda."""
    emitido = ctx.kernel.security.approve_recovery(
        ctx.token, args.solicitud, minutos=args.minutos, confirmed=bool(args.confirmar)
    )
    caduca = emitido.vence_en.isoformat(timespec="seconds")
    datos = {
        "solicitud": emitido.solicitud,
        "usuario": emitido.username,
        "codigo": emitido.codigo,
        "caduca": caduca,
    }
    texto = (
        f"Código de recuperación para {emitido.username}: {emitido.codigo}\n"
        f"Caduca el {caduca}. Se muestra una sola vez: entréguelo solo a su titular."
    )
    return Salida(datos, texto)


def recuperacion_rechazar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    ctx.kernel.security.reject_recovery(ctx.token, args.solicitud, confirmed=bool(args.confirmar))
    return Salida(
        {"solicitud": args.solicitud, "rechazada": True},
        "Solicitud de recuperación cerrada. Su código, si existía, ya no sirve.",
    )


def _usuario_de_recuperacion(args: argparse.Namespace) -> str:
    usuario = str(args.usuario or "").strip()
    if not usuario:
        raise ValidationError("indique la cuenta con --usuario")
    return usuario


def _secretos_de_recuperacion(
    ctx: Contexto,
    *,
    pregunta: str = PREGUNTA_CODIGO_RECUPERACION,
    ya_leido: str | None = None,
) -> tuple[str, str, str]:
    """Código o clave, contraseña nueva y su repetición. Con `ya_leido`, el primero no se vuelve a pedir."""
    if ctx.leer_secreto is None or ctx.entrada is None:
        raise ValidationError("la operación no tiene entrada disponible")
    if ctx.desde_entrada:
        codigo = ya_leido or ctx.entrada.readline().strip()
        nueva = ctx.entrada.readline().rstrip("\r\n")
        repetida = ctx.entrada.readline().rstrip("\r\n")
        recibido = codigo + nueva
        if EN_WINDOWS and (not recibido.isascii() or "?" in recibido):
            raise ValidationError(SECRETO_ALTERADO)
    else:
        codigo = ya_leido or ctx.leer_secreto(pregunta).strip()
        nueva = ctx.leer_secreto(PREGUNTA_NUEVA_RECUPERACION).rstrip("\r\n")
        repetida = ctx.leer_secreto(PREGUNTA_REPETIDA_RECUPERACION).rstrip("\r\n")
    return codigo, nueva, repetida


# ----- Clave de recuperación de un administrador -------------------------------------------------

PREGUNTA_CLAVE_RECUPERACION: Final = "Clave de recuperación: "
CONSEJO_CLAVE: Final = (
    "Se muestra una sola vez. Guárdela fuera de este equipo: quien la tenga y pueda usar el equipo puede tomar "
    "la cuenta. La clave anterior, si existía, ya no sirve."
)


def clave_generar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Genera la clave de la propia cuenta. Con --archivo se guarda en él y no aparece en la salida."""
    seguridad = ctx.kernel.security
    reservado = (
        ArchivoReservado(Path(args.archivo), ctx.kernel.context.project_root)
        if args.archivo
        else None
    )
    try:
        emitida = seguridad.generate_recovery_key(
            ctx.token, dias=args.vigencia, confirmed=bool(args.confirmar)
        )
    except BaseException:
        if reservado is not None:
            reservado.descartar()
        raise
    caduca = emitida.vence_en.date().isoformat()
    datos: dict[str, Any] = {
        "usuario": emitida.username,
        "identificador": emitida.id,
        "caduca": caduca,
    }
    if reservado is not None:
        try:
            reservado.escribir(emitida.clave, emitida.username, emitida.id, caduca)
        except OSError:
            # La clave ya existe y la anterior ya no sirve: perderla ahora dejaría la cuenta sin ninguna.
            datos |= {"clave": emitida.clave, "archivo": None}
            return Salida(
                datos,
                f"No se pudo escribir el archivo. Clave de recuperación de {emitida.username}: "
                f"{emitida.clave}\nCaduca el {caduca}. {CONSEJO_CLAVE}",
                CODIGO_TECNICO,
            )
        datos["archivo"] = str(reservado.ruta)
        return Salida(
            datos,
            f"Clave de recuperación guardada en {reservado.ruta}\nCaduca el {caduca}. Llévela fuera de este "
            "equipo y borre el archivo. La clave anterior, si existía, ya no sirve.",
        )
    datos["clave"] = emitida.clave
    return Salida(
        datos,
        f"Clave de recuperación de {emitida.username}: {emitida.clave}\nCaduca el {caduca}. {CONSEJO_CLAVE}",
    )


def clave_estado(ctx: Contexto, args: argparse.Namespace) -> Salida:
    seguridad = ctx.kernel.security
    estado = seguridad.recovery_key_status(ctx.token)
    aviso = seguridad.recovery_key_notice(ctx.token)
    datos: dict[str, Any] = {
        "activa": estado is not None and estado.vigente,
        "identificador": None if estado is None else estado.id,
        "creada": None if estado is None else estado.creada.isoformat(),
        "caduca": None if estado is None else estado.vence_en.isoformat(),
        "aviso": aviso,
    }
    if estado is None:
        texto = "No hay ninguna clave de recuperación activa."
    else:
        texto = (
            f"Clave {estado.id}: creada el {estado.creada.date().isoformat()}, "
            f"{'caduca' if estado.vigente else 'caducó'} el {estado.vence_en.date().isoformat()}."
        )
    return Salida(datos, texto if aviso is None else f"{texto}\n{aviso}")


def clave_comprobar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Ensayo: dice si la clave serviría, sin gastarla."""
    clave = _leer_clave(ctx, args)
    valida = ctx.kernel.security.check_recovery_key(
        ctx.token, clave, confirmed=bool(args.confirmar)
    )
    texto = (
        "La clave es válida. No se ha gastado."
        if valida
        else "Esta clave no sirve: no es la activa de su cuenta, ha caducado o está bloqueada."
    )
    return Salida({"valida": valida}, texto, CODIGO_OK if valida else CODIGO_FALLOS)


def clave_revocar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    ctx.kernel.security.revoke_recovery_key(ctx.token, confirmed=bool(args.confirmar))
    return Salida({"revocada": True}, "Clave de recuperación anulada. Ya no sirve.")


def clave_usar(ctx: Contexto, args: argparse.Namespace) -> Salida:
    """Pone una contraseña nueva con la clave, sin sesión."""
    usuario = _usuario_de_recuperacion(args)
    clave = leer_clave(Path(args.archivo)) if args.archivo else None
    clave, nueva, repetida = _secretos_de_recuperacion(
        ctx, pregunta=PREGUNTA_CLAVE_RECUPERACION, ya_leido=clave
    )
    if nueva != repetida:
        raise ValidationError("las contraseñas nuevas no coinciden")
    ctx.kernel.security.recover_with_key(usuario, clave, nueva)
    return Salida(
        {"usuario": usuario, "cambiada": True},
        f"{MENSAJE_CONTRASENA_RECUPERADA} {AVISO_CLAVE_GASTADA}",
    )


def _leer_clave(ctx: Contexto, args: argparse.Namespace) -> str:
    if args.archivo:
        return leer_clave(Path(args.archivo))
    if ctx.leer_secreto is None or ctx.entrada is None:
        raise ValidationError("la operación no tiene entrada disponible")
    if ctx.desde_entrada:
        return ctx.entrada.readline().strip()
    return ctx.leer_secreto(PREGUNTA_CLAVE_RECUPERACION).strip()
