"""Árbol de comandos de la CLI `natxajo`, flujo de sesión y códigos de salida.

Flujo de cada comando: se validan los argumentos y la confirmación antes de pedir la contraseña;
después se inicia sesión, se reautentica si el comando es crítico y se llama al manejador. Durante
una ejecución de pruebas, Ctrl+C activa la cancelación cooperativa: el motor deja de enviar
solicitudes, conserva lo ya evaluado y la ejecución queda cerrada como cancelada.

Códigos de salida: 0 correcto; 1 hay resultados FAIL o ERROR; 2 uso incorrecto o plan no válido;
3 autorización o sesión denegada; 4 error técnico, cancelación o interrupción.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import signal
import sys
import threading
from collections.abc import Callable, Iterator, Sequence
from types import FrameType
from typing import Any, Final, TextIO

from natxajo_auditor.core.exceptions import AuthorizationError, NatxajoError, ValidationError
from natxajo_auditor.interfaces.cli import comandos as c
from natxajo_auditor.interfaces.cli.comandos import Contexto, Salida
from natxajo_auditor.kernel.kernel import Kernel

GRUPOS: Final[tuple[str, ...]] = (
    "forms",
    "auth",
    "security",
    "requests",
    "reports",
    "test",
    "targets",
    "accounts",
    "recuperacion",
)
PREGUNTA_USUARIO: Final = "Usuario: "
PREGUNTA_CONTRASENA: Final = "Contraseña: "
PREGUNTA_CONTRASENA_ACTUAL: Final = "Contraseña actual: "
PREGUNTA_CONTRASENA_NUEVA: Final = "Contraseña nueva: "
PREGUNTA_CONTRASENA_REPETIDA: Final = "Repita la contraseña nueva: "

Manejador = Callable[[Contexto, argparse.Namespace], Salida]


def es_comando_cli(primer_argumento: str) -> bool:
    return primer_argumento in GRUPOS


def construir_parser() -> argparse.ArgumentParser:
    raiz = argparse.ArgumentParser(
        prog="natxajo",
        description="Motor de pruebas HTTP y formularios de autenticación, con cuentas sintéticas.",
    )
    comunes = argparse.ArgumentParser(add_help=False)
    comunes.add_argument("--usuario", help="usuario de la plataforma (si se omite, se pregunta)")
    comunes.add_argument(
        "--contrasena-desde-entrada",
        action="store_true",
        help="lee la contraseña de la entrada estándar en lugar de pedirla",
    )
    comunes.add_argument("--json", action="store_true", help="salida en JSON")
    comunes.add_argument(
        "--confirmar", action="store_true", help="confirma las operaciones críticas"
    )
    ejecucion = argparse.ArgumentParser(add_help=False)
    ejecucion.add_argument("--formulario", help="identificador del formulario")
    ejecucion.add_argument("--objetivo", help="origen registrado, p. ej. http://127.0.0.1:8080")
    ejecucion.add_argument("--cuenta", action="append", help="cuenta sintética; puede repetirse")
    informe = argparse.ArgumentParser(add_help=False)
    informe.add_argument("--run", help="identificador de la ejecución (por defecto, la última)")

    arbol = _Arbol(raiz)
    arbol.hoja(
        ("forms", "list"), "lista los formularios configurados", c.formularios_listar, [comunes]
    )
    arbol.hoja(
        ("forms", "inspect"),
        "muestra campos, reglas y tipo de un formulario",
        c.formulario_inspeccionar,
        [comunes],
        posicional=("formulario",),
    )
    arbol.hoja(
        ("forms", "validate"),
        "comprueba configuración, cuentas y variables de entorno (sin red)",
        c.formulario_validar,
        [comunes],
        posicional=("formulario",),
    )
    arbol.hoja(
        ("forms", "test"),
        "ejecuta una suite de formularios contra el objetivo",
        c.formularios_probar,
        [comunes, ejecucion],
        ejecuta=True,
        suite=True,
    )
    arbol.hoja(
        ("forms", "discover"),
        "lee una página de un objetivo registrado y describe sus formularios (una petición GET)",
        c.formulario_descubrir,
        [comunes],
        critico=True,
        url=True,
    )
    arbol.hoja(
        ("auth", "test"),
        "ejecuta una suite de credenciales y cuentas sintéticas",
        c.auth_probar,
        [comunes, ejecucion],
        ejecuta=True,
        suite=True,
    )
    arbol.hoja(
        ("auth", "policy", "inspect"),
        "muestra la política de longitudes declarada del formulario (sin red)",
        c.auth_politica,
        [comunes, ejecucion],
    )
    arbol.hoja(
        ("auth", "mfa", "test"),
        "prueba el primer factor y el código de prueba del segundo",
        c.auth_mfa,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("auth", "sessions", "inspect"),
        "analiza HttpOnly, Secure y SameSite de las cookies de sesión",
        c.auth_sesiones,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "rate-limit", "test"),
        "observa si el servidor bloquea tras intentos incorrectos (con tope)",
        c.seguridad_limite,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "csrf", "test"),
        "comprueba que el servidor exige el token CSRF válido",
        c.seguridad_csrf,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "response-check"),
        "compara respuestas de una cuenta existente y otra inexistente",
        c.seguridad_consistencia,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "headers"),
        "comprueba las cabeceras de seguridad de la página del formulario",
        c.seguridad_cabeceras,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "tls"),
        "comprueba el certificado, el protocolo TLS y su caducidad",
        c.seguridad_tls,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("security", "timing"),
        "compara el tiempo de respuesta de una cuenta existente y otra inexistente",
        c.seguridad_tiempos,
        [comunes, ejecucion],
        ejecuta=True,
    )
    arbol.hoja(
        ("requests", "history"),
        "lista las ejecuciones registradas",
        c.solicitudes_historial,
        [comunes],
        limite=True,
    )
    arbol.hoja(
        ("requests", "inspect"),
        "muestra los resultados de una ejecución",
        c.solicitudes_inspeccionar,
        [comunes, informe],
    )
    arbol.hoja(
        ("requests", "recover"),
        "cierra las ejecuciones que una interrupción dejó en curso, sin borrar sus resultados",
        c.solicitudes_recuperar,
        [comunes],
        critico=True,
    )
    arbol.hoja(
        ("reports", "generate"),
        "genera el informe de una ejecución en JSON, CSV, HTML y TXT",
        c.informes_generar,
        [comunes, informe],
    )
    arbol.hoja(
        ("reports", "export"),
        "exporta el informe de una ejecución en un formato",
        c.informes_exportar,
        [comunes, informe],
        formato=True,
    )
    arbol.hoja(
        ("reports", "verify"),
        "verifica que los informes exportados no han cambiado",
        c.informes_verificar,
        [comunes],
    )
    arbol.hoja(
        ("test", "suites", "list"),
        "lista suites y procedimientos",
        c.catalogo_listar,
        [comunes],
    )
    arbol.hoja(
        ("test", "suites", "run"),
        "ejecuta una suite: validation, format, login-validation, custom-fields, credentials o synthetic-accounts",
        c.suites_ejecutar,
        [comunes, ejecucion],
        ejecuta=True,
        posicional=("suite",),
    )
    arbol.hoja(
        ("targets", "list"),
        "lista los objetivos registrados",
        c.objetivos_listar,
        [comunes],
    )
    arbol.hoja(
        ("targets", "add"),
        "registra un origen como objetivo de prueba autorizado",
        c.objetivos_registrar,
        [comunes],
        critico=True,
        posicional=("origen",),
        excepcion=True,
        autorizacion=True,
    )
    arbol.hoja(
        ("targets", "allow-public"),
        "declara la autorización de un objetivo ya registrado con direcciones públicas",
        c.objetivos_autorizar_publico,
        [comunes],
        critico=True,
        posicional=("origen",),
        motivo=True,
    )
    arbol.hoja(
        ("targets", "estado"),
        "muestra la autorización y la verificación técnica de un objetivo",
        c.objetivos_estado,
        [comunes],
        posicional=("origen",),
    )
    arbol.hoja(
        ("targets", "revocar"),
        "revoca la autorización de un objetivo: las peticiones siguientes se detienen",
        c.objetivos_revocar,
        [comunes],
        critico=True,
        posicional=("origen",),
        revocacion=True,
    )
    arbol.hoja(
        ("targets", "verificar", "iniciar"),
        "crea un desafío de verificación técnica; no contacta el objetivo",
        c.objetivos_verificar_iniciar,
        [comunes],
        critico=True,
        posicional=("origen",),
        metodo_verificacion=True,
    )
    arbol.hoja(
        ("targets", "verificar", "completar"),
        "comprueba el desafío; con http_token contacta el objetivo y exige --contacto-confirmado",
        c.objetivos_verificar_completar,
        [comunes],
        critico=True,
        posicional=("origen",),
        desafio=True,
    )
    arbol.hoja(
        ("accounts", "list"),
        "lista las cuentas sintéticas configuradas",
        c.cuentas_listar,
        [comunes],
    )
    arbol.hoja(
        ("recuperacion", "solicitar"),
        "pide la recuperación de una contraseña olvidada; no necesita sesión y responde igual exista la cuenta o no",
        c.recuperacion_solicitar,
        [comunes],
        sin_sesion=True,
    )
    arbol.hoja(
        ("recuperacion", "completar"),
        "cambia la contraseña con el código que facilitó un administrador; el código y las contraseñas se piden en entrada oculta",
        c.recuperacion_completar,
        [comunes],
        sin_sesion=True,
    )
    arbol.hoja(
        ("recuperacion", "pendientes"),
        "lista las solicitudes de recuperación que todavía pueden tramitarse",
        c.recuperacion_pendientes,
        [comunes],
    )
    arbol.hoja(
        ("recuperacion", "aprobar"),
        "autoriza una recuperación y muestra su código de un solo uso (crítica: exige --confirmar)",
        c.recuperacion_aprobar,
        [comunes],
        critico=True,
        extra=_argumentos_aprobar_recuperacion,
    )
    arbol.hoja(
        ("recuperacion", "rechazar"),
        "cierra una solicitud de recuperación o revoca su código (crítica: exige --confirmar)",
        c.recuperacion_rechazar,
        [comunes],
        critico=True,
        extra=_argumento_solicitud_recuperacion,
    )
    arbol.hoja(
        ("recuperacion", "clave", "generar"),
        "genera la clave de recuperación de la propia cuenta de administrador y anula la anterior (crítica: exige --confirmar)",
        c.clave_generar,
        [comunes],
        critico=True,
        extra=_argumentos_generar_clave,
    )
    arbol.hoja(
        ("recuperacion", "clave", "estado"),
        "muestra si la propia cuenta tiene clave de recuperación y cuándo caduca",
        c.clave_estado,
        [comunes],
    )
    arbol.hoja(
        ("recuperacion", "clave", "comprobar"),
        "ensaya la clave de la propia cuenta sin gastarla (crítica: exige --confirmar)",
        c.clave_comprobar,
        [comunes],
        critico=True,
        extra=_argumento_leer_archivo,
    )
    arbol.hoja(
        ("recuperacion", "clave", "revocar"),
        "anula la clave de recuperación de la propia cuenta (crítica: exige --confirmar)",
        c.clave_revocar,
        [comunes],
        critico=True,
    )
    arbol.hoja(
        ("recuperacion", "clave", "usar"),
        "pone una contraseña nueva a un administrador con su clave de recuperación; no necesita sesión",
        c.clave_usar,
        [comunes],
        sin_sesion=True,
        extra=_argumento_leer_archivo,
    )
    arbol.hoja(
        ("accounts", "password", "change"),
        "cambia la contraseña de la propia cuenta: pide la actual, la nueva y su repetición",
        c.cuentas_cambiar_contrasena,
        [comunes],
        critico=True,
        cambio_contrasena=True,
    )
    return raiz


def ejecutar_cli(
    kernel: Kernel,
    argv: Sequence[str],
    *,
    salida: TextIO | None = None,
    errores: TextIO | None = None,
    entrada: TextIO | None = None,
    leer_contrasena: Callable[[str], str] | None = None,
) -> int:
    # Las corrientes y la lectura de contraseña se resuelven al llamar, no al importar el módulo.
    salida = salida or sys.stdout
    errores = errores or sys.stderr
    entrada = entrada or sys.stdin
    leer_contrasena = leer_contrasena or getpass.getpass
    parser = construir_parser()
    try:
        # argparse escribe sus avisos en stderr: se redirigen para que respeten la corriente indicada.
        with contextlib.redirect_stderr(errores):
            args = parser.parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else c.CODIGO_USO

    manejador: Manejador | None = getattr(args, "manejador", None)
    if manejador is None:
        parser.print_help(file=salida)
        return c.CODIGO_USO
    if args.critico and not args.confirmar:
        return _fallo(
            args,
            salida,
            errores,
            c.CODIGO_USO,
            "esta operación es crítica: añada --confirmar para continuar",
        )
    try:
        if args.sin_sesion:
            resultado = _sin_sesion(kernel, args, errores, entrada, leer_contrasena, manejador)
        else:
            resultado = _con_sesion(kernel, args, errores, entrada, leer_contrasena, manejador)
    except ValidationError as exc:
        return _fallo(args, salida, errores, c.CODIGO_USO, str(exc))
    except AuthorizationError as exc:
        return _fallo(args, salida, errores, c.CODIGO_AUTORIZACION, str(exc))
    except KeyboardInterrupt:
        return _fallo(args, salida, errores, c.CODIGO_TECNICO, "operación interrumpida")
    except (NatxajoError, OSError) as exc:
        return _fallo(args, salida, errores, c.CODIGO_TECNICO, str(exc))
    _emitir(resultado, salida, bool(args.json))
    return resultado.codigo


def _sin_sesion(
    kernel: Kernel,
    args: argparse.Namespace,
    avisos: TextIO,
    entrada: TextIO,
    leer_contrasena: Callable[[str], str],
    manejador: Manejador,
) -> Salida:
    """Operaciones públicas de la recuperación: no hay sesión, así que no se pide contraseña. Si falta el
    usuario, se pregunta igual que en el resto de comandos, por la corriente de avisos."""
    if not args.usuario:
        avisos.write(PREGUNTA_USUARIO)
        avisos.flush()
        args.usuario = entrada.readline().strip()
    ctx = c.Contexto(
        kernel=kernel,
        token="",
        cancelacion=threading.Event(),
        leer_secreto=leer_contrasena,
        entrada=entrada,
        desde_entrada=bool(args.contrasena_desde_entrada),
    )
    return manejador(ctx, args)


def _con_sesion(
    kernel: Kernel,
    args: argparse.Namespace,
    avisos: TextIO,
    entrada: TextIO,
    leer_contrasena: Callable[[str], str],
    manejador: Manejador,
) -> Salida:
    usuario = args.usuario
    if not usuario:
        # La pregunta va a la corriente de avisos, no a la de resultados: así --json sigue siendo JSON.
        avisos.write(PREGUNTA_USUARIO)
        avisos.flush()
        usuario = entrada.readline().strip()
    pregunta = PREGUNTA_CONTRASENA_ACTUAL if args.cambio_contrasena else PREGUNTA_CONTRASENA
    if args.contrasena_desde_entrada:
        contrasena = entrada.readline().rstrip("\r\n")
    else:
        contrasena = leer_contrasena(pregunta).rstrip("\r\n")
    # La contraseña nueva se lee y se repite antes de entrar: si no coinciden, no hay ni inicio de
    # sesión ni intento contado.
    nueva = _leer_contrasena_nueva(args, entrada, leer_contrasena) if args.cambio_contrasena else ""
    token = kernel.security.login(usuario, contrasena)
    try:
        if args.critico:
            # La reautenticación reutiliza la contraseña ya leída: no se pide dos veces.
            kernel.security.reauthenticate(token, contrasena)
        ctx = Contexto(
            kernel=kernel,
            token=token,
            cancelacion=threading.Event(),
            contrasena_actual=contrasena if args.cambio_contrasena else "",
            contrasena_nueva=nueva,
            leer_secreto=leer_contrasena,
            entrada=entrada,
            desde_entrada=bool(args.contrasena_desde_entrada),
        )
        with _interrupcion(ctx.cancelacion, activa=args.ejecuta):
            return manejador(ctx, args)
    finally:
        # Cerrar la sesión es best-effort: no debe ocultar el error real de la operación.
        with contextlib.suppress(NatxajoError):
            kernel.security.logout(token)


def _leer_contrasena_nueva(
    args: argparse.Namespace,
    entrada: TextIO,
    leer_contrasena: Callable[[str], str],
) -> str:
    if args.contrasena_desde_entrada:
        nueva = entrada.readline().rstrip("\r\n")
        repetida = entrada.readline().rstrip("\r\n")
    else:
        nueva = leer_contrasena(PREGUNTA_CONTRASENA_NUEVA).rstrip("\r\n")
        repetida = leer_contrasena(PREGUNTA_CONTRASENA_REPETIDA).rstrip("\r\n")
    if nueva != repetida:
        raise ValidationError("las contraseñas nuevas no coinciden")
    return nueva


def _argumento_solicitud_recuperacion(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--solicitud",
        required=True,
        metavar="ID",
        help="identificador de la solicitud, tal como lo muestra «recuperacion pendientes»",
    )


def _argumentos_aprobar_recuperacion(parser: argparse.ArgumentParser) -> None:
    _argumento_solicitud_recuperacion(parser)
    parser.add_argument(
        "--minutos",
        type=int,
        default=15,
        metavar="N",
        help="caducidad del código, de 5 a 60 minutos (por defecto, 15)",
    )


def _argumentos_generar_clave(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--vigencia",
        type=int,
        default=365,
        metavar="N",
        help="días que sirve la clave, de 30 a 1825 (por defecto, 365)",
    )
    parser.add_argument(
        "--archivo",
        default=None,
        metavar="RUTA",
        help="guarda la clave en un archivo nuevo, fuera de la carpeta de la plataforma, en vez de mostrarla",
    )


def _argumento_leer_archivo(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--archivo",
        default=None,
        metavar="RUTA",
        help="lee la clave de este archivo en vez de pedirla",
    )


@contextlib.contextmanager
def _interrupcion(cancelacion: threading.Event, *, activa: bool) -> Iterator[None]:
    """Durante una ejecución de pruebas, Ctrl+C activa la cancelación en vez de interrumpir."""
    if not activa:
        yield
        return

    def manejar(_senal: int, _marco: FrameType | None) -> None:
        cancelacion.set()

    try:
        previo = signal.signal(signal.SIGINT, manejar)
    except ValueError:
        # Fuera del hilo principal no se pueden instalar señales: se mantiene el comportamiento normal.
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previo)


def _emitir(resultado: Salida, salida: TextIO, como_json: bool) -> None:
    if como_json:
        salida.write(json.dumps(resultado.datos, ensure_ascii=False, indent=2, default=str) + "\n")
    else:
        salida.write(resultado.texto + "\n")


def _fallo(
    args: argparse.Namespace,
    salida: TextIO,
    errores: TextIO,
    codigo: int,
    mensaje: str,
) -> int:
    if getattr(args, "json", False):
        salida.write(json.dumps({"error": mensaje, "codigo": codigo}, ensure_ascii=False) + "\n")
    else:
        errores.write(f"natxajo: {mensaje}\n")
    return codigo


class _Arbol:
    """Jerarquía grupo → subgrupo → acción construida con argparse, sin repetir código."""

    def __init__(self, raiz: argparse.ArgumentParser) -> None:
        self._niveles: dict[tuple[str, ...], Any] = {
            (): raiz.add_subparsers(dest="grupo", metavar="grupo")
        }

    def _nivel(self, prefijo: tuple[str, ...]) -> Any:
        if prefijo not in self._niveles:
            padre = self._nivel(prefijo[:-1])
            grupo = padre.add_parser(prefijo[-1], help=f"grupo {prefijo[-1]}")
            self._niveles[prefijo] = grupo.add_subparsers(
                dest=f"nivel_{len(prefijo)}", metavar="acción"
            )
        return self._niveles[prefijo]

    def hoja(
        self,
        ruta: tuple[str, ...],
        ayuda: str,
        manejador: Manejador,
        padres: list[argparse.ArgumentParser],
        *,
        critico: bool = False,
        ejecuta: bool = False,
        suite: bool = False,
        posicional: tuple[str, ...] = (),
        limite: bool = False,
        formato: bool = False,
        excepcion: bool = False,
        motivo: bool = False,
        url: bool = False,
        autorizacion: bool = False,
        revocacion: bool = False,
        metodo_verificacion: bool = False,
        desafio: bool = False,
        cambio_contrasena: bool = False,
        sin_sesion: bool = False,
        extra: Callable[[argparse.ArgumentParser], None] | None = None,
    ) -> None:
        parser = self._nivel(ruta[:-1]).add_parser(ruta[-1], help=ayuda, parents=padres)
        for nombre in posicional:
            parser.add_argument(nombre)
        if suite:
            parser.add_argument("--suite", required=True, help="nombre de la suite")
        if url:
            parser.add_argument(
                "--url",
                required=True,
                help=(
                    "página del objetivo, p. ej. http://127.0.0.1:8080/login "
                    "(sin consulta ni fragmento)"
                ),
            )
        if autorizacion:
            parser.add_argument(
                "--autorizacion",
                required=True,
                metavar="TEXTO",
                help="autorización del propietario del objetivo (10 a 300 caracteres)",
            )
        if limite:
            parser.add_argument("--limite", type=int, default=20, help="número de ejecuciones")
        if excepcion:
            parser.add_argument(
                "--excepcion-publica",
                default=None,
                metavar="MOTIVO",
                help="declara la autorización para direcciones públicas (10 a 300 caracteres)",
            )
        if excepcion or motivo:
            parser.add_argument(
                "--referencia",
                required=motivo,
                default=None,
                metavar="TEXTO",
                help="referencia de la autorización: ticket, contrato o expediente (3 a 120 caracteres)",
            )
            # Texto, no entero: la validación la hace declaracion_desde_campos, la misma que usan la GUI y
            # la terminal. Así un valor inválido da el mismo mensaje en las tres interfaces.
            parser.add_argument(
                "--dias",
                type=str,
                default=None,
                metavar="N",
                help="vigencia de la autorización en días (1 a 90; por defecto, la configuración)",
            )
            parser.add_argument(
                "--evidencia",
                default=None,
                metavar="SHA256",
                help="huella SHA-256 del documento de autorización, si existe",
            )
        if motivo:
            parser.add_argument(
                "--motivo",
                required=True,
                help="motivo de la autorización (10 a 300 caracteres)",
            )
        if revocacion:
            parser.add_argument(
                "--motivo",
                required=True,
                help="motivo de la revocación (10 a 300 caracteres)",
            )
        if metodo_verificacion:
            parser.add_argument(
                "--metodo",
                required=True,
                choices=("dns_txt", "http_token"),
                help=(
                    "dns_txt es un registro TXT en el DNS del nombre; http_token es el token servido "
                    "por HTTPS en /.well-known/natxajo-verificacion.txt"
                ),
            )
        if desafio:
            parser.add_argument(
                "--desafio",
                required=True,
                metavar="ID",
                help="identificador del desafío que devolvió «targets verificar iniciar»",
            )
            parser.add_argument(
                "--contacto-confirmado",
                action="store_true",
                help="confirma el contacto con el objetivo (obligatorio con http_token)",
            )
        if formato:
            parser.add_argument(
                "--format",
                dest="formato",
                required=True,
                choices=c.FORMATOS,
                help="formato del informe",
            )
        if extra is not None:
            extra(parser)
        # Una ejecución de pruebas es siempre crítica y además atiende a Ctrl+C con cancelación.
        parser.set_defaults(
            manejador=manejador,
            critico=critico or ejecuta,
            ejecuta=ejecuta,
            cambio_contrasena=cambio_contrasena,
            sin_sesion=sin_sesion,
        )
