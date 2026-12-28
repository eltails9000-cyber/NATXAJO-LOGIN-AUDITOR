"""Aplicación de la interfaz: rutas, sesiones web y traducción de errores a respuestas HTTP.

Una sesión web vive en memoria del proceso y se asocia al navegador con una cookie HttpOnly. Guarda
la ficha de la sesión de la plataforma y una ficha CSRF propia. La ficha de la plataforma nunca
llega al navegador. Al entrar y al salir la cookie y la ficha CSRF se renuevan (evita la fijación
de sesión).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol
from urllib.parse import parse_qs

from natxajo_auditor import (
    ADVERTENCIA_PRERELEASE,
    ESTADO_PRERELEASE,
    IDENTIFICACION_PRERELEASE,
    PRE_RELEASE,
    __version__,
)
from natxajo_auditor.core.actividad import (
    CABECERA_ACTIVIDAD,
    VALOR_AUTOMATICA,
    actividad_automatica,
)
from natxajo_auditor.core.contracts import (
    ACCOUNT_READ_PERMISSION,
    DIAGNOSTIC_PERMISSION,
    EVENT_READ_PERMISSION,
    HTTP_READ_PERMISSION,
    MODULE_READ_PERMISSION,
    PLATFORM_COMPANY,
    PLUGIN_READ_PERMISSION,
    REPORT_READ_PERMISSION,
    SCOPE_DENIED,
    SESSION_READ_PERMISSION,
    DeclaracionAutorizacion,
    declaracion_desde_campos,
)
from natxajo_auditor.core.exceptions import (
    AuthorizationError,
    NatxajoError,
    SessionError,
    ValidationError,
)
from natxajo_auditor.core.limites import (
    AMBITO_ANONIMO,
    AMBITO_INICIO,
    AMBITO_PETICIONES,
    AMBITO_RECUPERACION,
    AMBITO_SONDEOS,
    LIMITE_ANONIMO_TOTAL,
    LIMITE_INICIO_TOTAL,
    LIMITE_INICIO_USUARIO,
    LIMITE_RECUPERACION_TOTAL,
    LIMITE_RECUPERACION_USUARIO,
    LIMITE_SONDEO_TOTAL,
    LIMITE_SONDEO_USUARIO,
    LIMITE_TOTAL,
    LIMITE_USUARIO,
    MENSAJE_FRECUENCIA,
    LimitadorSolicitudes,
    normalizar_usuario,
)
from natxajo_auditor.core.utilities import Clock, utc_now
from natxajo_auditor.interfaces.gui.actions import Actions
from natxajo_auditor.interfaces.gui.http_security import (
    CSRF_HEADER,
    MAX_TARGET_CHARS,
    SESSION_COOKIE,
    STATIC_TYPES,
    GuiError,
    Request,
    Response,
    check_fetch_site,
    check_host,
    check_origin,
    error_response,
    flag_field,
    int_field,
    json_response,
    new_secret,
    object_field,
    parse_json_body,
    read_cookie,
    reject_unknown,
    same_secret,
    secret_field,
    session_cookie,
    text_field,
)
from natxajo_auditor.interfaces.gui.preferences import (
    DENSITIES,
    FILE_NAME,
    MOTION,
    PAGE_SIZES,
    REFRESH_SECONDS,
    START_PAGES,
    THEMES,
    Preferences,
)
from natxajo_auditor.interfaces.gui.preferences import (
    from_mapping as preferences_from_mapping,
)
from natxajo_auditor.interfaces.gui.preferences import (
    load as load_preferences,
)
from natxajo_auditor.interfaces.gui.preferences import (
    save as save_preferences,
)
from natxajo_auditor.interfaces.gui.readmodels import ReadModels
from natxajo_auditor.interfaces.gui.trabajos import GestorTrabajos
from natxajo_auditor.kernel.kernel import Kernel

LOG = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent / "static"
# Sesiones autenticadas de la interfaz a la vez. Al llegar al límite se rechazan nuevos inicios.
WEB_SESSION_LIMIT = 64
# Visitantes sin acceso a la vez. Su pool es aparte y nunca desplaza una sesión autenticada.
ANONYMOUS_SESSION_LIMIT = 256
# Todo fallo de acceso responde igual: usuario inexistente, contraseña errónea, cuenta bloqueada o
# deshabilitada, y también el límite de sesiones de la cuenta.
CREDENTIALS_MESSAGE = "Usuario o contraseña incorrectos."
# Cambio de la contraseña propia: no distingue entre contraseña actual errónea, cuenta bloqueada o
# deshabilitada, igual que el inicio de sesión.
PASSWORD_CHANGE_REFUSED = "No se pudo cambiar la contraseña. Revise la contraseña actual."
CAMPOS_CONTRASENA_PROPIA: Final = frozenset(
    {"contrasena_actual", "contrasena_nueva", "contrasena_repetida", "confirmado"}
)
# Recuperación de contraseña. La solicitud responde igual exista la cuenta o no: el mensaje es fijo.
MENSAJE_SOLICITUD_RECUPERACION: Final = (
    "Si la cuenta puede recuperarse, se ha registrado una solicitud. Un administrador de NATXAJO la "
    "revisará y le facilitará un código de un solo uso por un canal seguro."
)
MENSAJE_CODIGO_NO_VALIDO: Final = (
    "El código no es válido o ha caducado. Si lo necesita, vuelva a solicitar la recuperación."
)
MENSAJE_CONTRASENA_RECUPERADA: Final = (
    "La contraseña se ha cambiado. Inicie sesión con la nueva contraseña."
)
RUTAS_RECUPERACION: Final = frozenset(
    {"/api/sesion/recuperacion/solicitar", "/api/sesion/recuperacion/completar"}
)
CAMPOS_SOLICITAR_RECUPERACION: Final = frozenset({"usuario"})
CAMPOS_COMPLETAR_RECUPERACION: Final = frozenset({"usuario", "codigo", "nueva"})
CAMPOS_APROBAR_RECUPERACION: Final = frozenset({"solicitud", "minutos", "confirmado"})
CAMPOS_RECHAZAR_RECUPERACION: Final = frozenset({"solicitud", "confirmado"})
REPORT_FORMATS = ("json", "csv", "html", "txt")
DEFAULT_EVENT_LIMIT = 200
MAX_HOURS = 720
PLATFORM_ONLY = "solo_plataforma"
# Sondeos automáticos de solo lectura: quedan fuera de la cuota individual (AUT-016), pero cuentan
# en el total del proceso. Deben seguir siendo consultas de solo lectura.
SONDEOS: Final = frozenset({("GET", "/api/pruebas/trabajo"), ("GET", "/api/pruebas/ejecucion")})


def _identidad_prerelease() -> dict[str, object]:
    """Identificación de la pre-release para la cabecera, el acceso y las pantallas de versión."""
    return {
        "activa": PRE_RELEASE,
        "identificacion": IDENTIFICACION_PRERELEASE,
        "estado": ESTADO_PRERELEASE,
        "aviso": ADVERTENCIA_PRERELEASE,
    }


# Campos admitidos en las acciones de pruebas. Cualquier otro se rechaza (ver reject_unknown).
_CAMPOS_OBJETIVO: Final = frozenset(
    {"origen", "autorizacion", "referencia", "motivo", "dias", "evidencia", "confirmado"}
)
_CAMPOS_DECLARACION: Final = frozenset(
    {"origen", "referencia", "motivo", "dias", "evidencia", "confirmado"}
)
_CAMPOS_REVOCACION: Final = frozenset({"origen", "motivo", "confirmado"})
_CAMPOS_VERIFICACION_INICIO: Final = frozenset({"origen", "metodo", "confirmado"})
_CAMPOS_VERIFICACION_COMPLETAR: Final = frozenset(
    {"origen", "desafio", "contacto_confirmado", "confirmado"}
)
_CAMPOS_DESCUBRIMIENTO: Final = frozenset({"url", "confirmado"})
_CAMPOS_EJECUCION: Final = frozenset(
    {"tipo", "nombre", "objetivo", "formulario", "cuentas", "confirmado"}
)
# página -> (permiso de lectura o None, solo plataforma)
PAGE_RULES: dict[str, tuple[str | None, bool]] = {
    "panel": (None, False),
    "auditoria": (EVENT_READ_PERMISSION, False),
    "usuarios": (ACCOUNT_READ_PERMISSION, False),
    "sesiones": (SESSION_READ_PERMISSION, False),
    "plugins": (PLUGIN_READ_PERMISSION, True),
    "modulos": (MODULE_READ_PERMISSION, True),
    "reportes": (REPORT_READ_PERMISSION, False),
    "eventos": (EVENT_READ_PERMISSION, False),
    "seguridad": (EVENT_READ_PERMISSION, False),
    "mantenimiento": (DIAGNOSTIC_PERMISSION, True),
    "pruebas": (HTTP_READ_PERMISSION, True),
    "configuracion": (None, False),
}


@dataclass
class WebSession:
    sid: str
    csrf: str
    token: str | None = None


@dataclass
class Context:
    request: Request
    params: dict[str, object]
    web: WebSession

    def token(self) -> str:
        if self.web.token is None:
            raise GuiError(401, "no_autenticado", "Inicie sesión para continuar")
        return self.web.token


def _solo_campos(params: Mapping[str, object], permitidos: frozenset[str], valor: str) -> str:
    """Comprueba que la consulta solo trae los campos previstos y devuelve el valor ya leído."""
    reject_unknown(params, permitidos)
    return valor


@dataclass(frozen=True)
class Route:
    handler: Callable[[Context], Response | dict[str, object]]
    auth: bool = True


class GuiApp:
    def __init__(
        self,
        kernel: Kernel,
        port: int,
        navegador: Callable[[str], bool] | None = None,
        *,
        reloj: Clock = utc_now,
    ) -> None:
        self._kernel = kernel
        self._port = port
        self._limitador = LimitadorSolicitudes(reloj)
        self._reads = ReadModels(kernel)
        self._actions = Actions(kernel, navegador)
        self._trabajos = GestorTrabajos(kernel.context.project_root)
        self._sessions: dict[str, WebSession] = {}
        # El servidor atiende cada petición en su propio hilo: el diccionario de sesiones se lee y se
        # modifica siempre bajo este cerrojo (las comprobaciones y las iteraciones no son atómicas).
        self._sesiones_cerrojo = threading.RLock()
        self._reservas_inicio = 0
        self._routes: dict[tuple[str, str], Route] = {
            ("GET", "/api/sesion"): Route(self._session_state, auth=False),
            ("POST", "/api/sesion/entrar"): Route(self._login, auth=False),
            ("POST", "/api/sesion/salir"): Route(self._logout, auth=False),
            ("POST", "/api/sesion/reautenticar"): Route(self._reauthenticate),
            ("POST", "/api/sesion/contrasena"): Route(self._change_own_password),
            ("POST", "/api/sesion/recuperacion/solicitar"): Route(
                self._recovery_request, auth=False
            ),
            ("POST", "/api/sesion/recuperacion/completar"): Route(
                self._recovery_complete, auth=False
            ),
            ("GET", "/api/panel"): Route(lambda c: self._reads.dashboard(c.token())),
            ("GET", "/api/auditoria/eventos"): Route(self._events),
            ("GET", "/api/auditoria/evaluaciones"): Route(
                lambda c: self._reads.evaluations(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/auditoria/evaluacion"): Route(self._evaluation),
            ("GET", "/api/usuarios"): Route(
                lambda c: self._reads.accounts(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/usuarios/detalle"): Route(
                lambda c: self._reads.account_detail(
                    c.token(), text_field(c.params, "usuario", maximum=40)
                )
            ),
            ("GET", "/api/recuperaciones"): Route(self._recovery_list),
            ("GET", "/api/sesiones"): Route(
                lambda c: self._reads.sessions(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/plugins"): Route(lambda c: self._reads.plugins(c.token())),
            ("GET", "/api/modulos"): Route(lambda c: self._reads.modules(c.token())),
            ("GET", "/api/informes"): Route(
                lambda c: self._reads.reports(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/eventos/catalogo"): Route(
                lambda c: self._reads.catalog(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/seguridad"): Route(
                lambda c: self._reads.security_overview(c.token(), _optional(c.params, "empresa"))
            ),
            ("GET", "/api/mantenimiento"): Route(lambda c: self._reads.maintenance(c.token())),
            ("GET", "/api/mantenimiento/limpieza"): Route(
                lambda c: self._reads.cleanup_plan(c.token(), _hours(c.params))
            ),
            ("GET", "/api/mantenimiento/diagnostico"): Route(self._diagnostic_download),
            ("GET", "/api/empresas"): Route(lambda c: self._reads.companies(c.token())),
            ("GET", "/api/configuracion"): Route(self._configuration),
            ("POST", "/api/preferencias"): Route(self._save_preferences),
            ("POST", "/api/acciones/plugins/cuarentena"): Route(self._quarantine),
            ("POST", "/api/acciones/plugins/liberar"): Route(self._release),
            ("POST", "/api/acciones/plugins/actualizar"): Route(self._update),
            ("POST", "/api/acciones/plugins/revertir"): Route(self._rollback),
            ("POST", "/api/acciones/modulos/habilitar"): Route(self._enable_module),
            ("POST", "/api/acciones/modulos/deshabilitar"): Route(self._disable_module),
            ("POST", "/api/acciones/informes/exportar"): Route(self._export_report),
            ("POST", "/api/acciones/informes/verificar"): Route(self._verify_reports),
            ("POST", "/api/acciones/mantenimiento/limpiar"): Route(self._apply_cleanup),
            ("POST", "/api/acciones/recuperaciones/aprobar"): Route(self._recovery_approve),
            ("POST", "/api/acciones/recuperaciones/rechazar"): Route(self._recovery_reject),
            ("GET", "/api/pruebas"): Route(lambda c: self._reads.pruebas(c.token())),
            ("GET", "/api/pruebas/autorizacion"): Route(
                lambda c: self._reads.pruebas_autorizacion(
                    c.token(),
                    _solo_campos(
                        c.params, frozenset({"origen"}), text_field(c.params, "origen", maximum=600)
                    ),
                )
            ),
            ("GET", "/api/pruebas/ejecucion"): Route(
                lambda c: self._reads.pruebas_ejecucion(
                    c.token(),
                    _solo_campos(
                        c.params, frozenset({"run"}), text_field(c.params, "run", maximum=64)
                    ),
                )
            ),
            ("GET", "/api/pruebas/validacion"): Route(
                lambda c: self._reads.pruebas_validacion(
                    c.token(),
                    _solo_campos(
                        c.params,
                        frozenset({"formulario"}),
                        text_field(c.params, "formulario", maximum=40),
                    ),
                )
            ),
            ("GET", "/api/pruebas/formulario"): Route(
                lambda c: self._reads.pruebas_formulario(
                    c.token(),
                    _solo_campos(
                        c.params, frozenset({"id"}), text_field(c.params, "id", maximum=40)
                    ),
                )
            ),
            ("GET", "/api/pruebas/trabajo"): Route(self._job_state),
            ("GET", "/api/pruebas/trabajos/activos"): Route(self._jobs_active),
            ("POST", "/api/pruebas/trabajo/cancelar"): Route(self._job_cancel),
            ("POST", "/api/pruebas/trabajo/decidir"): Route(self._job_decide),
            ("POST", "/api/acciones/pruebas/interactiva/iniciar"): Route(self._interactive_start),
            ("POST", "/api/acciones/pruebas/objetivo"): Route(self._target_register),
            ("POST", "/api/acciones/pruebas/objetivo/declarar"): Route(self._target_declare),
            ("POST", "/api/acciones/pruebas/objetivo/revocar"): Route(self._target_revoke),
            ("POST", "/api/acciones/pruebas/objetivo/verificacion/iniciar"): Route(
                self._target_verify_start
            ),
            ("POST", "/api/acciones/pruebas/objetivo/verificacion/completar"): Route(
                self._target_verify_complete
            ),
            ("POST", "/api/acciones/pruebas/ejecutar"): Route(self._run_start),
            ("POST", "/api/acciones/pruebas/exportar"): Route(self._export_test_report),
            ("POST", "/api/acciones/pruebas/verificar"): Route(self._verify_test_reports),
            ("POST", "/api/acciones/pruebas/recuperar"): Route(self._recover_test_runs),
            ("POST", "/api/acciones/pruebas/formulario/previsualizar"): Route(self._form_preview),
            ("POST", "/api/acciones/pruebas/formulario/guardar"): Route(self._form_save),
            ("POST", "/api/acciones/pruebas/formulario/descubrir"): Route(self._form_discover),
        }

    def handle(self, request: Request) -> Response:
        try:
            return self._dispatch(request)
        except GuiError as exc:
            return error_response(exc.status, exc.code, exc.message)
        except SessionError as exc:
            return error_response(401, "sesion", str(exc))
        except AuthorizationError as exc:
            return error_response(403, _denial_code(str(exc)), str(exc))
        except NatxajoError as exc:
            return error_response(422, "validacion", str(exc))
        except Exception:
            LOG.exception("Error interno al atender %s", request.method)
            return error_response(
                500, "interno", "Error interno. Revise la consola donde se ejecuta la interfaz."
            )

    def _dispatch(self, request: Request) -> Response:
        if not check_host(request, self._port):
            return error_response(403, "host", "Host no permitido")
        if len(request.target) > MAX_TARGET_CHARS:
            return error_response(414, "destino", "La ruta es demasiado larga")
        path, _, query = request.target.partition("?")
        if request.method == "GET" and path in ("/", "/index.html"):
            return _static("index.html")
        if request.method == "GET" and path.startswith("/static/"):
            name = path.removeprefix("/static/")
            if name not in STATIC_TYPES:
                return error_response(404, "no_encontrada", "Archivo no encontrado")
            return _static(name)
        route = self._routes.get((request.method, path))
        if route is None:
            if request.method not in ("GET", "POST"):
                return error_response(405, "metodo", "Método no permitido")
            return error_response(404, "no_encontrada", "Ruta no encontrada")
        if not check_fetch_site(request):
            return error_response(403, "origen", "Petición de otro sitio rechazada")
        if request.method == "POST" and not check_origin(request, self._port):
            return error_response(403, "origen", "Origen no permitido")
        web = self._web_session(request)
        ctx = Context(request=request, params=_params(request, query), web=web)
        if request.method == "POST" and not same_secret(web.csrf, request.headers.get(CSRF_HEADER)):
            return error_response(403, "csrf", "Ficha de seguridad no válida. Recargue la página.")
        rechazo = self._frecuencia(request, path, web, ctx)
        if rechazo is not None:
            return rechazo
        if route.auth and web.token is None:
            return error_response(401, "no_autenticado", "Inicie sesión para continuar")
        # Lista blanca de campos de la ruta: un campo no previsto se rechaza, no se ignora en silencio.
        reject_unknown(ctx.params, CAMPOS_POR_RUTA.get((request.method, path), frozenset()))
        try:
            # Un refresco automático valida la sesión sin renovar su actividad, y lo mismo los
            # sondeos de pruebas (decisión aprobada). La decisión la toma el servidor.
            pasiva = _pasiva(request) or (request.method, path) in SONDEOS
            with actividad_automatica() if pasiva else nullcontext():
                result = route.handler(ctx)
        except SessionError:
            web.token = None
            return error_response(401, "sesion", "La sesión ha caducado. Inicie sesión de nuevo.")
        response = result if isinstance(result, Response) else json_response(200, result)
        return self._with_cookie(response, ctx)

    def _frecuencia(
        self, request: Request, path: str, web: WebSession, ctx: Context
    ) -> Response | None:
        """Aplica los límites de frecuencia (AUT-016 y AUT-017). Devuelve 429, o None si admite.

        Cuatro ámbitos independientes, cada uno con su propio total:
        - Inicio de sesión: por nombre de usuario y en total.
        - Anónimo: peticiones sin sesión válida, solo en total.
        - Autenticado: peticiones de la API por usuario y en total.
        - Sondeos (SONDEOS): consultas de progreso por usuario y en total. No consumen los otros.
        """
        if request.method == "POST" and path in RUTAS_RECUPERACION:
            usuario = ctx.params.get("usuario")
            nombre = (
                normalizar_usuario(usuario)
                if isinstance(usuario, str) and usuario.strip()
                else None
            )
            rechazo = self._limitador.admitir(
                AMBITO_RECUPERACION,
                nombre,
                por_usuario=LIMITE_RECUPERACION_USUARIO,
                total=LIMITE_RECUPERACION_TOTAL,
            )
        elif request.method == "POST" and path == "/api/sesion/entrar":
            usuario = ctx.params.get("usuario")
            nombre = (
                normalizar_usuario(usuario)
                if isinstance(usuario, str) and usuario.strip()
                else None
            )
            rechazo = self._limitador.admitir(
                AMBITO_INICIO,
                nombre,
                por_usuario=LIMITE_INICIO_USUARIO,
                total=LIMITE_INICIO_TOTAL,
            )
        else:
            nombre = None
            if web.token is not None:
                nombre = self._kernel.security.sessions.usuario_de(web.token)
            if nombre is None:
                # Sin sesión válida no hay identidad que contar: solo el total anónimo.
                rechazo = self._limitador.admitir(
                    AMBITO_ANONIMO,
                    None,
                    por_usuario=None,
                    total=LIMITE_ANONIMO_TOTAL,
                )
            elif (request.method, path) in SONDEOS:
                rechazo = self._limitador.admitir(
                    AMBITO_SONDEOS,
                    nombre,
                    por_usuario=LIMITE_SONDEO_USUARIO,
                    total=LIMITE_SONDEO_TOTAL,
                )
            else:
                rechazo = self._limitador.admitir(
                    AMBITO_PETICIONES,
                    nombre,
                    por_usuario=LIMITE_USUARIO,
                    total=LIMITE_TOTAL,
                )
        if rechazo is None:
            return None
        # Solo se audita el primer rechazo de cada ventana, por usuario o global. Por usuario, solo
        # para cuentas existentes, así no se llena la auditoría de nombres inventados. El global
        # se registra con username nulo: no identifica a nadie.
        if rechazo.primero_en_ventana and (
            rechazo.usuario is None or self._cuenta_existe(rechazo.usuario)
        ):
            self._kernel.audit.record(
                "security.rate_limited",
                {"scope": rechazo.ambito, "username": rechazo.usuario},
            )
        return json_response(
            429,
            {"error": {"codigo": "frecuencia", "mensaje": MENSAJE_FRECUENCIA}},
            (("Retry-After", str(rechazo.retry_after)),),
        )

    def _cuenta_existe(self, usuario: str) -> bool:
        try:
            self._kernel.security.accounts.company_of(usuario)
        except NatxajoError:
            return False
        return True

    # --- sesiones web -----------------------------------------------------------------------

    # Hay dos grupos de sesiones web con límites separados:
    # - Visitantes (sin ficha de la plataforma): solo llevan la ficha CSRF del formulario. Su pool
    #   tiene un límite; al llenarse se descarta el visitante más antiguo. Nunca se toca una sesión
    #   autenticada, y descartar un visitante no cierra ninguna sesión de la plataforma.
    # - Sesiones autenticadas: llevan la ficha de la plataforma. No se descarta ninguna: al llegar
    #   al límite se rechazan los inicios nuevos, sin verificar la contraseña.

    def _web_session(self, request: Request) -> WebSession:
        sid = read_cookie(request, SESSION_COOKIE)
        with self._sesiones_cerrojo:
            if sid is not None and sid in self._sessions:
                return self._sessions[sid]
        return self._new_visitor()

    def _new_visitor(self) -> WebSession:
        with self._sesiones_cerrojo:
            visitors = [sid for sid, web in self._sessions.items() if web.token is None]
            for sid in visitors[: max(0, len(visitors) - ANONYMOUS_SESSION_LIMIT + 1)]:
                del self._sessions[sid]
            return self._store(WebSession(sid=new_secret(), csrf=new_secret()))

    def _store(self, web: WebSession) -> WebSession:
        with self._sesiones_cerrojo:
            self._sessions[web.sid] = web
            return web

    def _admit(self, current: WebSession) -> None:
        """Hay sitio para una sesión autenticada más, sin contar la de `current`.

        Se comprueba antes de verificar la contraseña: la respuesta es la misma tenga o no razón
        la contraseña. Antes se borran las fichas que ya no son vigentes, para liberar su sitio.
        """
        sessions = self._kernel.security.sessions
        with self._sesiones_cerrojo:
            for web in self._sessions.values():
                if web.token is not None and not sessions.is_live(web.token):
                    web.token = None
            busy = sum(
                1 for web in self._sessions.values() if web.token is not None and web is not current
            )
            # Las peticiones de inicio en curso también ocupan plaza: sin esto, varios inicios
            # simultáneos verían la misma plaza libre y superarían el límite.
            if busy + self._reservas_inicio >= WEB_SESSION_LIMIT:
                raise GuiError(
                    503,
                    "capacidad",
                    "La interfaz tiene demasiadas sesiones abiertas. Inténtelo de nuevo más tarde.",
                )
            self._reservas_inicio += 1

    def _soltar_plaza(self) -> None:
        """Libera la plaza reservada por `_admit`. Debe llamarse siempre tras un `_admit` admitido."""
        with self._sesiones_cerrojo:
            self._reservas_inicio -= 1

    def _forget(self, web: WebSession) -> None:
        with self._sesiones_cerrojo:
            self._sessions.pop(web.sid, None)

    def _with_cookie(self, response: Response, ctx: Context) -> Response:
        if read_cookie(ctx.request, SESSION_COOKIE) == ctx.web.sid:
            return response
        return Response(
            response.status,
            response.body,
            response.content_type,
            response.headers + (session_cookie(ctx.web.sid),),
        )

    # --- sesión y acceso ----------------------------------------------------------------------

    def _session_state(self, ctx: Context) -> dict[str, object]:
        security = self._kernel.security
        pending = security.installer.is_pending()
        web = ctx.web
        if web.token is None:
            return self._anonymous(web, pending)
        try:
            session = security.sessions.validate(web.token)
        except SessionError:
            web.token = None
            return self._anonymous(web, pending)
        company = security.accounts.company_of(session.username)
        platform = company == PLATFORM_COMPANY
        return {
            "autenticado": True,
            "csrf": web.csrf,
            "usuario": session.username,
            "empresa": company,
            "plataforma": platform,
            "reautenticada": security.sessions.recently_reauthenticated(session),
            "instalacion_pendiente": pending,
            "version": __version__,
            "pre_release": _identidad_prerelease(),
            "paginas": self._page_access(session.username, platform),
            **self._preferences_payload(),
        }

    def _anonymous(self, web: WebSession, pending: bool) -> dict[str, object]:
        return {
            "autenticado": False,
            "csrf": web.csrf,
            "instalacion_pendiente": pending,
            "version": __version__,
            "pre_release": _identidad_prerelease(),
            **self._preferences_payload(),
        }

    def _page_access(self, username: str, platform: bool) -> dict[str, str]:
        authorizer = self._kernel.security.authorizer
        access: dict[str, str] = {}
        for page, (permission, platform_only) in PAGE_RULES.items():
            if platform_only and not platform:
                access[page] = PLATFORM_ONLY
            elif permission is not None and not authorizer.is_allowed(username, permission):
                access[page] = "sin_permiso"
            else:
                access[page] = "ok"
        return access

    def _login(self, ctx: Context) -> dict[str, object]:
        usuario = text_field(ctx.params, "usuario", maximum=40)
        contrasena = secret_field(ctx.params, "contrasena")
        security = self._kernel.security
        if security.installer.is_pending():
            raise GuiError(
                409,
                "instalacion_pendiente",
                "La instalación inicial no está completa. Complétela en la terminal.",
            )
        previous = ctx.web
        self._admit(previous)
        try:
            try:
                token = security.login(usuario, contrasena)
            except AuthorizationError as exc:
                # Mensaje único para todo fallo de acceso. Incluye SessionLimitError (límite de
                # sesiones de la cuenta, subclase de AuthorizationError): otra respuesta revelaría
                # que la contraseña era correcta. El motivo queda en la auditoría.
                raise GuiError(401, "credenciales", CREDENTIALS_MESSAGE) from exc
            if previous.token is not None:
                security.logout(previous.token)
            self._forget(previous)
            ctx.web = self._store(WebSession(sid=new_secret(), csrf=new_secret(), token=token))
        finally:
            self._soltar_plaza()
        return self._session_state(ctx)

    def _logout(self, ctx: Context) -> dict[str, object]:
        if ctx.web.token is not None:
            self._kernel.security.logout(ctx.web.token)
        self._forget(ctx.web)
        ctx.web = self._new_visitor()
        return self._anonymous(ctx.web, self._kernel.security.installer.is_pending())

    def _reauthenticate(self, ctx: Context) -> dict[str, object]:
        password = secret_field(ctx.params, "contrasena")
        try:
            self._kernel.security.reauthenticate(ctx.token(), password)
        except SessionError:
            raise
        except AuthorizationError as exc:
            raise GuiError(401, "credenciales", CREDENTIALS_MESSAGE) from exc
        return {"reautenticada": True}

    def _change_own_password(self, ctx: Context) -> dict[str, object]:
        """Cambia la contraseña de la cuenta de la sesión. Cierra la sesión web: el servicio ya ha cerrado
        todas las sesiones de la cuenta, así que el visitante vuelve al acceso."""
        reject_unknown(ctx.params, CAMPOS_CONTRASENA_PROPIA)
        actual = secret_field(ctx.params, "contrasena_actual")
        nueva = secret_field(ctx.params, "contrasena_nueva")
        repetida = secret_field(ctx.params, "contrasena_repetida")
        if nueva != repetida:
            raise GuiError(422, "validacion", "las contraseñas nuevas no coinciden")
        try:
            self._kernel.security.change_own_password(
                ctx.token(),
                actual,
                nueva,
                confirmed=flag_field(ctx.params, "confirmado"),
            )
        except SessionError:
            raise
        except AuthorizationError as exc:
            # Sin confirmación, el mensaje lo traduce handle() (confirmacion_requerida). Lo demás es la
            # contraseña actual: mismo texto genérico que el acceso.
            if str(exc).startswith("operación crítica"):
                raise
            raise GuiError(401, "credenciales", PASSWORD_CHANGE_REFUSED) from exc
        self._forget(ctx.web)
        ctx.web = self._new_visitor()
        return {**self._anonymous(ctx.web, pending=False), "contrasena_cambiada": True}

    # --- preferencias y configuración ---------------------------------------------------------

    def _preferences_path(self) -> Path:
        return self._kernel.context.config_dir / FILE_NAME

    def _preferences_payload(self) -> dict[str, object]:
        loaded = load_preferences(self._preferences_path())
        return {
            "preferencias": loaded.preferences.as_dict(),
            "aviso_preferencias": loaded.warning,
        }

    def _configuration(self, ctx: Context) -> dict[str, object]:
        return {
            **self._reads.system_info(ctx.token()),
            **self._preferences_payload(),
            "opciones": {
                "temas": list(THEMES),
                "densidades": list(DENSITIES),
                "movimientos": list(MOTION),
                "paginas": list(START_PAGES),
                "actualizaciones": list(REFRESH_SECONDS),
                "filas": list(PAGE_SIZES),
            },
        }

    def _save_preferences(self, ctx: Context) -> dict[str, object]:
        current = load_preferences(self._preferences_path()).preferences
        merged: dict[str, object] = {**current.as_dict(), **ctx.params}
        updated = preferences_from_mapping(merged)
        try:
            save_preferences(self._preferences_path(), updated)
        except OSError as exc:
            raise GuiError(
                500, "almacenamiento", "No se pudieron guardar las preferencias"
            ) from exc
        return {"preferencias": updated.as_dict(), "aviso_preferencias": None}

    # --- lecturas con parámetros --------------------------------------------------------------

    def _events(self, ctx: Context) -> dict[str, object]:
        params = ctx.params
        return self._reads.events(
            ctx.token(),
            category=_choice(params, "categoria", ("", "operativo", "seguridad")) or None,
            severity=_choice(params, "gravedad", ("", "alta", "media", "baja")) or None,
            event_type=_optional(params, "tipo"),
            company=_optional(params, "empresa"),
            limit=_bounded(params, "limite", 1, 500, DEFAULT_EVENT_LIMIT),
        )

    def _evaluation(self, ctx: Context) -> dict[str, object]:
        return self._reads.evaluation(
            ctx.token(),
            _optional(ctx.params, "empresa"),
            text_field(ctx.params, "id", maximum=64),
        )

    def _diagnostic_download(self, ctx: Context) -> Response:
        report = self._reads.diagnostic_export(ctx.token())
        return json_response(
            200,
            report,
            (("Content-Disposition", 'attachment; filename="diagnostico-natxajo.json"'),),
        )

    # --- acciones -------------------------------------------------------------------------------

    def _quarantine(self, ctx: Context) -> dict[str, object]:
        return self._actions.quarantine_plugin(
            ctx.token(),
            text_field(ctx.params, "plugin_id", maximum=100),
            text_field(ctx.params, "motivo", maximum=200),
        )

    def _release(self, ctx: Context) -> dict[str, object]:
        return self._actions.release_plugin(
            ctx.token(),
            text_field(ctx.params, "plugin_id", maximum=100),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _update(self, ctx: Context) -> dict[str, object]:
        return self._actions.update_plugin(
            ctx.token(),
            Path(text_field(ctx.params, "carpeta", maximum=500)),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _rollback(self, ctx: Context) -> dict[str, object]:
        return self._actions.rollback_plugin(
            ctx.token(),
            text_field(ctx.params, "plugin_id", maximum=100),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _recovery_request(self, ctx: Context) -> dict[str, object]:
        """Solicitud pública. Responde igual exista la cuenta o no, y no admite nada más que el nombre."""
        reject_unknown(ctx.params, CAMPOS_SOLICITAR_RECUPERACION)
        self._kernel.security.request_recovery(text_field(ctx.params, "usuario", maximum=40))
        return {"mensaje": MENSAJE_SOLICITUD_RECUPERACION}

    def _recovery_complete(self, ctx: Context) -> dict[str, object]:
        """Cambia la contraseña con el código. Todo fallo del código llega como 422 con un texto fijo."""
        reject_unknown(ctx.params, CAMPOS_COMPLETAR_RECUPERACION)
        usuario = text_field(ctx.params, "usuario", maximum=40)
        codigo = text_field(ctx.params, "codigo", maximum=64)
        nueva = secret_field(ctx.params, "nueva")
        try:
            self._kernel.security.complete_recovery(usuario, codigo, nueva)
        except AuthorizationError as exc:
            # Mismo texto para código erróneo, caducado, usado, bloqueado o cuenta no válida.
            raise GuiError(422, "recuperacion", MENSAJE_CODIGO_NO_VALIDO) from exc
        return {"mensaje": MENSAJE_CONTRASENA_RECUPERADA}

    def _recovery_list(self, ctx: Context) -> dict[str, object]:
        viewer = self._reads.viewer(ctx.token())
        scope = self._reads.scope(viewer, _optional(ctx.params, "empresa"))
        rows = self._kernel.security.list_recoveries(ctx.token(), company_id=scope)
        return {
            "solicitudes": [_recovery_view(row) for row in rows],
            "empresa": scope,
            # Solo un aviso. La clave se genera y se usa desde la terminal o la CLI, nunca por la web.
            "aviso_propio": self._kernel.security.recovery_key_notice(ctx.token()),
        }

    def _recovery_approve(self, ctx: Context) -> Response:
        """Devuelve el código una sola vez. Sin caché: la respuesta contiene el secreto."""
        reject_unknown(ctx.params, CAMPOS_APROBAR_RECUPERACION)
        payload = self._actions.approve_recovery(
            ctx.token(),
            text_field(ctx.params, "solicitud", maximum=36),
            _minutos(ctx.params),
            confirmed=flag_field(ctx.params, "confirmado"),
        )
        return json_response(200, payload, (("Cache-Control", "no-store"),))

    def _recovery_reject(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, CAMPOS_RECHAZAR_RECUPERACION)
        return self._actions.reject_recovery(
            ctx.token(),
            text_field(ctx.params, "solicitud", maximum=36),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _enable_module(self, ctx: Context) -> dict[str, object]:
        return self._actions.enable_module(
            ctx.token(),
            text_field(ctx.params, "modulo_id", maximum=100),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _disable_module(self, ctx: Context) -> dict[str, object]:
        return self._actions.disable_module(
            ctx.token(),
            text_field(ctx.params, "modulo_id", maximum=100),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _export_report(self, ctx: Context) -> dict[str, object]:
        company = self._required_company(ctx)
        fmt = _choice(ctx.params, "formato", REPORT_FORMATS)
        return self._actions.export_report(
            ctx.token(), company, text_field(ctx.params, "evaluacion", maximum=64), fmt
        )

    def _verify_reports(self, ctx: Context) -> dict[str, object]:
        return self._actions.verify_reports(ctx.token(), self._required_company(ctx))

    def _apply_cleanup(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, frozenset({"horas", "confirmado"}))
        return self._actions.apply_cleanup(
            ctx.token(), _hours(ctx.params), confirmed=flag_field(ctx.params, "confirmado")
        )

    def _job_state(self, ctx: Context) -> dict[str, object]:
        usuario = self._reads.viewer(ctx.token()).username
        completo = ctx.params.get("completo") == "1"
        estado = self._trabajos.estado(
            text_field(ctx.params, "id", maximum=64), usuario, completo=completo
        )
        if estado is None:
            raise GuiError(404, "no_encontrado", "No hay ninguna ejecución con ese identificador")
        return estado

    def _jobs_active(self, ctx: Context) -> dict[str, object]:
        # Solo los trabajos en curso de la cuenta que consulta. Lo usa la vista al volver a entrar.
        usuario = self._reads.viewer(ctx.token()).username
        return {"trabajos": self._trabajos.activos(usuario)}

    def _job_decide(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, frozenset({"trabajo", "accion"}))
        usuario = self._reads.viewer(ctx.token()).username
        decidido = self._trabajos.decidir(
            text_field(ctx.params, "trabajo", maximum=64),
            usuario,
            _choice(ctx.params, "accion", ("confirmar", "cancelar")),
        )
        return {"decidido": decidido}

    def _interactive_start(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_INTERACTIVA)
        return self._actions.iniciar_interactiva(
            ctx.token(),
            self._trabajos,
            objetivo=text_field(ctx.params, "objetivo", maximum=200),
            ruta=text_field(ctx.params, "ruta", maximum=200),
            tipo_cuerpo=text_field(ctx.params, "tipo_cuerpo", maximum=100),
            campos=_campos_interactivos(ctx.params),
            intentos=_entero(ctx.params, "intentos", 1, 20),
            intervalo_s=_decimal(ctx.params, "intervalo_s", 0.5, 10.0),
            tiempo_s=_decimal(ctx.params, "tiempo_s", 1.0, 30.0),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _job_cancel(self, ctx: Context) -> dict[str, object]:
        usuario = self._reads.viewer(ctx.token()).username
        cancelado = self._trabajos.cancelar(text_field(ctx.params, "id", maximum=64), usuario)
        return {"cancelacion_pedida": cancelado}

    def _form_preview(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, frozenset({"formulario"}))
        return self._actions.previsualizar_formulario(
            ctx.token(), object_field(ctx.params, "formulario")
        )

    def _form_save(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_FORMULARIO_GUARDAR)
        return self._actions.guardar_formulario(
            ctx.token(),
            object_field(ctx.params, "formulario"),
            modo=_choice(ctx.params, "modo", ("crear", "editar")),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _target_register(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_OBJETIVO)
        # Sin autorización el servicio rechaza el registro: aquí solo se transporta el texto.
        autorizacion = text_field(ctx.params, "autorizacion", required=False, maximum=300)
        return self._actions.registrar_objetivo(
            ctx.token(),
            text_field(ctx.params, "origen", maximum=600),
            autorizacion=autorizacion,
            confirmed=flag_field(ctx.params, "confirmado"),
            declaracion=_declaracion_de(ctx.params),
        )

    def _target_declare(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_DECLARACION)
        declaracion = _declaracion_de(ctx.params)
        if declaracion is None:
            raise ValidationError("declarar una autorización exige referencia y motivo")
        return self._actions.declarar_autorizacion(
            ctx.token(),
            text_field(ctx.params, "origen", maximum=200),
            declaracion,
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _target_revoke(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_REVOCACION)
        return self._actions.revocar_autorizacion(
            ctx.token(),
            text_field(ctx.params, "origen", maximum=200),
            text_field(ctx.params, "motivo", maximum=300),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _target_verify_start(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_VERIFICACION_INICIO)
        return self._actions.iniciar_verificacion(
            ctx.token(),
            text_field(ctx.params, "origen", maximum=200),
            _choice(ctx.params, "metodo", ("dns_txt", "http_token")),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _target_verify_complete(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_VERIFICACION_COMPLETAR)
        return self._actions.completar_verificacion(
            ctx.token(),
            text_field(ctx.params, "origen", maximum=200),
            text_field(ctx.params, "desafio", maximum=36),
            confirmed=flag_field(ctx.params, "confirmado"),
            contacto_confirmado=flag_field(ctx.params, "contacto_confirmado"),
        )

    def _form_discover(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_DESCUBRIMIENTO)
        return self._actions.descubrir_formulario(
            ctx.token(),
            text_field(ctx.params, "url", maximum=600),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _run_start(self, ctx: Context) -> dict[str, object]:
        reject_unknown(ctx.params, _CAMPOS_EJECUCION)
        return self._actions.iniciar_ejecucion(
            ctx.token(),
            self._trabajos,
            tipo=_choice(ctx.params, "tipo", ("suite", "procedimiento")),
            nombre=text_field(ctx.params, "nombre", maximum=40),
            objetivo=text_field(ctx.params, "objetivo", maximum=200),
            formulario=text_field(ctx.params, "formulario", maximum=40),
            cuentas=_lista_textos(ctx.params, "cuentas", maximo=10, longitud=40),
            confirmed=flag_field(ctx.params, "confirmado"),
        )

    def _export_test_report(self, ctx: Context) -> dict[str, object]:
        return self._actions.exportar_pruebas(
            ctx.token(),
            text_field(ctx.params, "run", maximum=64),
            _choice(ctx.params, "formato", REPORT_FORMATS),
        )

    def _verify_test_reports(self, ctx: Context) -> dict[str, object]:
        return self._actions.verificar_pruebas(ctx.token())

    def _recover_test_runs(self, ctx: Context) -> dict[str, object]:
        return self._actions.recuperar_pruebas(
            ctx.token(), confirmed=flag_field(ctx.params, "confirmado")
        )

    def cerrar(self) -> None:
        """Pide la cancelación de las ejecuciones en curso y espera a que terminen."""
        self._trabajos.cerrar()

    def _required_company(self, ctx: Context) -> str:
        viewer = self._reads.viewer(ctx.token())
        scope = self._reads.scope(viewer, _optional(ctx.params, "empresa"))
        if scope is None:
            raise GuiError(422, "validacion", "Indique la empresa")
        return scope


def _pasiva(request: Request) -> bool:
    """Indica si la petición es una lectura automática marcada por la interfaz."""
    return request.method == "GET" and request.headers.get(CABECERA_ACTIVIDAD.lower()) == (
        VALOR_AUTOMATICA
    )


def _static(name: str) -> Response:
    return Response(200, (STATIC_DIR / name).read_bytes(), STATIC_TYPES[name])


def _params(request: Request, query: str) -> dict[str, object]:
    if request.method == "POST":
        return parse_json_body(request)
    return {key: values[0] for key, values in parse_qs(query, keep_blank_values=True).items()}


def _optional(params: dict[str, object], key: str) -> str | None:
    return text_field(params, key, required=False, maximum=120) or None


def _minutos(params: Mapping[str, object]) -> int:
    valor = params.get("minutos")
    if not isinstance(valor, int) or isinstance(valor, bool):
        raise GuiError(422, "validacion", "Indique la caducidad del código en minutos")
    return valor


class _SolicitudRecuperacion(Protocol):
    """Lo que la interfaz lee de una solicitud. Así la GUI no depende de la capa de seguridad."""

    @property
    def id(self) -> str: ...

    @property
    def username(self) -> str: ...

    @property
    def company_id(self) -> str: ...

    @property
    def status(self) -> str: ...

    @property
    def requested_at(self) -> str: ...

    @property
    def request_expires_at(self) -> str: ...

    @property
    def approved_by(self) -> str | None: ...

    @property
    def code_expires_at(self) -> str | None: ...

    @property
    def failed_attempts(self) -> int: ...


def _recovery_view(row: _SolicitudRecuperacion) -> dict[str, object]:
    """Solo metadatos de la solicitud. Nunca el código ni su hash."""
    return {
        "solicitud": row.id,
        "usuario": row.username,
        "empresa": row.company_id,
        "estado": row.status,
        "solicitada": row.requested_at,
        "plazo_solicitud": row.request_expires_at,
        "aprobada_por": row.approved_by,
        "codigo_caduca": row.code_expires_at,
        "intentos_fallidos": row.failed_attempts,
    }


_CAMPOS_INTERACTIVA: Final = frozenset(
    {
        "objetivo",
        "ruta",
        "tipo_cuerpo",
        "campos",
        "intentos",
        "intervalo_s",
        "tiempo_s",
        "confirmado",
    }
)


def _entero(params: dict[str, object], clave: str, minimo: int, maximo: int) -> int:
    valor = params.get(clave)
    if isinstance(valor, bool) or not isinstance(valor, int) or not minimo <= valor <= maximo:
        raise GuiError(
            422, "validacion", f"{clave} debe ser un número entero entre {minimo} y {maximo}"
        )
    return valor


def _decimal(params: dict[str, object], clave: str, minimo: float, maximo: float) -> float:
    valor = params.get(clave)
    if (
        isinstance(valor, bool)
        or not isinstance(valor, (int, float))
        or not minimo <= valor <= maximo
    ):
        raise GuiError(422, "validacion", f"{clave} debe estar entre {minimo} y {maximo}")
    return float(valor)


def _campos_interactivos(params: dict[str, object]) -> list[dict[str, object]]:
    bruto = params.get("campos", [])
    if not isinstance(bruto, list):
        raise GuiError(422, "validacion", "campos debe ser una lista")
    if len(bruto) > 20:
        raise GuiError(422, "validacion", "la petición admite como máximo 20 campos")
    campos: list[dict[str, object]] = []
    for elemento in bruto:
        if not isinstance(elemento, dict):
            raise GuiError(422, "validacion", "cada campo debe ser un objeto")
        reject_unknown(elemento, frozenset({"nombre", "valor", "sensible"}))
        campos.append(dict(elemento))
    return campos


def _lista_textos(params: dict[str, object], key: str, *, maximo: int, longitud: int) -> list[str]:
    bruto = params.get(key, [])
    if not isinstance(bruto, list):
        raise GuiError(422, "validacion", f"{key} debe ser una lista")
    if len(bruto) > maximo:
        raise GuiError(422, "validacion", f"{key} admite como máximo {maximo} valores")
    valores: list[str] = []
    for elemento in bruto:
        if not isinstance(elemento, str) or not elemento.strip() or len(elemento) > longitud:
            raise GuiError(422, "validacion", f"Valor no válido en {key}")
        valores.append(elemento.strip())
    return valores


_CAMPOS_FORMULARIO_GUARDAR = frozenset({"formulario", "modo", "confirmado"})

# Campos que admite cada ruta, en la consulta o en el cuerpo. Un campo que no figure aquí se rechaza con
# 422 antes de llegar al manejador, así que un error de escritura (`cuenta` en lugar de `cuentas`) no se
# ignora. Una ruta que no lee campos figura con un conjunto vacío. tests/test_gui_campos_por_ruta.py exige
# que cada ruta de la tabla de rutas figure aquí, y que no haya entradas huérfanas.
CAMPOS_POR_RUTA: Final[dict[tuple[str, str], frozenset[str]]] = {
    # Lecturas
    ("GET", "/api/sesion"): frozenset(),
    ("GET", "/api/panel"): frozenset(),
    ("GET", "/api/auditoria/eventos"): frozenset(
        {"categoria", "gravedad", "tipo", "empresa", "limite"}
    ),
    ("GET", "/api/auditoria/evaluaciones"): frozenset({"empresa"}),
    ("GET", "/api/auditoria/evaluacion"): frozenset({"empresa", "id"}),
    ("GET", "/api/usuarios"): frozenset({"empresa"}),
    ("GET", "/api/usuarios/detalle"): frozenset({"usuario"}),
    ("GET", "/api/recuperaciones"): frozenset({"empresa"}),
    ("GET", "/api/sesiones"): frozenset({"empresa"}),
    ("GET", "/api/plugins"): frozenset(),
    ("GET", "/api/modulos"): frozenset(),
    ("GET", "/api/informes"): frozenset({"empresa"}),
    ("GET", "/api/eventos/catalogo"): frozenset({"empresa"}),
    ("GET", "/api/seguridad"): frozenset({"empresa"}),
    ("GET", "/api/mantenimiento"): frozenset(),
    ("GET", "/api/mantenimiento/limpieza"): frozenset({"horas"}),
    ("GET", "/api/mantenimiento/diagnostico"): frozenset(),
    ("GET", "/api/empresas"): frozenset(),
    ("GET", "/api/configuracion"): frozenset(),
    ("GET", "/api/pruebas"): frozenset(),
    ("GET", "/api/pruebas/autorizacion"): frozenset({"origen"}),
    ("GET", "/api/pruebas/ejecucion"): frozenset({"run"}),
    ("GET", "/api/pruebas/validacion"): frozenset({"formulario"}),
    ("GET", "/api/pruebas/formulario"): frozenset({"id"}),
    ("GET", "/api/pruebas/trabajo"): frozenset({"id", "completo"}),
    ("GET", "/api/pruebas/trabajos/activos"): frozenset(),
    # Sesión y preferencias
    ("POST", "/api/sesion/entrar"): frozenset({"usuario", "contrasena"}),
    ("POST", "/api/sesion/salir"): frozenset(),
    ("POST", "/api/sesion/reautenticar"): frozenset({"contrasena"}),
    ("POST", "/api/sesion/contrasena"): CAMPOS_CONTRASENA_PROPIA,
    ("POST", "/api/sesion/recuperacion/solicitar"): CAMPOS_SOLICITAR_RECUPERACION,
    ("POST", "/api/sesion/recuperacion/completar"): CAMPOS_COMPLETAR_RECUPERACION,
    ("POST", "/api/acciones/recuperaciones/aprobar"): CAMPOS_APROBAR_RECUPERACION,
    ("POST", "/api/acciones/recuperaciones/rechazar"): CAMPOS_RECHAZAR_RECUPERACION,
    ("POST", "/api/preferencias"): frozenset(Preferences.__dataclass_fields__),
    # Acciones sobre plugins, módulos, informes y mantenimiento
    ("POST", "/api/acciones/plugins/cuarentena"): frozenset({"plugin_id", "motivo"}),
    ("POST", "/api/acciones/plugins/liberar"): frozenset({"plugin_id", "confirmado"}),
    ("POST", "/api/acciones/plugins/actualizar"): frozenset({"carpeta", "confirmado"}),
    ("POST", "/api/acciones/plugins/revertir"): frozenset({"plugin_id", "confirmado"}),
    ("POST", "/api/acciones/modulos/habilitar"): frozenset({"modulo_id", "confirmado"}),
    ("POST", "/api/acciones/modulos/deshabilitar"): frozenset({"modulo_id", "confirmado"}),
    ("POST", "/api/acciones/informes/exportar"): frozenset({"empresa", "evaluacion", "formato"}),
    ("POST", "/api/acciones/informes/verificar"): frozenset({"empresa"}),
    ("POST", "/api/acciones/mantenimiento/limpiar"): frozenset({"horas", "confirmado"}),
    # Pruebas: trabajos, objetivos, autorizaciones, ejecuciones y formularios
    ("POST", "/api/pruebas/trabajo/cancelar"): frozenset({"id"}),
    ("POST", "/api/pruebas/trabajo/decidir"): frozenset({"trabajo", "accion"}),
    ("POST", "/api/acciones/pruebas/interactiva/iniciar"): _CAMPOS_INTERACTIVA,
    ("POST", "/api/acciones/pruebas/objetivo"): _CAMPOS_OBJETIVO,
    ("POST", "/api/acciones/pruebas/objetivo/declarar"): _CAMPOS_DECLARACION,
    ("POST", "/api/acciones/pruebas/objetivo/revocar"): _CAMPOS_REVOCACION,
    ("POST", "/api/acciones/pruebas/objetivo/verificacion/iniciar"): _CAMPOS_VERIFICACION_INICIO,
    ("POST", "/api/acciones/pruebas/objetivo/verificacion/completar"): (
        _CAMPOS_VERIFICACION_COMPLETAR
    ),
    ("POST", "/api/acciones/pruebas/ejecutar"): _CAMPOS_EJECUCION,
    ("POST", "/api/acciones/pruebas/exportar"): frozenset({"run", "formato"}),
    ("POST", "/api/acciones/pruebas/verificar"): frozenset(),
    ("POST", "/api/acciones/pruebas/recuperar"): frozenset({"confirmado"}),
    ("POST", "/api/acciones/pruebas/formulario/previsualizar"): frozenset({"formulario"}),
    ("POST", "/api/acciones/pruebas/formulario/guardar"): _CAMPOS_FORMULARIO_GUARDAR,
    ("POST", "/api/acciones/pruebas/formulario/descubrir"): _CAMPOS_DESCUBRIMIENTO,
}


def _declaracion_de(params: dict[str, object]) -> DeclaracionAutorizacion | None:
    """Declaración de autorización del formulario, o None si no se rellenó ningún campo de ella.
    La validación de contenido (longitudes, referencia, caducidad) la hace el servicio."""
    referencia = text_field(params, "referencia", required=False, maximum=120)
    motivo = text_field(params, "motivo", required=False, maximum=300)
    # Sin límite propio: el texto de los días lo valida declaracion_desde_campos, igual que en la CLI y
    # la terminal. Un límite aquí daría otro mensaje para el mismo valor.
    dias = text_field(params, "dias", required=False)
    evidencia = text_field(params, "evidencia", required=False, maximum=64)
    if not (referencia or motivo or dias or evidencia):
        return None
    return declaracion_desde_campos(referencia, motivo, dias, evidencia)


def _choice(params: dict[str, object], key: str, allowed: tuple[str, ...]) -> str:
    value = text_field(params, key, required=False, maximum=20)
    if value not in allowed:
        raise GuiError(422, "validacion", f"Valor no permitido para {key}")
    return value


def _bounded(params: dict[str, object], key: str, low: int, high: int, default: int) -> int:
    if params.get(key) in (None, ""):
        return default
    value = params[key]
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GuiError(422, "validacion", f"{key} debe estar entre {low} y {high}")
    return value


def _hours(params: dict[str, object]) -> int:
    if params.get("horas") in (None, ""):
        return 24
    return int_field(params, "horas", tuple(range(1, MAX_HOURS + 1)))


def _denial_code(message: str) -> str:
    if message.startswith("operación crítica: reautentique"):
        return "reautenticacion_requerida"
    if message.startswith("operación crítica: se requiere confirmación"):
        return "confirmacion_requerida"
    if message.startswith("sin permiso"):
        return "sin_permiso"
    if message == SCOPE_DENIED:
        return "ambito"
    return "denegado"
