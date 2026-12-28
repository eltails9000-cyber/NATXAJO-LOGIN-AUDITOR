"""Cliente HTTP mínimo para formularios de autenticación, solo con biblioteca estándar.

No sigue redirecciones: la siguiente petición la decide el motor, de modo que nunca se contacta un
host que no esté registrado como objetivo.

Vigilancia de DNS: la ejecución fija las direcciones del objetivo al empezar. Cada conexión va a una
de ellas (no se vuelve a resolver el nombre al conectar), y antes de cada petición se vuelve a
resolver el nombre. Si las direcciones actuales no tienen ninguna en común con las fijadas, se lanza
CambioDnsError y la ejecución se detiene. Un fallo transitorio de resolución solo afecta a esa petición.

Las cookies viven en una Sesion, solo en memoria, y las respuestas exponen únicamente el nombre y los
atributos de cada cookie, nunca su valor. De las cabeceras de respuesta solo se conservan las de
seguridad, con su valor, porque no contienen datos de sesión.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import urlencode, urljoin, urlsplit

from natxajo_auditor.core.exceptions import ServiceError, ValidationError
from natxajo_auditor.pruebas.modelo import ruta_admisible
from natxajo_auditor.pruebas.objetivos import Origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError

MAX_CUERPO_BYTES: Final = 262_144
USER_AGENT: Final = "NATXAJO-LOGIN-AUDITOR/pruebas"
CABECERAS_DE_SEGURIDAD: Final = frozenset(
    {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    }
)
_METODOS: Final = frozenset({"GET", "POST"})
# Motivo de un plazo total cumplido. Lo usan las peticiones y el informe TLS: el mismo texto para el mismo hecho.
MOTIVO_PLAZO_AGOTADO: Final = "tiempo máximo de la petición agotado"
# Tipos de cuerpo admitidos en POST. El motor de formularios usa el primero; la petición interactiva puede usar ambos.
TIPO_FORMULARIO: Final = "application/x-www-form-urlencoded"
TIPO_JSON: Final = "application/json"
TIPOS_CUERPO: Final = frozenset({TIPO_FORMULARIO, TIPO_JSON})

Resolver = Callable[[str, int], frozenset[str]]
# Política de destinos: lanza PoliticaDestinoError si las direcciones no son admisibles.
Politica = Callable[[frozenset[str]], None]


def _contexto_por_defecto() -> ssl.SSLContext:
    """Contexto TLS con verificación de certificado y de nombre, y TLS 1.2 como mínimo fijado aquí.

    La versión mínima no depende del valor por defecto de cada versión de Python ni de la política de
    OpenSSL: en Python 3.13 ya es TLS 1.2, pero no se confía en ese valor implícito.
    """
    contexto = ssl.create_default_context()
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    return contexto


class CambioDnsError(ServiceError):
    """El nombre del objetivo apunta a otra dirección durante la ejecución. Se detiene todo."""


def resolver_del_sistema(host: str, puerto: int) -> frozenset[str]:
    """Direcciones IP a las que resuelve el nombre. Lanza OSError si no resuelve."""
    entradas = socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)
    return frozenset(str(entrada[4][0]) for entrada in entradas)


@dataclass(frozen=True)
class CookieInfo:
    """Atributos de una cookie de sesión. El valor no se incluye en ningún tipo de este módulo."""

    nombre: str
    httponly: bool
    secure: bool
    samesite: str | None


@dataclass(frozen=True)
class Respuesta:
    codigo: int
    ubicacion: str | None
    cuerpo: str = field(repr=False)
    duracion_ms: int
    cookies: tuple[CookieInfo, ...]
    error: str | None = None
    seguridad: tuple[tuple[str, str], ...] = ()
    tipo_contenido: str | None = None
    # True si el cuerpo era mayor que MAX_CUERPO_BYTES: `cuerpo` tiene solo el principio.
    truncada: bool = False

    def cabecera_de_seguridad(self, nombre: str) -> str | None:
        """Valor de una cabecera de seguridad (nombre en minúsculas), o None si no viene."""
        return dict(self.seguridad).get(nombre)


@dataclass(frozen=True)
class InformeTls:
    """Resultado de la conexión TLS. `motivo` es None solo si el certificado se verificó."""

    protocolo: str | None
    cifrado: str | None
    dias_restantes: int | None
    motivo: str | None
    # Almacén usado para verificar: "autoridad_propia" o "almacen_sistema".
    autoridad: str | None = None

    @property
    def verificado(self) -> bool:
        return self.motivo is None


@dataclass
class Sesion:
    """Cookies de una secuencia de peticiones. Se descartan al terminar el caso."""

    valores: dict[str, str] = field(default_factory=dict, repr=False)


class _ConexionFijada:
    """Mezcla de las conexiones fijadas. `al_abrir` recibe cada socket en cuanto existe, antes de que
    empiece el handshake TLS: así el plazo total puede cortarlo también durante la negociación.

    `vigilar` vuelve a comprobar la autorización justo antes de abrir la conexión, tras abrirla y, en HTTPS,
    tras el handshake. Así una revocación confirmada durante la conexión impide enviar la petición."""

    al_abrir: Callable[[socket.socket], None] | None = None
    vigilar: Callable[[], None] | None = None

    def _abrir(self, crudo: socket.socket) -> None:
        if self.al_abrir is not None:
            self.al_abrir(crudo)

    def _comprobar(self) -> None:
        if self.vigilar is not None:
            self.vigilar()


class _HttpFijada(_ConexionFijada, http.client.HTTPConnection):
    """Conexión HTTP a la dirección fijada por la ejecución. El nombre viaja en la cabecera Host."""

    def __init__(self, host: str, puerto: int, direccion: str, timeout: float) -> None:
        super().__init__(host, puerto, timeout=timeout)
        self._direccion = direccion

    def connect(self) -> None:
        # http.client envía la petición justo después de conectar: esta es la última comprobación antes de eso.
        self._comprobar()
        crudo = socket.create_connection((self._direccion, self.port), self.timeout)
        self._abrir(crudo)
        try:
            self._comprobar()
        except BaseException:
            crudo.close()
            raise
        self.sock = crudo


class _HttpsFijada(_ConexionFijada, http.client.HTTPSConnection):
    """Conexión TLS a la dirección fijada. El certificado se verifica contra el nombre del objetivo."""

    def __init__(
        self,
        host: str,
        puerto: int,
        direccion: str,
        timeout: float,
        contexto: ssl.SSLContext,
    ) -> None:
        super().__init__(host, puerto, timeout=timeout)
        self._direccion = direccion
        self._contexto_tls = contexto

    def connect(self) -> None:
        self._comprobar()
        crudo = socket.create_connection((self._direccion, self.port), self.timeout)
        self._abrir(crudo)
        try:
            self._comprobar()
            # Sin handshake al envolver: el socket TLS se registra en el plazo antes de negociar. Así el plazo
            # total puede cortar también el handshake. La verificación del certificado se hace en el handshake.
            tls = self._contexto_tls.wrap_socket(
                crudo, server_hostname=self.host, do_handshake_on_connect=False
            )
        except BaseException:
            crudo.close()
            raise
        try:
            self._abrir(tls)
            tls.do_handshake()
            # Tras el handshake y antes del primer byte de la petición.
            self._comprobar()
        except BaseException:
            tls.close()
            raise
        self.sock = tls


# Formas en que Python avisa de que venció el tiempo de espera de un socket. Los sockets de este módulo siempre
# tienen tiempo de espera, y en uno TLS el aviso es SSLWant* si vence justo entre dos lecturas o escrituras.
_ESPERA_AGOTADA: Final = (TimeoutError, ssl.SSLWantReadError, ssl.SSLWantWriteError)


class _PlazoTotal:
    """Plazo total de una operación de red: conexión, handshake TLS, cabeceras y cuerpo.

    Al cumplirse marca la expiración y corta los sockets registrados y el de la conexión, de modo que
    cualquier espera bloqueada termina con error. Un socket que se registra después de la expiración se
    corta en el acto. El cerrojo cubre registro, expiración y cierre: el temporizador nunca toca un socket
    que el dueño ya ha cerrado, porque el descriptor podría haberse reutilizado.

    En Windows, cortar un socket no despierta una espera que ya está en curso en otro hilo. Por eso, al
    registrarlo, su tiempo de espera se reduce a lo que queda del plazo: el handshake termina a tiempo aunque
    el corte no tenga efecto.
    """

    def __init__(self, segundos: float, conexion: object | None = None) -> None:
        self.expirado = threading.Event()
        self._conexion = conexion
        self._sockets: list[socket.socket] = []
        self._cerrado = False
        self._cerrojo = threading.Lock()
        self._segundos = segundos
        self._limite: float | None = None
        self._temporizador = threading.Timer(segundos, self._expirar)
        self._temporizador.daemon = True

    def iniciar(self) -> None:
        self._limite = time.monotonic() + self._segundos
        self._temporizador.start()

    def registrar(self, sock: socket.socket) -> None:
        with self._cerrojo:
            if self._cerrado:
                return
            self._sockets.append(sock)
            if self._limite is not None:
                # Nunca 0: pondría el socket en modo no bloqueante.
                sock.settimeout(max(self._limite - time.monotonic(), 0.001))
            if self.expirado.is_set():
                _cortar(sock)

    def cerrar(self) -> None:
        """Debe llamarse antes de cerrar los sockets: a partir de aquí el temporizador ya no los toca."""
        with self._cerrojo:
            self._cerrado = True
        self._temporizador.cancel()

    def _expirar(self) -> None:
        with self._cerrojo:
            if self._cerrado:
                return
            self.expirado.set()
            for sock in self._sockets:
                _cortar(sock)
            if self._conexion is not None:
                _cortar(getattr(self._conexion, "sock", None))


def _cortar(sock: socket.socket | None) -> None:
    """Corta la comunicación de un socket para que la lectura o escritura pendiente falle.

    Un SSLSocket se corta con el shutdown del socket de transporte. El de SSLSocket anula antes su objeto TLS:
    un envío concurrente que llegara en ese instante escribiría datos sin cifrar.
    """
    if sock is None:
        return
    with contextlib.suppress(OSError):
        # Ya cerrado o sin conectar: no hay nada que cortar.
        if isinstance(sock, ssl.SSLSocket):
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        else:
            sock.shutdown(socket.SHUT_RDWR)


def _motivo_o_plazo(plazo: _PlazoTotal, motivo: str) -> str:
    """Si el plazo se cumplió, ese es el motivo aunque la excepción del socket sea otra."""
    return MOTIVO_PLAZO_AGOTADO if plazo.expirado.is_set() else motivo


class ClienteHttp:
    """Envía peticiones a un único origen. No guarda estado entre peticiones: es seguro en hilos.

    `contexto_tls` solo lo cambian las pruebas (para confiar en una autoridad de laboratorio). En
    ejecución real es None y se usa la verificación TLS por defecto del sistema.
    """

    def __init__(
        self,
        origen: Origen,
        timeout_s: float,
        *,
        resolver: Resolver = resolver_del_sistema,
        contexto_tls: ssl.SSLContext | None = None,
        politica: Politica | None = None,
    ) -> None:
        self._origen = origen
        self._timeout = timeout_s
        self._resolver = resolver
        self._contexto_tls = contexto_tls
        self._politica = politica
        self._direcciones: frozenset[str] | None = None

    @property
    def origen(self) -> Origen:
        return self._origen

    @property
    def direcciones(self) -> frozenset[str]:
        if self._direcciones is None:
            raise ValidationError("la ejecución no ha fijado la dirección del objetivo")
        return self._direcciones

    def fijar_direcciones(self) -> frozenset[str]:
        """Resuelve el objetivo al empezar la ejecución. Si no resuelve, no hay plan válido."""
        try:
            direcciones = self._resolver(self._origen.host, self._origen.puerto)
        except OSError as exc:
            raise ValidationError(
                f"el objetivo no se puede resolver ({type(exc).__name__})"
            ) from None
        if not direcciones:
            raise ValidationError("el objetivo no resuelve a ninguna dirección")
        if self._politica is not None:
            self._politica(direcciones)
        self._direcciones = direcciones
        return direcciones

    def enviar(
        self,
        metodo: str,
        ruta: str,
        campos: Mapping[str, str] | None,
        sesion: Sesion,
        *,
        tipo_cuerpo: str = TIPO_FORMULARIO,
    ) -> Respuesta:
        if metodo not in _METODOS:
            raise ValidationError("método HTTP no admitido")
        if tipo_cuerpo not in TIPOS_CUERPO:
            raise ValidationError("tipo de cuerpo no admitido")
        if not ruta_admisible(ruta):
            raise ValidationError("ruta no válida para una petición de prueba")
        cabeceras = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json;q=0.8",
            "Connection": "close",
        }
        cuerpo: bytes | None = None
        destino = ruta
        if metodo == "POST":
            cabeceras["Content-Type"] = tipo_cuerpo
            if tipo_cuerpo == TIPO_JSON:
                cuerpo = json.dumps(dict(campos or {}), ensure_ascii=False).encode("utf-8")
            else:
                cuerpo = urlencode(dict(campos or {})).encode("utf-8")
        elif campos:
            destino = f"{ruta}?{urlencode(dict(campos))}"
        if sesion.valores:
            cabeceras["Cookie"] = "; ".join(f"{n}={v}" for n, v in sesion.valores.items())

        inicio = time.perf_counter()
        direccion = self._direccion_vigilada()
        if direccion is None:
            return _respuesta_de_error("el nombre del objetivo no resuelve en este momento", inicio)

        codigo = 0
        ubicacion: str | None = None
        crudo = b""
        truncada = False
        cookies: tuple[CookieInfo, ...] = ()
        seguridad: tuple[tuple[str, str], ...] = ()
        tipo_contenido: str | None = None
        error: str | None = None
        conexion = self._conexion(direccion)
        # El plazo total cubre la petición entera: conexión, handshake TLS, cabeceras y cuerpo. El tiempo de
        # socket se aplica a cada operación por separado, así que un servidor que envía un byte cada poco
        # tiempo podría retener la conexión mucho más allá del máximo. El plazo corta el socket en cuanto se abre.
        plazo = _PlazoTotal(self._timeout, conexion)
        conexion.al_abrir = plazo.registrar
        plazo.iniciar()
        try:
            conexion.request(metodo, destino, body=cuerpo, headers=cabeceras)
            respuesta = conexion.getresponse()
            # Se piden uno más que el límite: así se distingue un cuerpo de exactamente el límite de uno
            # que sigue, y solo el segundo queda marcado como truncado.
            leido = respuesta.read(MAX_CUERPO_BYTES + 1)
            truncada = len(leido) > MAX_CUERPO_BYTES
            crudo = leido[:MAX_CUERPO_BYTES]
            codigo = respuesta.status
            ubicacion = _ruta_de_ubicacion(ruta, respuesta.getheader("Location"))
            cookies = _procesar_cookies(respuesta.headers.get_all("Set-Cookie") or [], sesion)
            seguridad = _cabeceras_de_seguridad(respuesta.getheaders())
            tipo_contenido = _tipo_de_contenido(respuesta.getheader("Content-Type"))
        except _ESPERA_AGOTADA:
            error = MOTIVO_PLAZO_AGOTADO
        except ConnectionRefusedError:
            error = "conexión rechazada por el objetivo"
        except ssl.SSLError as exc:
            error = f"error TLS ({exc.reason or type(exc).__name__})"
        except socket.gaierror:
            error = "no se pudo resolver el nombre del objetivo"
        except (OSError, http.client.HTTPException) as exc:
            error = f"error de conexión ({type(exc).__name__})"
        finally:
            plazo.cerrar()
            conexion.close()
        if plazo.expirado.is_set():
            # Si el plazo se cumplió, el motivo es ese aunque la excepción del socket sea otra.
            error = MOTIVO_PLAZO_AGOTADO
        duracion = int((time.perf_counter() - inicio) * 1000)
        return Respuesta(
            codigo=codigo,
            ubicacion=ubicacion,
            cuerpo=crudo.decode("utf-8", errors="replace"),
            duracion_ms=duracion,
            cookies=cookies,
            error=error,
            seguridad=seguridad,
            tipo_contenido=tipo_contenido,
            truncada=truncada,
        )

    def informe_tls(self, *, ahora: float | None = None) -> InformeTls:
        """Conecta por TLS y describe el protocolo, el cifrado y el certificado. Nunca desactiva la
        verificación: un certificado no verificable se informa como motivo, no se acepta."""
        if not self._origen.https:
            return InformeTls(
                None, None, None, "el objetivo no usa HTTPS: el tráfico no está cifrado"
            )
        direccion = self._direccion_vigilada()
        if direccion is None:
            return InformeTls(
                None, None, None, "el nombre del objetivo no resuelve en este momento"
            )
        contexto = self._contexto_tls or _contexto_por_defecto()
        fuente = "autoridad_propia" if self._contexto_tls is not None else "almacen_sistema"
        # El plazo total cubre la conexión, el handshake y la lectura del certificado. Antes solo había un
        # timeout por operación: un servidor que avanzara despacio podía retener esta comprobación sin límite.
        plazo = _PlazoTotal(self._timeout)
        plazo.iniciar()
        crudo: socket.socket | None = None
        canal: ssl.SSLSocket | None = None
        try:
            self._comprobar_politica()
            crudo = socket.create_connection((direccion, self._origen.puerto), self._timeout)
            plazo.registrar(crudo)
            self._comprobar_politica()
            # El handshake se hace con el socket ya registrado en el plazo, igual que en las peticiones.
            canal = contexto.wrap_socket(
                crudo, server_hostname=self._origen.host, do_handshake_on_connect=False
            )
            plazo.registrar(canal)
            canal.do_handshake()
            protocolo = canal.version()
            datos_cifrado = canal.cipher()
            cifrado = datos_cifrado[0] if datos_cifrado else None
            certificado = canal.getpeercert() or {}
        except _ESPERA_AGOTADA:
            # El tiempo de espera del socket puede vencer un instante antes que el temporizador: es el mismo plazo.
            return InformeTls(None, None, None, MOTIVO_PLAZO_AGOTADO, fuente)
        except ssl.SSLCertVerificationError as exc:
            motivo = f"certificado no verificado: {_causa_tls(exc)}"
            return InformeTls(None, None, None, _motivo_o_plazo(plazo, motivo), fuente)
        except ssl.SSLError as exc:
            motivo = f"error TLS ({exc.reason or type(exc).__name__})"
            return InformeTls(None, None, None, _motivo_o_plazo(plazo, motivo))
        except OSError as exc:
            motivo = f"error de conexión ({type(exc).__name__})"
            return InformeTls(None, None, None, _motivo_o_plazo(plazo, motivo))
        finally:
            # Primero se cierra el plazo y después los sockets: el temporizador no toca un descriptor ya cerrado.
            plazo.cerrar()
            if canal is not None:
                canal.close()
            elif crudo is not None:
                crudo.close()
        if plazo.expirado.is_set():
            return InformeTls(None, None, None, MOTIVO_PLAZO_AGOTADO, fuente)
        expira = certificado.get("notAfter")
        dias = _dias_hasta(expira, ahora) if isinstance(expira, str) else None
        return InformeTls(protocolo, cifrado, dias, None, fuente)

    def _direccion_vigilada(self) -> str | None:
        """Dirección a la que conectar, o None si el nombre no resuelve en este momento.

        Lanza CambioDnsError si el nombre apunta a direcciones sin ninguna en común con las fijadas.
        """
        fijadas = self.direcciones
        try:
            actuales = self._resolver(self._origen.host, self._origen.puerto)
        except OSError:
            return None
        if self._politica is not None:
            # Antes de comparar con las fijadas: una resolución que ya no cumple la política detiene la
            # ejecución aunque comparta alguna dirección con las fijadas.
            try:
                self._politica(actuales)
            except PoliticaDestinoError as exc:
                raise CambioDnsError(f"la política de destinos ya no se cumple: {exc}") from exc
        if actuales.isdisjoint(fijadas):
            raise CambioDnsError(
                "el nombre del objetivo apunta a otra dirección durante la ejecución"
            )
        return min(fijadas)

    def _comprobar_politica(self) -> None:
        """Vuelve a aplicar la política a las direcciones fijadas en el instante de abrir una conexión o de
        enviar una petición. Una revocación o caducidad ya confirmada lo impide y lanza CambioDnsError, como un
        cambio de resolución: la ejecución se cancela. Una revocación que se confirme después de esta
        comprobación no puede detener la petición que ya estaba autorizada en ese instante."""
        if self._politica is None:
            return
        try:
            self._politica(self.direcciones)
        except PoliticaDestinoError as exc:
            raise CambioDnsError(f"la política de destinos ya no se cumple: {exc}") from exc

    def _conexion(self, direccion: str) -> _HttpFijada | _HttpsFijada:
        conexion: _HttpFijada | _HttpsFijada
        if self._origen.https:
            conexion = _HttpsFijada(
                self._origen.host,
                self._origen.puerto,
                direccion,
                self._timeout,
                self._contexto_tls or _contexto_por_defecto(),
            )
        else:
            conexion = _HttpFijada(self._origen.host, self._origen.puerto, direccion, self._timeout)
        conexion.vigilar = self._comprobar_politica
        return conexion


def _ruta_de_ubicacion(ruta: str, ubicacion: str | None) -> str | None:
    """Ruta a la que redirige el objetivo, sin consulta ni dominio.

    Una ubicación relativa se resuelve frente a la ruta de la petición: `?clave=…` vuelve a esa misma ruta.
    La consulta nunca se conserva: puede reflejar valores enviados y no hace falta para clasificar.
    """
    if ubicacion is None:
        return None
    return urlsplit(urljoin(ruta, ubicacion)).path or "/"


def _respuesta_de_error(motivo: str, inicio: float) -> Respuesta:
    return Respuesta(
        codigo=0,
        ubicacion=None,
        cuerpo="",
        duracion_ms=int((time.perf_counter() - inicio) * 1000),
        cookies=(),
        error=motivo,
    )


def _tipo_de_contenido(valor: str | None) -> str | None:
    """Solo el tipo MIME, sin parámetros, y acotado: la cabecera es un dato del servidor, no una orden."""
    if valor is None:
        return None
    return valor.split(";", 1)[0].strip().lower()[:100] or None


def _cabeceras_de_seguridad(cabeceras: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple(
        (nombre.lower(), valor)
        for nombre, valor in cabeceras
        if nombre.lower() in CABECERAS_DE_SEGURIDAD
    )


def _causa_tls(exc: ssl.SSLCertVerificationError) -> str:
    """Causa legible de un fallo de verificación. El texto de OpenSSL es inglés y se traduce aquí."""
    mensaje = (exc.verify_message or exc.reason or "").lower()
    if "expired" in mensaje:
        return "certificado caducado"
    if "not yet valid" in mensaje:
        return "certificado todavía no válido"
    if "self-signed" in mensaje or "self signed" in mensaje:
        return "certificado autofirmado: no lo emite la autoridad de confianza"
    if "unable to get local issuer" in mensaje or "unable to verify" in mensaje:
        return "autoridad emisora desconocida para el almacén de confianza"
    if "hostname mismatch" in mensaje or "ip address mismatch" in mensaje:
        return "el nombre o la dirección del certificado no coinciden con el objetivo"
    return "verificación fallida"


def _dias_hasta(fecha: str, ahora: float | None) -> int:
    """Días completos entre el momento actual y la fecha de caducidad del certificado."""
    instante = ssl.cert_time_to_seconds(fecha)
    referencia = time.time() if ahora is None else ahora
    return int((instante - referencia) // 86_400)


# Límites de las cookies que el motor devuelve al objetivo. El objetivo controla sus Set-Cookie: sin tope,
# una respuesta podría hacer crecer sin límite la cabecera Cookie de todas las peticiones siguientes.
MAX_COOKIES_SESION: Final = 32
MAX_VALOR_COOKIE: Final = 4096
MAX_BYTES_COOKIES: Final = 8192


def _guardar_cookie(valores: dict[str, str], nombre: str, valor: str) -> None:
    """Guarda una cookie para reenviarla, si cabe en los límites. Una cookie que no cabe no se
    reenvía, pero sí aparece en el informe de cookies: el motor no la descarta en silencio sin dejar rastro."""
    if len(valor) > MAX_VALOR_COOKIE:
        return
    if nombre not in valores and len(valores) >= MAX_COOKIES_SESION:
        return
    total = (
        sum(len(n) + len(v) for n, v in valores.items() if n != nombre) + len(nombre) + len(valor)
    )
    if total > MAX_BYTES_COOKIES:
        return
    valores[nombre] = valor


def _procesar_cookies(cabeceras: Sequence[str], sesion: Sesion) -> tuple[CookieInfo, ...]:
    infos: list[CookieInfo] = []
    for linea in cabeceras:
        partes = [parte.strip() for parte in linea.split(";")]
        nombre, _, valor = partes[0].partition("=")
        nombre = nombre.strip()
        if not nombre:
            continue
        atributos: dict[str, str] = {}
        for parte in partes[1:]:
            clave, _, dato = parte.partition("=")
            atributos[clave.strip().lower()] = dato.strip()
        if valor == "" or atributos.get("max-age") == "0":
            sesion.valores.pop(nombre, None)
        else:
            _guardar_cookie(sesion.valores, nombre, valor.strip())
        samesite = atributos.get("samesite", "")
        infos.append(
            CookieInfo(
                nombre=nombre,
                httponly="httponly" in atributos,
                secure="secure" in atributos,
                samesite=samesite.capitalize() if samesite else None,
            )
        )
    return tuple(infos)
