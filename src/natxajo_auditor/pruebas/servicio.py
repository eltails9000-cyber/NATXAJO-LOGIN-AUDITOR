"""Servicio de pruebas HTTP: operaciones protegidas por el guardián, persistencia y auditoría.

Orden de cada ejecución: se valida el plan (objetivo registrado, formulario, cuentas sintéticas,
credenciales en el entorno y límites) antes de abrir nada. Después se abre la ejecución y su evento
de auditoría en una transacción, se ejecutan las peticiones sin tocar la base de datos y, por último,
se cierra la ejecución con sus resultados en otra transacción. Si la ejecución falla a mitad, queda
cerrada como cancelada, nunca abierta.

Los permisos de registrar objetivos y de ejecutar pruebas son críticos: el guardián exige
confirmación y reautenticación. Leer resultados y exportar informes no lo son.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import sqlite3
import ssl
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from natxajo_auditor.core.contracts import (
    HTTP_EXPORT_PERMISSION,
    HTTP_FORM_PERMISSION,
    HTTP_READ_PERMISSION,
    HTTP_RUN_PERMISSION,
    HTTP_TARGET_PERMISSION,
    PLATFORM_COMPANY,
    DeclaracionAutorizacion,
    OperationGate,
)
from natxajo_auditor.core.credenciales import Autoridad, CredencialTrabajo
from natxajo_auditor.core.exceptions import AuthorizationError, StorageError, ValidationError
from natxajo_auditor.core.secretos import tiene_forma_de_secreto
from natxajo_auditor.core.utilities import Clock, atomic_write_bytes, sha256_bytes, to_iso
from natxajo_auditor.pruebas import editor
from natxajo_auditor.pruebas.autoridades import cargar_autoridades, contexto_para
from natxajo_auditor.pruebas.autorizaciones import (
    CADUCIDAD_POR_DEFECTO_DIAS,
    ESTADO_VIGENTE,
    Declaracion,
    EstadoAutorizacion,
    direcciones_publicas,
    evaluar_estado,
    validar_caducidad,
    validar_evidencia,
    validar_referencia,
)
from natxajo_auditor.pruebas.cliente import (
    CambioDnsError,
    ClienteHttp,
    Resolver,
    Sesion,
    resolver_del_sistema,
)
from natxajo_auditor.pruebas.cuentas import resolver_credenciales
from natxajo_auditor.pruebas.descubrimiento import (
    FormularioHallado,
    analizar_pagina,
    separar_url,
)
from natxajo_auditor.pruebas.esquema import (
    ARCHIVO_FORMULARIOS,
    cargar_cuentas,
    cargar_formularios,
    cargar_limites,
    formulario_desde_datos,
)
from natxajo_auditor.pruebas.informes import FORMATOS, renderizar
from natxajo_auditor.pruebas.interactivo import SesionInteractiva, validar_peticion
from natxajo_auditor.pruebas.matrices import generar_casos, suites_que_componen
from natxajo_auditor.pruebas.modelo import (
    CONTRASENA,
    IDENTIDAD,
    PROCEDURES,
    SUITES,
    Caso,
    Credencial,
    CuentaSintetica,
    Formulario,
    Limites,
    Resultado,
    ResultadoCaso,
    TipoFormulario,
)
from natxajo_auditor.pruebas.motor import Contexto, Presupuesto, ejecutar_casos
from natxajo_auditor.pruebas.objetivos import Origen, esta_permitido, normalizar_origen
from natxajo_auditor.pruebas.politica import PoliticaDestinoError, evaluar
from natxajo_auditor.pruebas.procedimientos import PROCEDIMIENTOS
from natxajo_auditor.pruebas.repositorio import RepositorioPruebas
from natxajo_auditor.pruebas.verificacion import (
    CADUCIDAD_DESAFIO,
    METODO_DNS,
    METODO_HTTP,
    RUTA_VERIFICACION,
    ConsultaTxt,
    Desafio,
    VerificacionFallida,
    coincide_cuerpo,
    coincide_txt,
    consultar_txt_del_sistema,
    huella,
    instrucciones,
    nombre_dns,
    nuevo_token,
    validar_metodo,
)
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database

LOG = logging.getLogger(__name__)
MAX_HISTORIAL: Final = 200
MAX_NOMBRE_INFORME: Final = 80
# Una ejecución sin señal de vida durante este tiempo se considera interrumpida por otro proceso.
ARRENDAMIENTO_SEGUNDOS: Final = 600
# Cada cuánto renueva el arrendamiento el hilo de latido mientras la ejecución está en curso.
ARRENDAMIENTO_LATIDO_SEGUNDOS: Final = 30.0
# Texto de cada motivo de cierre, para explicar por qué un caso no llegó a registrarse.
_TEXTO_MOTIVO: Final = {
    "cambio_dns": "cambio de dirección del objetivo",
    "cancelada_por_operador": "cancelación del operador",
    "fallo_tecnico": "fallo técnico",
}


# Ejecuciones que este proceso está ejecutando ahora. Es compartido por todas las instancias del
# servicio, de modo que la recuperación nunca cierra una ejecución viva en otro hilo del mismo proceso.
_EJECUCIONES_VIVAS: set[str] = set()
_CERROJO_VIVAS = threading.Lock()


class _Latido:
    """Renueva el arrendamiento de una ejecución en un hilo propio, con su propia conexión.

    Las conexiones SQLite solo se usan en el hilo que las creó, así que el hilo de latido abre la suya.
    Escribe el instante en la base al empezar y después cada ARRENDAMIENTO_LATIDO_SEGUNDOS, hasta que
    se detiene. Si una escritura falla, el error queda en `fallo` y se registra en el log: la ejecución
    no se cancela por ello, pero el arrendamiento puede caducar y otro proceso recuperarla.
    """

    def __init__(self, ruta: Path, run_id: str, reloj: Clock) -> None:
        self._ruta = ruta
        self._run_id = run_id
        self._reloj = reloj
        self._parar = threading.Event()
        self._hilo = threading.Thread(target=self._bucle, name=f"latido-{run_id}", daemon=True)
        self.fallo: BaseException | None = None

    def iniciar(self) -> None:
        self._hilo.start()

    def detener(self) -> None:
        self._parar.set()
        self._hilo.join()

    def _bucle(self) -> None:
        database = Database(self._ruta)
        database.open()
        repo = RepositorioPruebas(database)
        try:
            while True:
                try:
                    with database.transaction() as conexion:
                        repo.renovar_arrendamiento(
                            conexion, run_id=self._run_id, instante=to_iso(self._reloj())
                        )
                except (sqlite3.Error, StorageError) as exc:
                    self.fallo = exc
                    LOG.error("latido de la ejecución %s: %s", self._run_id, exc)
                    return
                if self._parar.wait(ARRENDAMIENTO_LATIDO_SEGUNDOS):
                    return
        finally:
            database.close()


class _Sumidero:
    """Recibe cada resultado en cuanto se produce y lo guarda en su propia transacción.

    Así un resultado ya obtenido sobrevive a un fallo posterior. La posición la asigna el sumidero,
    en orden de llegada, y la clave (ejecución, posición) impide que un resultado se duplique.
    """

    def __init__(
        self,
        database: Database,
        repo: RepositorioPruebas,
        run_id: str,
        presupuesto: Presupuesto,
    ) -> None:
        self._db = database
        self._repo = repo
        self._run_id = run_id
        self._presupuesto = presupuesto
        self._recibidos: set[int] = set()
        self.emitidos = 0

    def __call__(self, resultado: ResultadoCaso) -> None:
        self.emitidos += 1
        numerado = dataclasses.replace(resultado, posicion=self.emitidos)
        with self._db.transaction() as conexion:
            self._repo.registrar_resultado(conexion, self._run_id, numerado)
            self._repo.progreso(conexion, self._run_id, self._presupuesto.usadas)
        self._recibidos.add(id(resultado))

    def completar(self, resultados: Sequence[ResultadoCaso]) -> None:
        """Persiste los resultados devueltos que no llegaron por el camino normal."""
        for resultado in resultados:
            if id(resultado) not in self._recibidos:
                self(resultado)

    def completar_no_registrados(self, casos: Sequence[Caso], motivo: str) -> None:
        """Cada caso planificado tiene un resultado: los que no llegaron se registran como SKIPPED."""
        for caso in casos[self.emitidos :]:
            self(_resultado_no_registrado(caso, motivo))


@dataclasses.dataclass(frozen=True)
class _Plan:
    """Plan validado: todo lo necesario para abrir una ejecución, sin haber abierto nada."""

    origen: Origen
    formulario: Formulario
    limites: Limites
    seleccion: list[CuentaSintetica]
    credenciales: Mapping[str, Credencial]
    casos: list[Caso]


def _motivo_de_cierre(exc: BaseException, cancelacion: threading.Event) -> str:
    if isinstance(exc, CambioDnsError):
        return "cambio_dns"
    if isinstance(exc, KeyboardInterrupt) or cancelacion.is_set():
        return "cancelada_por_operador"
    return "fallo_tecnico"


def _resultado_no_registrado(caso: Caso, motivo: str) -> ResultadoCaso:
    texto = _TEXTO_MOTIVO.get(motivo, "fallo técnico")
    return ResultadoCaso(
        posicion=0,
        caso_id=caso.id,
        formulario_id=caso.formulario.id,
        tipo=caso.formulario.tipo.value,
        cuenta=caso.cuenta,
        resultado=Resultado.SKIPPED,
        esperado=caso.esperado.value,
        observado="",
        codigo_http=None,
        duracion_ms=None,
        motivo=f"no registrado: la ejecución terminó por {texto}"[:300],
    )


# Estados en los que se puede crear o completar una verificación: la declaración existe, no está
# revocada ni caducada. Una verificación nueva sobre una declaración vigente renueva las direcciones.
_ESTADOS_VERIFICABLES: Final = frozenset({"sin_verificacion", ESTADO_VIGENTE})


def _texto_no_registrado(origen: Origen) -> str:
    """Motivo del rechazo con el origen exacto, puerto incluido, que falta por registrar."""
    return (
        f"el objetivo no está registrado como permitido: registre antes {origen.texto} "
        "en los objetivos autorizados"
    )


class PruebasService:
    def __init__(
        self,
        *,
        database: Database,
        audit: AuditLog,
        gate: OperationGate,
        clock: Clock,
        config_dir: Path,
        reports_dir: Path,
        platform_version: str,
        entorno: Mapping[str, str] | None = None,
        resolver: Resolver = resolver_del_sistema,
        contexto_tls: ssl.SSLContext | None = None,
        caducidad_por_defecto: Callable[[], int] | None = None,
        consultar_txt: ConsultaTxt | None = None,
    ) -> None:
        self._db = database
        self._audit = audit
        self._gate = gate
        self._clock = clock
        self._repo = RepositorioPruebas(database)
        self._config_dir = config_dir / "pruebas"
        self._reports_dir = reports_dir / "pruebas"
        self._version = platform_version
        # Copia del entorno al crear el servicio: las credenciales se leen de aquí y no se guardan.
        self._entorno: dict[str, str] = dict(os.environ) if entorno is None else dict(entorno)
        # `contexto_tls` solo lo usan las pruebas, para confiar en una autoridad de laboratorio.
        self._resolver = resolver
        self._contexto_tls = contexto_tls
        self._caducidad_por_defecto: Callable[[], int] = caducidad_por_defecto or (
            lambda: CADUCIDAD_POR_DEFECTO_DIAS
        )
        # Consulta TXT del DNS. Las pruebas la sustituyen: no se consulta DNS real en ellas.
        self._consultar_txt: ConsultaTxt = consultar_txt or consultar_txt_del_sistema
        self._cerrojo = threading.Lock()
        # Ejecuciones vivas en este proceso. La recuperación no las toca.

    # ----- Objetivos permitidos -------------------------------------------------------------

    def registrar_objetivo(
        self,
        token: str,
        origen: str,
        *,
        confirmed: bool,
        autorizacion: str | None = None,
        declaracion: DeclaracionAutorizacion | None = None,
    ) -> dict[str, object]:
        """Registra un origen como objetivo. Exige la autorización de su propietario. Si el nombre resuelve
        a direcciones públicas, exige además una declaración de autorización con referencia y motivo. La
        verificación técnica no se hace aquí: cada ejecución la exige (ver `verificar_autorizacion`)."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            origen_normalizado = normalizar_origen(origen)
            normalizado = origen_normalizado.texto
            texto_autorizacion = _autorizacion(autorizacion)
            datos = None if declaracion is None else self._validar_declaracion(declaracion)
            direcciones = self._resolver_objetivo(origen_normalizado)
            if direcciones is not None:
                publicas = direcciones_publicas(direcciones)
                if publicas and datos is None:
                    raise PoliticaDestinoError(
                        "destino público: "
                        + ", ".join(sorted(publicas))
                        + ". Declare la autorización del objetivo: referencia y motivo"
                    )
                # En el registro solo se comprueba que las direcciones son admisibles. Las públicas se
                # verifican en cada ejecución, cuando la resolución es la que de verdad se usa.
                evaluar(direcciones, publicas_verificadas=publicas)
            ahora = self._clock()
            with self._db.transaction() as conexion:
                self._repo.registrar_objetivo(conexion, normalizado, usuario, to_iso(ahora))
                self._audit.record(
                    "pruebas.objetivo_registrado",
                    {"origen": normalizado, "autorizacion": texto_autorizacion},
                    conexion,
                    actor=usuario,
                )
                if datos is not None:
                    self._declarar(conexion, normalizado, datos, usuario, ahora)
            return {
                "origen": normalizado,
                "registrado_en": to_iso(ahora),
                "registrado_por": usuario,
                "autorizacion_declarada": datos is not None,
            }

        return self._gate.run(token, HTTP_TARGET_PERMISSION, operacion, confirmed=confirmed)

    def declarar_autorizacion(
        self,
        token: str,
        origen: str,
        declaracion: DeclaracionAutorizacion,
        *,
        confirmed: bool,
    ) -> dict[str, object]:
        """Declara una autorización para un objetivo ya registrado. Cada declaración nueva necesita su propia
        verificación técnica: la anterior no se traslada, aunque siga vigente en el tiempo."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            normalizado = normalizar_origen(origen).texto
            if normalizado not in self._repo.objetivos_registrados():
                raise ValidationError("el objetivo no está registrado")
            datos = self._validar_declaracion(declaracion)
            with self._db.transaction() as conexion:
                registro = self._declarar(conexion, normalizado, datos, usuario, self._clock())
            return registro

        return self._gate.run(token, HTTP_TARGET_PERMISSION, operacion, confirmed=confirmed)

    def revocar_autorizacion(
        self,
        token: str,
        origen: str,
        motivo: str,
        *,
        confirmed: bool,
    ) -> dict[str, object]:
        """Revoca la declaración vigente del objetivo. La política se comprueba en cada petición, así que las
        siguientes peticiones de una ejecución en curso se detienen. Una declaración nueva necesita verificación."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            normalizado = normalizar_origen(origen).texto
            if normalizado not in self._repo.objetivos_registrados():
                raise ValidationError("el objetivo no está registrado")
            texto = _motivo_autorizacion(motivo)
            ahora = to_iso(self._clock())
            with self._db.transaction() as conexion:
                # Las comprobaciones van dentro de la transacción: dos revocaciones simultáneas no pueden pasar
                # las dos la comprobación de "ya revocada". Un rechazo aquí no escribe nada.
                declaracion = self._repo.declaracion_mas_reciente(normalizado)
                if declaracion is None:
                    raise ValidationError("el objetivo no tiene autorización que revocar")
                if self._repo.revocada(declaracion.id):
                    raise ValidationError("la autorización ya está revocada")
                # Si la declaración ya caducó, la caducidad queda anotada antes que la revocación.
                self._observar_caducidad(conexion, declaracion, ahora, usuario)
                self._repo.insertar_revocacion(
                    conexion,
                    autorizacion_id=declaracion.id,
                    motivo=texto,
                    revocada_por=usuario,
                    revocada_en=ahora,
                )
                self._audit.record(
                    "pruebas.autorizacion_revocada",
                    {"origen": normalizado, "autorizacion_id": declaracion.id, "motivo": texto},
                    conexion,
                    actor=usuario,
                )
            return {
                "origen": normalizado,
                "autorizacion_id": declaracion.id,
                "revocada_por": usuario,
                "revocada_en": ahora,
            }

        return self._gate.run(token, HTTP_TARGET_PERMISSION, operacion, confirmed=confirmed)

    def estado_autorizacion(self, token: str, origen: str) -> dict[str, object]:
        """Estado actual de la autorización de un objetivo: declaración, revocación y verificación."""

        def operacion() -> dict[str, object]:
            normalizado = normalizar_origen(origen).texto
            if normalizado not in self._repo.objetivos_registrados():
                raise ValidationError("el objetivo no está registrado")
            return _describir_estado(normalizado, self._estado_autorizacion_de(normalizado))

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def estados_autorizacion(self, token: str) -> list[dict[str, object]]:
        """Estado de la autorización de cada objetivo registrado, para la vista de objetivos."""

        def operacion() -> list[dict[str, object]]:
            return [
                _describir_estado(origen, self._estado_autorizacion_de(origen))
                for origen in sorted(self._repo.objetivos_registrados())
            ]

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def separar_destino(self, token: str, texto: str) -> dict[str, object]:
        """Separa una URL completa en el origen que se registra y en la ruta, que se indica aparte.
        Solo analiza el texto: no resuelve ni contacta nada."""

        def operacion() -> dict[str, object]:
            origen, ruta = separar_url(texto)
            return {"origen": origen.texto, "ruta": ruta}

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def iniciar_verificacion(
        self,
        token: str,
        origen: str,
        metodo: str,
        *,
        confirmed: bool,
    ) -> dict[str, object]:
        """Crea un desafío para la declaración vigente y devuelve sus instrucciones. No contacta el objetivo.
        El token se devuelve solo en esta respuesta: el sistema guarda su huella. Caduca en 24 horas."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            origen_normalizado = normalizar_origen(origen)
            normalizado = origen_normalizado.texto
            if normalizado not in self._repo.objetivos_registrados():
                raise ValidationError("el objetivo no está registrado")
            validar_metodo(metodo, origen_normalizado)
            estado = self._estado_autorizacion_de(normalizado)
            declaracion = estado.declaracion
            if declaracion is None or estado.estado not in _ESTADOS_VERIFICABLES:
                self._registrar_caducidad_si_procede(declaracion, usuario)
                raise ValidationError("no se puede verificar: " + estado.motivo)
            secreto = nuevo_token()
            ahora = self._clock()
            desafio_id = str(uuid.uuid4())
            expira = to_iso(ahora + CADUCIDAD_DESAFIO)
            with self._db.transaction() as conexion:
                self._repo.insertar_desafio(
                    conexion,
                    id_=desafio_id,
                    autorizacion_id=declaracion.id,
                    metodo=metodo,
                    huella_token=huella(secreto),
                    creado_por=usuario,
                    creado_en=to_iso(ahora),
                    expira_en=expira,
                )
                self._audit.record(
                    "pruebas.verificacion_iniciada",
                    {
                        "origen": normalizado,
                        "desafio_id": desafio_id,
                        "metodo": metodo,
                        "expira_en": expira,
                    },
                    conexion,
                    actor=usuario,
                )
            return {
                "origen": normalizado,
                "desafio_id": desafio_id,
                "metodo": metodo,
                "expira_en": expira,
                "instrucciones": instrucciones(metodo, origen_normalizado, secreto),
            }

        return self._gate.run(token, HTTP_TARGET_PERMISSION, operacion, confirmed=confirmed)

    def completar_verificacion(
        self,
        token: str,
        origen: str,
        desafio_id: str,
        *,
        confirmed: bool,
        contacto_confirmado: bool = False,
    ) -> dict[str, object]:
        """Comprueba el desafío y, si se cumple, registra la verificación. Un desafío se consume con su primera
        verificación correcta. Un intento fallido queda auditado y no lo consume. La verificación por HTTP
        contacta el objetivo: sin `contacto_confirmado` no se abre ninguna conexión."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            origen_normalizado = normalizar_origen(origen)
            normalizado = origen_normalizado.texto
            if normalizado not in self._repo.objetivos_registrados():
                raise ValidationError("el objetivo no está registrado")
            desafio = self._repo.desafio(desafio_id)
            if desafio is None:
                raise ValidationError("el desafío de verificación no existe")
            if desafio.expira_en <= to_iso(self._clock()):
                raise ValidationError(
                    "el desafío de verificación caducó: inicie una verificación nueva"
                )
            if self._repo.desafio_consumido(desafio.id):
                raise ValidationError("el desafío de verificación ya se usó")
            estado = self._estado_autorizacion_de(normalizado)
            declaracion = estado.declaracion
            if declaracion is None or estado.estado not in _ESTADOS_VERIFICABLES:
                self._registrar_caducidad_si_procede(declaracion, usuario)
                raise ValidationError("no se puede verificar: " + estado.motivo)
            if declaracion.id != desafio.autorizacion_id:
                raise ValidationError(
                    "el desafío no corresponde a la declaración vigente: inicie una verificación nueva"
                )
            if desafio.metodo == METODO_HTTP and not contacto_confirmado:
                raise ValidationError(
                    "la verificación por HTTP contacta el objetivo: confirme el contacto para continuar"
                )
            try:
                if desafio.metodo == METODO_DNS:
                    direcciones = self._comprobar_dns(origen_normalizado, desafio)
                else:
                    direcciones = self._comprobar_http(origen_normalizado, desafio)
            except VerificacionFallida as exc:
                self._registrar_fallo_verificacion(normalizado, desafio, usuario, str(exc))
                raise
            verificacion_id = str(uuid.uuid4())
            ahora = to_iso(self._clock())
            try:
                with self._db.transaction() as conexion:
                    self._repo.insertar_verificacion(
                        conexion,
                        id_=verificacion_id,
                        autorizacion_id=declaracion.id,
                        metodo=desafio.metodo,
                        direcciones=direcciones,
                        verificada_por=usuario,
                        verificada_en=ahora,
                    )
                    self._repo.insertar_uso_desafio(
                        conexion, verificacion_id=verificacion_id, desafio_id=desafio.id
                    )
                    self._audit.record(
                        "pruebas.autorizacion_verificada",
                        {
                            "origen": normalizado,
                            "autorizacion_id": declaracion.id,
                            "verificacion_id": verificacion_id,
                            "desafio_id": desafio.id,
                            "metodo": desafio.metodo,
                            "direcciones": ",".join(sorted(direcciones)),
                        },
                        conexion,
                        actor=usuario,
                    )
            except sqlite3.IntegrityError as exc:
                # Otra petición consumió el mismo desafío entre la comprobación y la escritura.
                raise ValidationError("el desafío de verificación ya se usó") from exc
            return {
                "origen": normalizado,
                "autorizacion_id": declaracion.id,
                "desafio_id": desafio.id,
                "metodo": desafio.metodo,
                "direcciones": sorted(direcciones),
                "verificada_por": usuario,
                "verificada_en": ahora,
            }

        return self._gate.run(token, HTTP_TARGET_PERMISSION, operacion, confirmed=confirmed)

    def _direcciones_verificables(self, origen: Origen) -> frozenset[str]:
        """Direcciones admisibles del nombre en este momento. La política de destinos (sin excepciones) se aplica
        aquí: una dirección no admisible detiene la verificación antes de cualquier contacto."""
        try:
            direcciones = self._resolver(origen.host, origen.puerto)
        except OSError:
            raise VerificacionFallida("el objetivo no resuelve en este momento") from None
        # Las direcciones públicas se aceptan solo porque el contacto ya está confirmado. Sin verificación
        # previa, ninguna ejecución las usa: la verificación queda registrada aparte.
        evaluar(direcciones, publicas_verificadas=direcciones_publicas(direcciones))
        return direcciones

    def _comprobar_dns(self, origen: Origen, desafio: Desafio) -> frozenset[str]:
        """Control del nombre: consulta TXT al DNS. No contacta el objetivo."""
        direcciones = self._direcciones_verificables(origen)
        if not coincide_txt(self._consultar_txt(nombre_dns(origen.host)), desafio.huella_token):
            raise VerificacionFallida("no se encontró el registro TXT de verificación en el DNS")
        return direcciones

    def _comprobar_http(self, origen: Origen, desafio: Desafio) -> frozenset[str]:
        """Control del objetivo: cada dirección admisible del nombre sirve el token por HTTPS. Sin redirecciones."""
        direcciones = self._direcciones_verificables(origen)
        limites = cargar_limites(self._config_dir)
        autoridad = contexto_para(origen.texto, cargar_autoridades(self._config_dir))
        contexto = autoridad if autoridad is not None else self._contexto_tls
        for direccion in sorted(direcciones):
            # Cada dirección se contacta fijada a sí misma: el cliente no puede elegir otra.
            cliente = ClienteHttp(
                origen, limites.timeout_s, resolver=_fijada(direccion), contexto_tls=contexto
            )
            cliente.fijar_direcciones()
            respuesta = cliente.enviar("GET", RUTA_VERIFICACION, None, Sesion())
            if respuesta.error is not None:
                raise VerificacionFallida(
                    f"el objetivo no respondió en {direccion}: {respuesta.error}"
                )
            if 300 <= respuesta.codigo < 400:
                raise VerificacionFallida(
                    "la ruta de verificación redirige: debe responder directamente, sin redirección"
                )
            if respuesta.codigo != 200:
                raise VerificacionFallida(
                    f"la ruta de verificación respondió {respuesta.codigo}, no 200"
                )
            if not coincide_cuerpo(respuesta.cuerpo, desafio.huella_token):
                raise VerificacionFallida(
                    "el contenido de la ruta de verificación no coincide con el desafío"
                )
        # Si el nombre cambió de dirección durante la comprobación, lo comprobado ya no describe el objetivo.
        try:
            actuales = self._resolver(origen.host, origen.puerto)
        except OSError:
            raise VerificacionFallida(
                "el objetivo dejó de resolver durante la verificación"
            ) from None
        if actuales != direcciones:
            raise VerificacionFallida(
                "el nombre cambió de dirección durante la verificación: repita la verificación"
            )
        return direcciones

    def _registrar_fallo_verificacion(
        self, origen: str, desafio: Desafio, usuario: str, motivo: str
    ) -> None:
        with self._db.transaction() as conexion:
            self._audit.record(
                "pruebas.verificacion_fallida",
                {
                    "origen": origen,
                    "desafio_id": desafio.id,
                    "metodo": desafio.metodo,
                    "motivo": motivo,
                },
                conexion,
                actor=usuario,
            )

    def _validar_declaracion(self, declaracion: DeclaracionAutorizacion) -> _DatosDeclaracion:
        return _DatosDeclaracion(
            referencia=validar_referencia(declaracion.referencia),
            motivo=_motivo_autorizacion(declaracion.motivo),
            dias=validar_caducidad(declaracion.dias, por_defecto=self._caducidad_por_defecto()),
            evidencia_sha256=validar_evidencia(declaracion.evidencia_sha256),
        )

    def _declarar(
        self,
        conexion: sqlite3.Connection,
        origen: str,
        datos: _DatosDeclaracion,
        usuario: str,
        ahora: datetime,
    ) -> dict[str, object]:
        id_ = str(uuid.uuid4())
        declarada = to_iso(ahora)
        expira = to_iso(ahora + timedelta(days=datos.dias))
        self._repo.insertar_declaracion(
            conexion,
            id_=id_,
            origen=origen,
            referencia=datos.referencia,
            motivo=datos.motivo,
            declarada_por=usuario,
            declarada_en=declarada,
            expira_en=expira,
            evidencia_sha256=datos.evidencia_sha256,
        )
        evento: dict[str, object] = {
            "origen": origen,
            "autorizacion_id": id_,
            "expira_en": expira,
            "referencia": datos.referencia,
            "motivo": datos.motivo,
        }
        if datos.evidencia_sha256 is not None:
            evento["evidencia_sha256"] = datos.evidencia_sha256
        self._audit.record("pruebas.autorizacion_declarada", evento, conexion, actor=usuario)
        return {
            "origen": origen,
            "autorizacion_id": id_,
            "declarada_por": usuario,
            "declarada_en": declarada,
            "expira_en": expira,
            "referencia": datos.referencia,
            "evidencia_sha256": datos.evidencia_sha256,
        }

    def _estado_autorizacion_de(self, origen: str) -> EstadoAutorizacion:
        ahora = to_iso(self._clock())
        declaracion = self._repo.declaracion_mas_reciente(origen)
        if declaracion is None:
            return evaluar_estado(None, False, None, ahora)
        revocada = self._repo.revocada(declaracion.id)
        verificacion = self._repo.verificacion_mas_reciente(declaracion.id)
        return evaluar_estado(declaracion, revocada, verificacion, ahora)

    def _resolver_objetivo(self, origen: Origen) -> frozenset[str] | None:
        """Direcciones del origen en este momento, o None si el nombre no resuelve."""
        try:
            return self._resolver(origen.host, origen.puerto)
        except OSError:
            return None

    def objetivos(self, token: str) -> list[dict[str, object]]:
        return self._gate.run(token, HTTP_READ_PERMISSION, self._repo.objetivos)

    # ----- Descubrimiento de formularios ----------------------------------------------------

    def descubrir_formulario(self, token: str, url: str, *, confirmed: bool) -> dict[str, object]:
        """Lee una página de un objetivo registrado con una única petición GET y describe sus formularios.

        No envía credenciales ni valores de campos. El destino debe pertenecer a un objetivo
        registrado y pasa por la política de destinos. Deja un evento de auditoría con el resultado.
        Es una ejecución, así que exige confirmación y reautenticación reciente.
        """
        usuario = self._gate.username_for(token)

        def operacion() -> dict[str, object]:
            origen, ruta = separar_url(url)
            if not esta_permitido(origen, self._repo.objetivos_registrados()):
                raise AuthorizationError(_texto_no_registrado(origen))
            cliente = self._cliente(origen, cargar_limites(self._config_dir), usuario)
            cliente.fijar_direcciones()
            respuesta = cliente.enviar("GET", ruta, None, Sesion())
            pagina = (
                analizar_pagina(respuesta.cuerpo, f"{origen.texto}{ruta}")
                if respuesta.error is None
                else None
            )
            desafios = list(pagina.desafios) if pagina is not None else []
            formularios = pagina.formularios if pagina is not None else ()
            self._audit.record(
                "pruebas.formulario_descubierto",
                {
                    "origen": origen.texto,
                    "codigo": respuesta.codigo,
                    "formularios": len(formularios),
                    "desafios": desafios,
                    "error": respuesta.error or "",
                },
                company_id=PLATFORM_COMPANY,
                actor=usuario,
            )
            return {
                "url": f"{origen.texto}{ruta}",
                "codigo_http": respuesta.codigo,
                "duracion_ms": respuesta.duracion_ms,
                "ubicacion": respuesta.ubicacion,
                "tipo_contenido": respuesta.tipo_contenido,
                "error": respuesta.error,
                "cabeceras_de_seguridad": dict(respuesta.seguridad),
                "cookies": [
                    {
                        "nombre": cookie.nombre,
                        "httponly": cookie.httponly,
                        "secure": cookie.secure,
                        "samesite": cookie.samesite,
                    }
                    for cookie in respuesta.cookies
                ],
                "desafios": desafios,
                "formularios": [_formulario_hallado(f) for f in formularios],
                "nota": NOTA_DESCUBRIMIENTO,
            }

        return self._gate.run(token, HTTP_RUN_PERMISSION, operacion, confirmed=confirmed)

    # ----- Configuración: formularios, cuentas y límites (solo lectura) ----------------------

    def formularios(self, token: str) -> list[dict[str, object]]:
        def operacion() -> list[dict[str, object]]:
            return [_resumen_formulario(f) for f in cargar_formularios(self._config_dir).values()]

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def formulario(self, token: str, formulario_id: str) -> dict[str, object]:
        return self._gate.run(
            token,
            HTTP_READ_PERMISSION,
            lambda: _detalle_formulario(self._formulario(formulario_id)),
        )

    def previsualizar_formulario(
        self, token: str, datos: Mapping[str, object]
    ) -> dict[str, object]:
        """Describe las solicitudes que enviaría un formulario sin enviar ninguna."""

        def operacion() -> dict[str, object]:
            return editor.previsualizar(formulario_desde_datos(datos, "formulario"))

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def guardar_formulario(
        self, token: str, datos: Mapping[str, object], *, modo: str, confirmed: bool
    ) -> dict[str, object]:
        """Crea o edita un formulario. Copia el archivo anterior y deja un evento de auditoría."""

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            # Escritura, evento y compensación van con el mismo bloqueo: otro guardado no se intercala entre
            # el cambio del archivo y su evento, ni entre un fallo y su reversión.
            with editor.bloqueo(self._config_dir):
                resultado = editor.guardar(self._config_dir, datos, modo)
                try:
                    with self._db.transaction() as conexion:
                        self._audit.record(
                            "pruebas.formulario_guardado",
                            {
                                "formulario": resultado.formulario_id,
                                "accion": resultado.accion,
                                "respaldo": resultado.respaldo or "",
                                "huella_anterior": resultado.huella_anterior,
                                "huella_nueva": resultado.huella_nueva,
                            },
                            conexion,
                            actor=usuario,
                        )
                except BaseException:
                    # El archivo ya cambió y el evento no se registró: sin compensar quedaría un cambio sin
                    # rastro. Si la compensación también falla, se dice con claridad qué revisar.
                    try:
                        editor.deshacer(self._config_dir, resultado)
                    except BaseException as fallo:
                        raise StorageError(
                            "el formulario cambió pero no se pudo registrar ni revertir: revise "
                            f"{ARCHIVO_FORMULARIOS} y la copia {resultado.respaldo or '(no había copia)'}"
                        ) from fallo
                    raise
            total = len(editor.copias(self._config_dir))
            resumen: dict[str, object] = {
                "formulario": resultado.formulario_id,
                "accion": resultado.accion,
                "respaldo": resultado.respaldo,
                "huella": resultado.huella_nueva,
                "copias": total,
            }
            if total >= editor.UMBRAL_COPIAS_AVISO:
                # Solo aviso: las copias históricas no se borran automáticamente.
                resumen["aviso"] = (
                    f"hay {total} copias de formularios en config/pruebas; revísalas y bórralas a mano "
                    "cuando ya no las necesites"
                )
            return resumen

        return self._gate.run(token, HTTP_FORM_PERMISSION, operacion, confirmed=confirmed)

    def politica(self, token: str, formulario_id: str) -> dict[str, object]:
        def operacion() -> dict[str, object]:
            formulario = self._formulario(formulario_id)
            return {
                "formulario": formulario.id,
                "identidad": list(formulario.longitudes.get(IDENTIDAD, (1, 254))),
                "contrasena": list(formulario.longitudes.get(CONTRASENA, (1, 256))),
                "fuente": "declarada en formularios.json; no se comprueba contra el objetivo",
            }

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def cuentas(self, token: str) -> list[dict[str, object]]:
        def operacion() -> list[dict[str, object]]:
            return [self._resumen_cuenta(c) for c in cargar_cuentas(self._config_dir).values()]

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def validar(self, token: str, formulario_id: str) -> list[dict[str, object]]:
        """Comprobaciones sin red: cuentas, variables de entorno, código MFA y token CSRF."""

        def operacion() -> list[dict[str, object]]:
            formulario = self._formulario(formulario_id)
            cuentas = list(cargar_cuentas(self._config_dir).values())
            controles: list[dict[str, object]] = [
                _control(
                    "cuentas-sinteticas",
                    bool(cuentas),
                    f"{len(cuentas)} cuenta(s) configurada(s)"
                    if cuentas
                    else "no hay cuentas sintéticas en cuentas.json",
                )
            ]
            faltan = sorted(
                {
                    c.variable_contrasena
                    for c in cuentas
                    if not self._entorno.get(c.variable_contrasena)
                }
            )
            controles.append(
                _control(
                    "contrasenas-en-entorno",
                    bool(cuentas) and not faltan,
                    "faltan variables: " + ", ".join(faltan)
                    if faltan
                    else "todas las variables de contraseña están definidas",
                )
            )
            if formulario.mfa is None:
                controles.append(_no_aplica("codigo-mfa", "el formulario no es de tipo MFA"))
            else:
                con_codigo = [
                    c for c in cuentas if c.variable_mfa and self._entorno.get(c.variable_mfa)
                ]
                controles.append(
                    _control(
                        "codigo-mfa",
                        bool(con_codigo),
                        "hay código MFA de prueba en el entorno"
                        if con_codigo
                        else "ninguna cuenta tiene código MFA definido en el entorno",
                    )
                )
            if formulario.csrf is None:
                controles.append(_no_aplica("csrf", "el formulario no declara token CSRF"))
            else:
                controles.append(
                    _control("csrf", True, f"token declarado en el campo '{formulario.csrf.campo}'")
                )
            return controles

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    def catalogo(self, token: str) -> dict[str, object]:
        return self._gate.run(
            token,
            HTTP_READ_PERMISSION,
            lambda: {"suites": dict(SUITES), "procedimientos": dict(PROCEDURES)},
        )

    # ----- Ejecución ------------------------------------------------------------------------

    def ejecutar_suite(
        self,
        token: Autoridad,
        *,
        suite: str,
        objetivo: str,
        formulario_id: str,
        cuentas: Sequence[str],
        confirmed: bool,
        cancelacion: threading.Event | None = None,
        al_abrir: Callable[[str], None] | None = None,
    ) -> dict[str, object]:
        return self._ejecutar(
            token,
            nombre=suite,
            al_abrir=al_abrir,
            procedimiento=False,
            objetivo=objetivo,
            formulario_id=formulario_id,
            cuentas=cuentas,
            confirmed=confirmed,
            cancelacion=cancelacion,
        )

    def validar_interactiva(
        self,
        token: str,
        *,
        objetivo: str,
        ruta: str,
        tipo_cuerpo: str,
        campos: Sequence[Mapping[str, object]],
        intentos: int,
        intervalo_s: float,
        tiempo_s: float,
        confirmed: bool,
    ) -> None:
        """Comprueba la petición antes de crear el trabajo: objetivo registrado, campos y límites, y guardián.
        No abre conexiones ni escribe auditoría: eso ocurre en el trabajo, con su propio núcleo."""

        def operacion() -> None:
            origen = normalizar_origen(objetivo)
            if not esta_permitido(origen, self._repo.objetivos_registrados()):
                raise AuthorizationError(_texto_no_registrado(origen))
            validar_peticion(
                origen,
                ruta=ruta,
                tipo_cuerpo=tipo_cuerpo,
                campos=campos,
                intentos=intentos,
                intervalo_s=intervalo_s,
                tiempo_s=tiempo_s,
            )

        self._gate.run(token, HTTP_RUN_PERMISSION, operacion, confirmed=confirmed)

    def interactiva(
        self,
        token: Autoridad,
        *,
        objetivo: str,
        ruta: str,
        tipo_cuerpo: str,
        campos: Sequence[Mapping[str, object]],
        intentos: int,
        intervalo_s: float,
        tiempo_s: float,
        confirmed: bool,
    ) -> SesionInteractiva:
        """Valida una petición interactiva y devuelve su sesión. No envía nada: comprobar y enviar son pasos
        posteriores de la sesión. Es una ejecución de pruebas: exige confirmación y reautenticación reciente."""
        usuario = self._gate.username_for(token)

        def operacion() -> SesionInteractiva:
            origen = normalizar_origen(objetivo)
            if not esta_permitido(origen, self._repo.objetivos_registrados()):
                raise AuthorizationError(_texto_no_registrado(origen))
            peticion = validar_peticion(
                origen,
                ruta=ruta,
                tipo_cuerpo=tipo_cuerpo,
                campos=campos,
                intentos=intentos,
                intervalo_s=intervalo_s,
                tiempo_s=tiempo_s,
            )
            cliente = self._cliente(
                origen, dataclasses.replace(Limites(), timeout_s=tiempo_s), usuario
            )
            # Igual que una ejecución: un objetivo que no resuelve no es válido, y la política de destinos se aplica aquí.
            cliente.fijar_direcciones()

            def registrar(tipo: str, datos: dict[str, object]) -> None:
                self._audit.record(tipo, datos, company_id=PLATFORM_COMPANY, actor=usuario)

            sesion = SesionInteractiva(
                peticion, cliente, registrar, revalidar=self._revalidador(token)
            )
            registrar(
                "pruebas.interactiva_iniciada",
                {
                    "sesion": sesion.id,
                    "origen": origen.texto,
                    "tipo_cuerpo": tipo_cuerpo,
                    "campos": len(campos),
                },
            )
            return sesion

        return self._gate.run(token, HTTP_RUN_PERMISSION, operacion, confirmed=confirmed)

    def ejecutar_procedimiento(
        self,
        token: Autoridad,
        *,
        nombre: str,
        objetivo: str,
        formulario_id: str,
        cuenta: str,
        confirmed: bool,
        cancelacion: threading.Event | None = None,
        al_abrir: Callable[[str], None] | None = None,
    ) -> dict[str, object]:
        return self._ejecutar(
            token,
            nombre=nombre,
            al_abrir=al_abrir,
            procedimiento=True,
            objetivo=objetivo,
            formulario_id=formulario_id,
            cuentas=[cuenta],
            confirmed=confirmed,
            cancelacion=cancelacion,
        )

    def recuperar_interrumpidas(self, token: str, *, confirmed: bool) -> list[dict[str, object]]:
        """Cierra las ejecuciones que quedaron en curso porque el proceso se detuvo antes de cerrarlas.

        No borra nada: conserva los resultados ya persistidos y las solicitudes registradas hasta el
        último resultado. Cada ejecución recuperada queda cancelada con motivo `interrumpida_recuperada`
        y deja un evento de auditoría. Las ejecuciones vivas en este proceso no se tocan.
        """

        def operacion() -> list[dict[str, object]]:
            usuario = self._gate.username_for(token)
            with self._cerrojo:
                vivas = set(_EJECUCIONES_VIVAS)
            recuperadas: list[dict[str, object]] = []
            limite = to_iso(self._clock() - timedelta(seconds=ARRENDAMIENTO_SEGUNDOS))
            for run_id, solicitudes in self._repo.ejecuciones_en_curso():
                if run_id in vivas:
                    continue
                with self._db.transaction() as conexion:
                    # El arrendamiento se lee dentro de la transacción de escritura: si otro proceso
                    # lo renueva después de la lista, la ejecución sigue viva y no se cierra.
                    renovada = self._repo.arrendamiento(conexion, run_id)
                    if renovada is not None and renovada >= limite:
                        continue
                    conteos = self._repo.conteo_resultados(conexion, run_id)
                    self._repo.cerrar_ejecucion(
                        conexion,
                        run_id=run_id,
                        estado="cancelada",
                        terminado_en=to_iso(self._clock()),
                        solicitudes=solicitudes,
                        motivo="interrumpida_recuperada",
                    )
                    self._audit.record(
                        "pruebas.ejecucion_recuperada",
                        {
                            "run_id": run_id,
                            "resultados": sum(conteos.values()),
                            "solicitudes": solicitudes,
                        },
                        conexion,
                        actor=usuario,
                    )
                recuperadas.append(
                    {
                        "run_id": run_id,
                        "resultados": sum(conteos.values()),
                        "solicitudes": solicitudes,
                    }
                )
            return recuperadas

        return self._gate.run(token, HTTP_RUN_PERMISSION, operacion, confirmed=confirmed)

    def validar_plan(
        self,
        token: str,
        *,
        tipo: str,
        nombre: str,
        objetivo: str,
        formulario_id: str,
        cuentas: Sequence[str],
        confirmed: bool,
    ) -> dict[str, object]:
        """Valida un plan completo sin abrir ejecución ni enviar solicitudes.

        El permiso, la confirmación y la reautenticación se comprueban antes que el contenido del
        plan: quien no puede ejecutar no recibe ninguna información sobre si el plan sería válido.
        Después se aplican las mismas reglas que una ejecución real. No resuelve DNS ni abre
        conexiones: eso ocurre al iniciar la ejecución.
        """
        if tipo not in ("suite", "procedimiento"):
            raise ValidationError("el tipo de plan debe ser «suite» o «procedimiento»")
        self._gate.check(token, HTTP_RUN_PERMISSION, confirmed=confirmed)
        plan = self._plan_validado(
            procedimiento=tipo == "procedimiento",
            nombre=nombre,
            objetivo=objetivo,
            formulario_id=formulario_id,
            cuentas=cuentas,
        )
        return {
            "origen": plan.origen.texto,
            "formulario": plan.formulario.id,
            "cuentas": [c.id for c in plan.seleccion],
            "casos": len(plan.casos),
        }

    def comprobar_ejecucion(self, token: str, *, confirmed: bool) -> None:
        """Comprueba permiso, confirmación y reautenticación de una ejecución sin iniciarla."""
        self._gate.check(token, HTTP_RUN_PERMISSION, confirmed=confirmed)

    def comprobar_objetivo(self, token: str, *, confirmed: bool) -> None:
        """Comprueba permiso, confirmación y reautenticación de un alta de objetivo sin registrarlo."""
        self._gate.check(token, HTTP_TARGET_PERMISSION, confirmed=confirmed)

    def historial(self, token: str, limite: int = 20) -> list[dict[str, object]]:
        if not 1 <= limite <= MAX_HISTORIAL:
            raise ValidationError(f"el límite del historial debe estar entre 1 y {MAX_HISTORIAL}")
        return self._gate.run(token, HTTP_READ_PERMISSION, lambda: self._repo.ejecuciones(limite))

    def inspeccionar(self, token: str, run_id: str) -> dict[str, object]:
        def operacion() -> dict[str, object]:
            return self._ejecucion_o_error(run_id)

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    # ----- Informes -------------------------------------------------------------------------

    def exportar(self, token: str, run_id: str, formato: str) -> dict[str, object]:
        if formato not in FORMATOS:
            raise ValidationError(f"formato no admitido; use uno de: {', '.join(FORMATOS)}")

        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            ejecucion = self._ejecucion_o_error(run_id)
            if ejecucion["estado"] == "en_curso":
                raise ValidationError("la ejecución sigue en curso; no se exporta todavía")
            generado = to_iso(self._clock())
            meta = {
                "solicitado_por": usuario,
                "generado_en": generado,
                "version_plataforma": self._version,
            }
            contenido = renderizar(ejecucion, meta, formato)
            digest = sha256_bytes(contenido)
            export_id = str(uuid.uuid4())
            relativa = f"{run_id}-{export_id}.{formato}"
            destino = self._reports_dir / relativa
            # Carpeta solo del propietario (en POSIX). En Windows el modo se ignora: no se afirma nada allí.
            destino.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_write_bytes(destino, contenido)
            try:
                self._registrar_exportacion_en_db(
                    export_id, run_id, formato, usuario, relativa, digest, contenido, generado
                )
            except BaseException:
                # Sin registro no debe quedar un archivo huérfano. El nombre tiene un UUID nuevo, así
                # que el archivo es el que acabamos de escribir.
                destino.unlink(missing_ok=True)
                raise
            return {
                "id": export_id,
                "run_id": run_id,
                "formato": formato,
                "ruta": str(destino),
                "sha256": digest,
                "tamano_bytes": len(contenido),
            }

        return self._gate.run(token, HTTP_EXPORT_PERMISSION, operacion)

    def _registrar_exportacion_en_db(
        self,
        export_id: str,
        run_id: str,
        formato: str,
        usuario: str,
        relativa: str,
        digest: str,
        contenido: bytes,
        generado: str,
    ) -> None:
        with self._db.transaction() as conexion:
            self._repo.registrar_exportacion(
                conexion,
                export_id=export_id,
                run_id=run_id,
                formato=formato,
                usuario=usuario,
                ruta_relativa=relativa,
                sha256=digest,
                tamano=len(contenido),
                creado_en=generado,
            )
            self._audit.record(
                "pruebas.informe_exportado",
                {"run_id": run_id, "formato": formato, "sha256": digest},
                conexion,
                actor=usuario,
            )

    def verificar_informes(self, token: str) -> list[dict[str, object]]:
        """Estado de cada informe exportado: correcto, alterado, faltante o fuera de la carpeta."""

        def operacion() -> list[dict[str, object]]:
            raiz = self._reports_dir.resolve()
            resultados: list[dict[str, object]] = []
            for exportacion in self._repo.exportaciones():
                ruta = (raiz / str(exportacion["ruta"])).resolve()
                if not ruta.is_relative_to(raiz):
                    estado = "fuera_de_carpeta"
                elif not ruta.is_file():
                    estado = "faltante"
                else:
                    contenido = ruta.read_bytes()
                    registrado_ok = (
                        sha256_bytes(contenido) == exportacion["sha256"]
                        and len(contenido) == exportacion["tamano_bytes"]
                    )
                    estado = "correcto" if registrado_ok else "alterado"
                resultados.append({**exportacion, "estado": estado})
            return resultados

        return self._gate.run(token, HTTP_READ_PERMISSION, operacion)

    # ----- Internos -------------------------------------------------------------------------

    def _plan_validado(
        self,
        *,
        procedimiento: bool,
        nombre: str,
        objetivo: str,
        formulario_id: str,
        cuentas: Sequence[str],
    ) -> _Plan:
        """Aplica las reglas de un plan sin abrir ejecución. Lo usan la validación previa y la ejecución."""
        if procedimiento:
            if nombre not in PROCEDIMIENTOS:
                opciones = ", ".join(sorted(PROCEDIMIENTOS))
                raise ValidationError(f"procedimiento no conocido; use uno de: {opciones}")
            if len(cuentas) != 1:
                raise ValidationError("este procedimiento usa una sola cuenta")
        else:
            suites_que_componen(nombre)
        origen = normalizar_origen(objetivo)
        if not esta_permitido(origen, self._repo.objetivos_registrados()):
            raise AuthorizationError(_texto_no_registrado(origen))
        formulario = self._formulario(formulario_id)
        limites = cargar_limites(self._config_dir)
        seleccion = self._seleccion(cuentas, limites)
        for cuenta in seleccion:
            if self._repo.es_cuenta_de_plataforma(cuenta.usuario):
                raise ValidationError(
                    f"la cuenta '{cuenta.id}' coincide con una cuenta de la plataforma"
                )
        credenciales = resolver_credenciales(
            seleccion, self._entorno, con_mfa=procedimiento and nombre == "mfa"
        )
        casos: list[Caso] = []
        if not procedimiento:
            casos = generar_casos(
                nombre,
                _con_marcador_mfa(formulario),
                [(c.id, credenciales[c.id]) for c in seleccion],
            )
        return _Plan(
            origen=origen,
            formulario=formulario,
            limites=limites,
            seleccion=seleccion,
            credenciales=credenciales,
            casos=casos,
        )

    def _ejecutar(
        self,
        token: Autoridad,
        *,
        nombre: str,
        procedimiento: bool,
        objetivo: str,
        formulario_id: str,
        cuentas: Sequence[str],
        confirmed: bool,
        cancelacion: threading.Event | None,
        al_abrir: Callable[[str], None] | None = None,
    ) -> dict[str, object]:
        def operacion() -> dict[str, object]:
            usuario = self._gate.username_for(token)
            plan = self._plan_validado(
                procedimiento=procedimiento,
                nombre=nombre,
                objetivo=objetivo,
                formulario_id=formulario_id,
                cuentas=cuentas,
            )
            origen = plan.origen
            formulario = plan.formulario
            limites = plan.limites
            seleccion = plan.seleccion
            credenciales = plan.credenciales
            casos = plan.casos
            # Un objetivo que no resuelve no es un plan válido: se comprueba antes de abrir nada.
            cliente = self._cliente(origen, limites, usuario)
            cliente.fijar_direcciones()

            publicas_en_ejecucion = direcciones_publicas(cliente.direcciones)
            run_id = str(uuid.uuid4())
            iniciado = to_iso(self._clock())
            planificados = len(casos)
            rechazo = self._abrir_ejecucion(
                run_id=run_id,
                suite=nombre,
                origen=origen,
                formulario_id=formulario.id,
                usuario=usuario,
                iniciado=iniciado,
                casos=planificados,
                publicas=publicas_en_ejecucion,
            )
            if rechazo is not None:
                raise rechazo
            with _CERROJO_VIVAS:
                _EJECUCIONES_VIVAS.add(run_id)
            if al_abrir is not None:
                al_abrir(run_id)
            latido = _Latido(self._db.path, run_id, self._clock)
            latido.iniciar()
            try:
                presupuesto = Presupuesto(limites.max_solicitudes)
                cancelacion_activa = cancelacion if cancelacion is not None else threading.Event()
                sumidero = _Sumidero(self._db, self._repo, run_id, presupuesto)
                try:
                    contexto = Contexto(
                        cliente=cliente,
                        limites=limites,
                        presupuesto=presupuesto,
                        cancelacion=cancelacion_activa,
                        sumidero=sumidero,
                        revalidar=self._revalidador(token),
                        cerrar_conexion_del_hilo=self._db.cerrar_conexion_del_hilo,
                    )
                    if procedimiento:
                        primera = seleccion[0]
                        resultados = PROCEDIMIENTOS[nombre](
                            contexto, formulario, credenciales[primera.id], primera.id
                        )
                        sumidero.completar(resultados)
                    else:
                        ejecutar_casos(casos, contexto)
                except BaseException as exc:
                    # Un fallo a mitad cierra la ejecución como cancelada, nunca en curso. Los
                    # resultados ya recibidos están persistidos; los casos sin resultado se registran.
                    motivo = _motivo_de_cierre(exc, cancelacion_activa)
                    if not procedimiento:
                        sumidero.completar_no_registrados(casos, motivo)
                    self._cerrar(run_id, usuario, "cancelada", presupuesto.usadas, motivo)
                    raise
                motivo_final = "cancelada_por_operador" if cancelacion_activa.is_set() else None
                estado = "cancelada" if motivo_final is not None else "completada"
                self._cerrar(run_id, usuario, estado, presupuesto.usadas, motivo_final)
                return self._ejecucion_o_error(run_id)
            finally:
                latido.detener()
                with _CERROJO_VIVAS:
                    _EJECUCIONES_VIVAS.discard(run_id)

        return self._gate.run(
            token,
            HTTP_RUN_PERMISSION,
            operacion,
            confirmed=confirmed,
        )

    def _revalidador(self, token: Autoridad) -> Callable[[], None] | None:
        """Con credencial de trabajo, cada petición revalida la credencial. Con sesión no hace falta: la sesión
        se valida al iniciar la operación y no se vuelve a consultar durante la ejecución."""
        if not isinstance(token, CredencialTrabajo):
            return None
        return lambda: self._gate.revalidar(token, HTTP_RUN_PERMISSION)

    def _cliente(self, origen: Origen, limites: Limites, usuario: str) -> ClienteHttp:
        # Una configuración de autoridades inválida lanza ValidationError antes de abrir la ejecución.
        autoridad = contexto_para(origen.texto, cargar_autoridades(self._config_dir))
        return ClienteHttp(
            origen,
            limites.timeout_s,
            resolver=self._resolver,
            contexto_tls=autoridad if autoridad is not None else self._contexto_tls,
            politica=self._politica_de(origen, usuario),
        )

    def _politica_de(self, origen: Origen, usuario: str) -> Callable[[frozenset[str]], None]:
        """Política de una ejecución. Se evalúa en cada petición, con la autorización vigente en ese momento:
        una revocación o una caducidad detienen las siguientes peticiones sin esperar al final."""

        def politica(direcciones: frozenset[str]) -> None:
            publicas = direcciones_publicas(direcciones)
            if not publicas:
                evaluar(direcciones)
                return
            estado = self._estado_autorizacion_de(origen.texto)
            if estado.estado != ESTADO_VIGENTE:
                self._registrar_caducidad_si_procede(estado.declaracion, usuario)
                raise _rechazo_publico(publicas, estado)
            evaluar(direcciones, publicas_verificadas=estado.direcciones)

        return politica

    def _abrir_ejecucion(
        self,
        *,
        run_id: str,
        suite: str,
        origen: Origen,
        formulario_id: str,
        usuario: str,
        iniciado: str,
        casos: int,
        publicas: frozenset[str],
    ) -> PoliticaDestinoError | None:
        """Abre la ejecución y sus eventos en una sola transacción.

        El estado de la autorización se lee dentro de esa transacción, no antes. Así, una revocación o una
        caducidad que llegue después de resolver el objetivo no puede dejar abierta una ejecución contra un
        destino público. En ese caso no se escribe nada de la ejecución: solo se anota la caducidad, si la
        hubo, y se devuelve el rechazo para que lo lance el llamador.
        """
        with self._db.transaction() as conexion:
            estado = self._estado_autorizacion_de(origen.texto)
            if publicas and estado.estado != ESTADO_VIGENTE:
                self._observar_caducidad(
                    conexion, estado.declaracion, to_iso(self._clock()), usuario
                )
                return _rechazo_publico(publicas, estado)
            self._repo.abrir_ejecucion(
                conexion,
                run_id=run_id,
                suite=suite,
                origen=origen.texto,
                esquema_sha256=self._huella_formularios(),
                usuario=usuario,
                iniciado_en=iniciado,
                casos=casos,
            )
            # El arrendamiento va después de la ejecución: su fila referencia a la ejecución.
            self._repo.renovar_arrendamiento(conexion, run_id=run_id, instante=iniciado)
            self._audit.record(
                "pruebas.ejecucion_iniciada",
                {
                    "run_id": run_id,
                    "suite": suite,
                    "origen": origen.texto,
                    "formulario": formulario_id,
                    "casos": casos,
                },
                conexion,
                actor=usuario,
            )
            declaracion = estado.declaracion
            verificacion = estado.verificacion
            if publicas and declaracion is not None and verificacion is not None:
                # Queda constancia de qué declaración y qué verificación permitieron contactar las direcciones
                # públicas: sin ellas la ejecución no se puede reconstruir después.
                self._audit.record(
                    "pruebas.ejecucion_con_destino_publico",
                    {
                        "run_id": run_id,
                        "origen": origen.texto,
                        "autorizacion_id": declaracion.id,
                        "verificacion_id": verificacion.id,
                        "expira_en": declaracion.expira_en,
                        "direcciones": ",".join(sorted(publicas)),
                    },
                    conexion,
                    actor=usuario,
                )
        return None

    def _observar_caducidad(
        self,
        conexion: sqlite3.Connection,
        declaracion: Declaracion | None,
        ahora: str,
        usuario: str,
    ) -> None:
        """Anota que una declaración caducó, la primera vez que una operación lo observa. Va en la transacción
        de esa operación: la fila y su evento se confirman juntos. Si ya estaba anotada, no hace nada, así que
        no hay filas ni eventos duplicados. Una declaración vigente o sin declaración no escribe nada."""
        if declaracion is None or declaracion.expira_en > ahora:
            return
        nueva = self._repo.registrar_caducidad(
            conexion,
            autorizacion_id=declaracion.id,
            expira_en=declaracion.expira_en,
            observada_por=usuario,
            observada_en=ahora,
        )
        if nueva:
            self._audit.record(
                "pruebas.autorizacion_caducada",
                {
                    "origen": declaracion.origen,
                    "autorizacion_id": declaracion.id,
                    "expira_en": declaracion.expira_en,
                },
                conexion,
                actor=usuario,
            )

    def _registrar_caducidad_si_procede(
        self, declaracion: Declaracion | None, usuario: str
    ) -> None:
        """Para un rechazo que no escribe nada más: anota la caducidad solo si la declaración ya caducó.
        Abre transacción únicamente en ese caso; un rechazo por otra causa no escribe."""
        ahora = to_iso(self._clock())
        if declaracion is None or declaracion.expira_en > ahora:
            return
        with self._db.transaction() as conexion:
            self._observar_caducidad(conexion, declaracion, ahora, usuario)

    def _cerrar(
        self,
        run_id: str,
        usuario: str,
        estado: str,
        solicitudes: int,
        motivo: str | None,
    ) -> None:
        with self._db.transaction() as conexion:
            conteos = self._repo.conteo_resultados(conexion, run_id)
            self._repo.cerrar_ejecucion(
                conexion,
                run_id=run_id,
                estado=estado,
                terminado_en=to_iso(self._clock()),
                solicitudes=solicitudes,
                motivo=motivo,
            )
            self._audit.record(
                "pruebas.ejecucion_terminada",
                {
                    "run_id": run_id,
                    "estado": estado,
                    "motivo_cierre": motivo,
                    "pass": conteos.get("PASS", 0),
                    "fail": conteos.get("FAIL", 0),
                    "blocked": conteos.get("BLOCKED", 0),
                    "error": conteos.get("ERROR", 0),
                    "skipped": conteos.get("SKIPPED", 0),
                    "requests": solicitudes,
                },
                conexion,
                actor=usuario,
            )

    def _formulario(self, formulario_id: str) -> Formulario:
        formularios = cargar_formularios(self._config_dir)
        if formulario_id not in formularios:
            raise ValidationError(f"formulario no encontrado: '{formulario_id}'")
        return formularios[formulario_id]

    def _seleccion(self, ids: Sequence[str], limites: Limites) -> list[CuentaSintetica]:
        if not ids:
            raise ValidationError("indique al menos una cuenta sintética")
        unicas = list(dict.fromkeys(ids))
        if len(unicas) > limites.max_cuentas:
            raise ValidationError(f"el máximo de cuentas por ejecución es {limites.max_cuentas}")
        configuradas = cargar_cuentas(self._config_dir)
        faltan = [i for i in unicas if i not in configuradas]
        if faltan:
            raise ValidationError("cuenta sintética no configurada: " + ", ".join(faltan))
        return [configuradas[i] for i in unicas]

    def _ejecucion_o_error(self, run_id: str) -> dict[str, object]:
        try:
            uuid.UUID(run_id)
        except ValueError as exc:
            raise ValidationError("identificador de ejecución no válido") from exc
        ejecucion = self._repo.ejecucion(run_id)
        if ejecucion is None:
            raise ValidationError("ejecución no encontrada")
        return ejecucion

    def _huella_formularios(self) -> str:
        ruta = self._config_dir / ARCHIVO_FORMULARIOS
        return sha256_bytes(ruta.read_bytes() if ruta.is_file() else b"")

    def _resumen_cuenta(self, cuenta: CuentaSintetica) -> dict[str, object]:
        return {
            "id": cuenta.id,
            "usuario": cuenta.usuario,
            "correo": cuenta.correo,
            "variable_contrasena": cuenta.variable_contrasena,
            "contrasena_en_entorno": bool(self._entorno.get(cuenta.variable_contrasena)),
            "variable_mfa": cuenta.variable_mfa,
            "mfa_en_entorno": bool(cuenta.variable_mfa and self._entorno.get(cuenta.variable_mfa)),
        }


def _con_marcador_mfa(formulario: Formulario) -> Formulario:
    """En un formulario MFA, el primer factor correcto se reconoce por el marcador del segundo."""
    if formulario.mfa is None:
        return formulario
    reglas = dataclasses.replace(
        formulario.reglas, exito=(*formulario.reglas.exito, formulario.mfa.marcador)
    )
    return dataclasses.replace(formulario, reglas=reglas)


def _resumen_formulario(formulario: Formulario) -> dict[str, object]:
    return {
        "id": formulario.id,
        "tipo": formulario.tipo.value,
        "ruta": formulario.ruta,
        "csrf": formulario.csrf is not None,
        "mfa": formulario.tipo is TipoFormulario.USUARIO_CONTRASENA_MFA,
    }


def _detalle_formulario(formulario: Formulario) -> dict[str, object]:
    return {
        "id": formulario.id,
        "tipo": formulario.tipo.value,
        "ruta": formulario.ruta,
        "metodo": formulario.metodo,
        "campos_personalizados": [
            editor.a_datos_campo(campo) for campo in formulario.campos_personalizados
        ],
        "campos": dict(formulario.campos),
        "longitudes": {rol: list(par) for rol, par in formulario.longitudes.items()},
        "extra": dict(formulario.extra),
        "csrf": None
        if formulario.csrf is None
        else {"campo": formulario.csrf.campo, "pagina": formulario.csrf.pagina},
        "mfa": None
        if formulario.mfa is None
        else {
            "campo": formulario.mfa.campo,
            "ruta": formulario.mfa.ruta,
            "marcador": formulario.mfa.marcador,
        },
        "respuesta": {
            "exito": list(formulario.reglas.exito),
            "fallo": list(formulario.reglas.fallo),
            "bloqueo": list(formulario.reglas.bloqueo),
            "ruta_login": formulario.reglas.ruta_login,
        },
    }


def _control(nombre: str, cumple: bool, detalle: str) -> dict[str, object]:
    return {"control": nombre, "estado": "PASS" if cumple else "FAIL", "detalle": detalle}


def _no_aplica(nombre: str, detalle: str) -> dict[str, object]:
    return {"control": nombre, "estado": "SKIPPED", "detalle": detalle}


NOTA_DESCUBRIMIENTO: Final = (
    "Solo se lee la página. Los valores de los campos no se muestran ni se guardan; "
    "los campos ocultos aparecen solo por nombre. Las sugerencias son orientativas: "
    "confírmelas al configurar el formulario."
)


def _formulario_hallado(formulario: FormularioHallado) -> dict[str, object]:
    return {
        "posicion": formulario.posicion,
        "metodo": formulario.metodo,
        "destino": formulario.destino,
        "utilizable": formulario.utilizable,
        "motivo_no_utilizable": formulario.motivo_no_utilizable,
        "consulta_en_destino": formulario.consulta,
        "campos": [
            {
                "nombre": campo.nombre,
                "tipo": campo.tipo,
                "oculto": campo.oculto,
                "sugerido_como": campo.sugerido_como,
            }
            for campo in formulario.campos
        ],
    }


def _fijada(direccion: str) -> Resolver:
    """Resolutor que devuelve siempre una sola dirección: la que se va a contactar."""
    conjunto = frozenset({direccion})
    return lambda host, puerto: conjunto


def _autorizacion(texto: str | None) -> str:
    """Autorización del propietario: obligatoria, entre 10 y 300 caracteres, sin saltos de línea."""
    if texto is None:
        raise ValidationError("registrar un objetivo exige la autorización de su propietario")
    limpio = texto.strip()
    if not 10 <= len(limpio) <= 300 or any(ord(ch) < 32 for ch in limpio):
        raise ValidationError(
            "la autorización del propietario debe tener entre 10 y 300 caracteres"
        )
    if tiene_forma_de_secreto(limpio):
        # El mensaje no repite el texto: podría contener la credencial que se intentó guardar.
        raise ValidationError(
            "la autorización no puede contener credenciales. Describa el permiso sin valores secretos"
        )
    return limpio


@dataclasses.dataclass(frozen=True)
class _DatosDeclaracion:
    referencia: str
    motivo: str
    dias: int
    evidencia_sha256: str | None


def _motivo_autorizacion(texto: str) -> str:
    """Motivo de una autorización o de su revocación: entre 10 y 300 caracteres, sin saltos de línea."""
    limpio = texto.strip()
    if not 10 <= len(limpio) <= 300 or any(ord(ch) < 32 for ch in limpio):
        raise ValidationError("el motivo debe tener entre 10 y 300 caracteres")
    if tiene_forma_de_secreto(limpio):
        raise ValidationError(
            "el motivo no puede contener credenciales. Descríbalo sin valores secretos"
        )
    return limpio


def _rechazo_publico(publicas: frozenset[str], estado: EstadoAutorizacion) -> PoliticaDestinoError:
    """Error de una petición o ejecución contra destinos públicos sin autorización vigente. Nombra las
    direcciones y el motivo del estado, sin contenido del objetivo."""
    return PoliticaDestinoError(
        "destino público: " + ", ".join(sorted(publicas)) + ". " + estado.motivo
    )


def _describir_estado(origen: str, estado: EstadoAutorizacion) -> dict[str, object]:
    declaracion = estado.declaracion
    verificacion = estado.verificacion
    return {
        "origen": origen,
        "estado": estado.estado,
        "motivo": estado.motivo,
        "autorizacion_id": None if declaracion is None else declaracion.id,
        "referencia": None if declaracion is None else declaracion.referencia,
        "declarada_por": None if declaracion is None else declaracion.declarada_por,
        "declarada_en": None if declaracion is None else declaracion.declarada_en,
        "expira_en": None if declaracion is None else declaracion.expira_en,
        "evidencia_sha256": None if declaracion is None else declaracion.evidencia_sha256,
        "verificacion": None
        if verificacion is None
        else {
            "metodo": verificacion.metodo,
            "direcciones": sorted(verificacion.direcciones),
            "verificada_por": verificacion.verificada_por,
            "verificada_en": verificacion.verificada_en,
        },
    }
