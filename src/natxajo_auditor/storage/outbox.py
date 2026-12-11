"""Bus de eventos persistente: outbox transaccional con consumidores idempotentes.

Ciclo de vida de un evento:
1. Se emite dentro de la transacción del cambio que lo origina. Si el cambio se revierte, el
   evento desaparece con él.
2. Tras confirmar la transacción se entrega a cada consumidor. Cada entrega se hace en una
   transacción propia que incluye el efecto del consumidor y el registro de la entrega. Por eso
   un consumidor no aplica dos veces el mismo evento.
3. Si un consumidor falla, la transacción de esa entrega se revierte, el fallo consume un intento y
   el evento se reintenta en una pasada posterior. La entrega sigue en orden: un evento pendiente
   bloquea a los posteriores hasta resolverse o pasar a la cola de fallidos.
4. Tras MAX_ATTEMPTS fallos el evento pasa a `dead`. Se puede reencolar con requeue_dead(). Un
   evento `dead` no vuelve a entregarse por su cuenta: una entrega local que tenga éxito no lo
   reabre.
5. Un error de almacenamiento (contención o E/S de la base) no es culpa del evento: el evento queda
   pendiente y no consume intentos. Los errores persistentes se anotan en `last_error` y en la
   memoria del proceso, y el diagnóstico los muestra.
6. La entrega se reanuda al arrancar, después de cada emisión y en las lecturas de auditoría. Cada
   llamada hace como mucho MAX_LOTES_POR_DESPACHO lotes de DISPATCH_BATCH eventos.

Todas las instancias que comparten una base deben registrar los mismos consumidores. El arranque
lo comprueba con verificar_consumidores(): un bus con otros consumidores marcaría eventos como
entregados sin que su consumidor los recibiera.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from natxajo_auditor.core.events import Category, Event, build_event
from natxajo_auditor.core.exceptions import ConfigurationError, StorageError, ValidationError
from natxajo_auditor.core.utilities import Clock, from_iso, to_iso
from natxajo_auditor.storage.database import Database

LOG = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
MAX_ERROR_LENGTH = 200
DISPATCH_BATCH = 200
# Tope de lotes por llamada a dispatch_pending: 5 x 200 = 1000 eventos. Lo que quede se reanuda
# en la siguiente llamada, sin depender de una nueva emisión.
MAX_LOTES_POR_DESPACHO = 5
CLAVE_CONSUMIDORES = "outbox_consumidores"
PREFIJO_PERSISTENTE = "almacenamiento persistente"

PENDING = "pending"
DELIVERED = "delivered"
DEAD = "dead"

# Tablas de la plataforma que ningún consumidor puede escribir: contabilidad del bus, cuentas,
# sesiones, permisos, instalación, versiones y módulos. Una tabla nueva de la plataforma debe
# añadirse aquí. La auditoría tiene regla propia (AUDIT_TABLE).
PROTECTED_TABLES = frozenset(
    {
        "account_roles",
        "accounts",
        "audit_findings",
        "audit_runs",
        "companies",
        "event_deliveries",
        "event_outbox",
        "installation",
        "module_states",
        "permission_grants",
        "platform_metadata",
        "plugin_installs",
        "plugin_publishers",
        "plugin_reviews",
        "report_exports",
        "role_grants",
        "role_parents",
        "roles",
        "schema_migrations",
        "sessions",
    }
)
AUDIT_TABLE = "audit_events"

# Acciones de SQLite que un consumidor puede ejecutar. Cualquier otra (DDL, PRAGMA, ATTACH...) se
# deniega: un consumidor no cambia el esquema ni la configuración de la base de datos.
_ALLOWED_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
        sqlite3.SQLITE_RECURSIVE,
        sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE,
        sqlite3.SQLITE_DELETE,
        sqlite3.SQLITE_SAVEPOINT,
    }
)
_WRITE_ACTIONS = frozenset({sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE})

# Códigos primarios de SQLite (sqlite_errorcode & 0xFF; disponible desde Python 3.11).
_SQLITE_BUSY = 5
_SQLITE_LOCKED = 6
_SQLITE_READONLY = 8
_SQLITE_IOERR = 10
_SQLITE_CORRUPT = 11
_SQLITE_FULL = 13
_SQLITE_CANTOPEN = 14
_NOMBRES_SQLITE = {
    _SQLITE_BUSY: "SQLITE_BUSY",
    _SQLITE_LOCKED: "SQLITE_LOCKED",
    _SQLITE_READONLY: "SQLITE_READONLY",
    _SQLITE_IOERR: "SQLITE_IOERR",
    _SQLITE_CORRUPT: "SQLITE_CORRUPT",
    _SQLITE_FULL: "SQLITE_FULL",
    _SQLITE_CANTOPEN: "SQLITE_CANTOPEN",
}
# Transitorios: contención entre conexiones. Pasan solos cuando el otro escritor termina.
_CODIGOS_TRANSITORIOS = frozenset({_SQLITE_BUSY, _SQLITE_LOCKED})
# Persistentes: la base no puede escribirse o leerse hasta que alguien lo arregle.
_CODIGOS_PERSISTENTES = frozenset(
    {_SQLITE_READONLY, _SQLITE_IOERR, _SQLITE_CORRUPT, _SQLITE_FULL, _SQLITE_CANTOPEN}
)
_CODIGOS_ALMACENAMIENTO = _CODIGOS_TRANSITORIOS | _CODIGOS_PERSISTENTES

SqliteAuthorizer = Callable[[int, str | None, str | None, str | None, str | None], int]


def _consumer_policy(writes_audit: bool) -> SqliteAuthorizer:
    """Autorizador de SQLite para ejecutar un consumidor.

    Un consumidor puede leer, y escribir en tablas que no son de la plataforma. La auditoría
    solo admite inserciones, y solo al consumidor que la escribe (`writes_audit`): ni se edita
    ni se borra el historial.
    """

    def policy(
        action: int,
        table: str | None,
        _column: str | None,
        _database: str | None,
        _trigger: str | None,
    ) -> int:
        if action not in _ALLOWED_ACTIONS:
            return sqlite3.SQLITE_DENY
        if action in _WRITE_ACTIONS and table is not None:
            if table in PROTECTED_TABLES:
                return sqlite3.SQLITE_DENY
            if table == AUDIT_TABLE and (action != sqlite3.SQLITE_INSERT or not writes_audit):
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return policy


class Consumer(Protocol):
    """Consumidor de eventos. handle escribe solo a través de la conexión recibida.

    Un consumidor que escriba en la auditoría declara `writes_audit = True`. Cualquier otra
    escritura sobre las tablas de la plataforma se rechaza con el autorizador de `_consumer_policy`.
    """

    name: str

    def accepts(self, event: Event) -> bool: ...

    def handle(self, event: Event, connection: sqlite3.Connection) -> None: ...


class AuditRecorder(Protocol):
    """Lo que el bus necesita de la auditoría para dejar constancia de un reencolado.

    Lo cumple AuditLog. Se declara aquí para que el bus no importe la auditoría, que a su vez
    depende del bus.
    """

    def record(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        connection: sqlite3.Connection | None = None,
        *,
        actor: str | None = None,
    ) -> None: ...


@dataclass(frozen=True)
class DispatchReport:
    """Contadores de una llamada a dispatch_pending.

    `delivered` y `dead` cuentan transiciones hechas por la llamada. `failed` cuenta intentos
    registrados por la llamada, incluidos los que pasan a `dead`. `aplazados` cuenta entregas
    detenidas por almacenamiento: no consumen intentos y el evento sigue pendiente.
    """

    delivered: int = 0
    failed: int = 0
    dead: int = 0
    aplazados: int = 0


def _codigo_primario(exc: BaseException) -> int | None:
    codigo = getattr(exc, "sqlite_errorcode", None)
    return None if codigo is None else int(codigo) & 0xFF


def _causa_sqlite(exc: BaseException) -> BaseException:
    """El error de SQLite que originó `exc`: la causa si viene envuelto en StorageError."""
    if isinstance(exc, StorageError) and exc.__cause__ is not None:
        return exc.__cause__
    return exc


def _es_almacenamiento(exc: BaseException) -> bool:
    """Error de contención o de E/S de la base: no es culpa del evento ni del consumidor."""
    causa = _causa_sqlite(exc)
    return isinstance(causa, sqlite3.Error) and _codigo_primario(causa) in _CODIGOS_ALMACENAMIENTO


def _es_persistente(exc: BaseException) -> bool:
    causa = _causa_sqlite(exc)
    return isinstance(causa, sqlite3.Error) and _codigo_primario(causa) in _CODIGOS_PERSISTENTES


def _texto_persistente(exc: BaseException) -> str:
    causa = _causa_sqlite(exc)
    codigo = _codigo_primario(causa)
    nombre = _NOMBRES_SQLITE.get(codigo, f"SQLITE_{codigo}") if codigo is not None else "SQLITE"
    return (
        f"{PREFIJO_PERSISTENTE}: {nombre}: {type(causa).__name__}: {str(causa)[:MAX_ERROR_LENGTH]}"
    )


class _FalloConsumidor(Exception):
    """Señal interna: el consumidor falló. Sale de la transacción para revertirla."""

    def __init__(self, consumidor: str, exc: Exception) -> None:
        super().__init__(consumidor)
        self.consumidor = consumidor
        self.exc = exc


@dataclass(frozen=True)
class _Fallo:
    consumidor: str | None  # None: fallo de almacenamiento, no consume intentos
    exc: Exception


class EventOutbox:
    def __init__(
        self, database: Database, clock: Clock, *, max_attempts: int = MAX_ATTEMPTS
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts debe ser al menos 1")
        self._database = database
        self._clock = clock
        self._max_attempts = max_attempts
        self._consumers: dict[str, Consumer] = {}
        # Como mucho un hilo despacha a la vez. El aviso indica que hay eventos nuevos por entregar.
        self._cerrojo_despacho = threading.Lock()
        self._trabajo_pendiente = threading.Event()
        # Último error persistente de almacenamiento visto por este proceso. Sirve al diagnóstico
        # cuando la base no admite la anotación en el propio evento. Se borra al entregar.
        self._ultimo_error_persistente: str | None = None
        # Registro sellado: se cierra al verificar el arranque (verificar_consumidores) o en el
        # primer despacho, lo que ocurra antes. Un consumidor tardío no recibiría los eventos ya
        # entregados, así que se rechaza en lugar de registrarse en silencio.
        self._sellado = False

    @property
    def sellado(self) -> bool:
        return self._sellado

    def sellar(self) -> None:
        """Cierra el registro de consumidores. Es irreversible para esta instancia."""
        self._sellado = True

    def register(self, consumer: Consumer) -> None:
        if self._sellado:
            raise ConfigurationError(
                f"el registro de consumidores está sellado; {consumer.name} llegaría después de "
                "eventos ya entregados y no los recibiría. Registre todos los consumidores antes "
                "de verificar el arranque."
            )
        if consumer.name in self._consumers:
            raise ValidationError(f"el consumidor ya está registrado: {consumer.name}")
        self._consumers[consumer.name] = consumer

    def nombres_de_consumidores(self) -> tuple[str, ...]:
        return tuple(sorted(self._consumers))

    def emit(
        self,
        name: str,
        payload: Mapping[str, Any],
        *,
        company_id: str | None = None,
        actor: str | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> Event:
        """Valida y guarda el evento. Se entrega cuando su transacción se confirma."""
        event = build_event(
            name,
            payload,
            event_id=uuid.uuid4().hex,
            occurred_at=self._clock(),
            company_id=company_id,
            actor=actor,
        )
        if connection is None:
            with self._database.transaction() as own:
                _append(own, event)
        else:
            _append(connection, event)
        self._database.after_commit(self._dispatch_after_commit)
        return event

    def _dispatch_after_commit(self) -> None:
        # La confirmación ya se hizo: el emisor no recibe un error por el despacho. Lo que no se
        # entregue queda pendiente y se reanuda en la siguiente llamada.
        try:
            self.dispatch_pending()
        except Exception:
            LOG.exception(
                "El despacho posterior a la confirmación falló; el evento queda pendiente"
            )

    def dispatch_pending(self) -> DispatchReport:
        """Entrega los pendientes. Es seguro llamarla varias veces y desde varios hilos.

        Cada llamada hace como mucho MAX_LOTES_POR_DESPACHO lotes. Si queda trabajo al agotarlo, el
        aviso se conserva y la siguiente llamada continúa.

        El aviso se activa antes de intentar el cerrojo. Quien tiene el cerrojo lo comprueba al
        terminar su pasada y, después de soltarlo, vuelve a comprobarlo: así un evento confirmado
        mientras otro hilo despacha no queda sin entregar.
        """
        total = DispatchReport()
        # A partir del primer despacho el conjunto de consumidores queda fijado.
        self._sellado = True
        self._trabajo_pendiente.set()
        while True:
            if not self._cerrojo_despacho.acquire(blocking=False):
                return total  # el titular del cerrojo verá el aviso antes de soltarlo
            lotes = 0
            try:
                while self._trabajo_pendiente.is_set() and lotes < MAX_LOTES_POR_DESPACHO:
                    self._trabajo_pendiente.clear()
                    total = _sumar(total, self._dispatch())
                    lotes += 1
            finally:
                self._cerrojo_despacho.release()
            if lotes >= MAX_LOTES_POR_DESPACHO or not self._trabajo_pendiente.is_set():
                return total

    def pending_count(self) -> int:
        rows = self._database.fetchall(
            "SELECT COUNT(*) FROM event_outbox WHERE status = ?", (PENDING,)
        )
        return int(rows[0][0])

    def dead_events(self) -> list[dict[str, Any]]:
        rows = self._database.fetchall(
            "SELECT event_id, name, attempts, last_error FROM event_outbox "
            "WHERE status = ? ORDER BY seq",
            (DEAD,),
        )
        return [
            {"event_id": row[0], "name": row[1], "attempts": row[2], "last_error": row[3]}
            for row in rows
        ]

    def errores_de_almacenamiento(self) -> list[dict[str, Any]]:
        """Eventos pendientes cuyo último error de almacenamiento fue persistente."""
        rows = self._database.fetchall(
            "SELECT event_id, name, last_error FROM event_outbox "
            "WHERE status = ? AND last_error LIKE ? ORDER BY seq",
            (PENDING, f"{PREFIJO_PERSISTENTE}:%"),
        )
        return [{"event_id": row[0], "name": row[1], "last_error": row[2]} for row in rows]

    def ultimo_error_persistente(self) -> str | None:
        """Último error persistente de almacenamiento visto por este proceso, si no se ha entregado
        nada desde entonces."""
        return self._ultimo_error_persistente

    def antiguedad_del_pendiente_mas_antiguo(self) -> float | None:
        """Segundos desde que se emitió el evento pendiente más antiguo. None si no hay pendientes."""
        rows = self._database.fetchall(
            "SELECT occurred_at FROM event_outbox WHERE status = ? ORDER BY seq LIMIT 1",
            (PENDING,),
        )
        if not rows:
            return None
        creado: datetime | None = from_iso(str(rows[0][0]))
        if creado is None:
            return None
        return max(0.0, (self._clock() - creado).total_seconds())

    def requeue_event(self, event_id: str, *, audit: AuditRecorder, actor: str) -> None:
        """Devuelve a la cola un evento fallido. El evento no se borra.

        Cambio y constancia van en la misma transacción: si la auditoría falla, el evento no se
        reencola. Quien ya recibió el evento no lo recibe otra vez: la entrega es idempotente.
        """
        with self._database.transaction() as connection:
            rows = connection.execute(
                "SELECT status, name FROM event_outbox WHERE event_id = ?", (event_id,)
            ).fetchall()
            if not rows:
                raise ValidationError("evento no encontrado")
            status, name = rows[0]
            if status != DEAD:
                raise ValidationError("solo se reencolan eventos fallidos")
            connection.execute(
                "UPDATE event_outbox SET status = ?, attempts = 0, last_error = NULL, "
                "requeues = requeues + 1, last_requeued_at = ? WHERE event_id = ?",
                (PENDING, to_iso(self._clock()), event_id),
            )
            audit.record(
                "event.requeued",
                {"event_id": event_id, "name": str(name)},
                connection=connection,
                actor=actor,
            )

    def requeue_dead(self, *, audit: AuditRecorder, actor: str) -> int:
        """Reencola todos los eventos fallidos, uno a uno y con su constancia en la auditoría."""
        identifiers = [
            str(row[0])
            for row in self._database.fetchall(
                "SELECT event_id FROM event_outbox WHERE status = ? ORDER BY seq", (DEAD,)
            )
        ]
        for event_id in identifiers:
            self.requeue_event(event_id, audit=audit, actor=actor)
        return len(identifiers)

    def _dispatch(self) -> DispatchReport:
        delivered = failed = dead = aplazados = 0
        try:
            rows = self._database.fetchall(
                "SELECT event_id, name, category, company_id, actor, occurred_at, payload "
                "FROM event_outbox WHERE status = ? ORDER BY seq LIMIT ?",
                (PENDING, DISPATCH_BATCH),
            )
        except (StorageError, sqlite3.Error) as exc:
            if not _es_almacenamiento(exc):
                raise
            self._aplazar(None, exc)
            return DispatchReport(aplazados=1)
        bloqueado = False
        for row in rows:
            event = _to_event(row)
            estado: str | None = None
            try:
                fallo = self._deliver(event)
                if fallo is None:
                    if self._marcar_entregado(event.event_id):
                        delivered += 1
                    self._ultimo_error_persistente = None
                    continue
                if fallo.consumidor is None:
                    aplazados += 1
                    self._aplazar(event.event_id, fallo.exc)
                    bloqueado = True
                    break
                estado = self._record_failure(event.event_id, (fallo.consumidor, fallo.exc))
            except (StorageError, sqlite3.Error) as exc:
                if not _es_almacenamiento(exc):
                    raise
                aplazados += 1
                self._aplazar(event.event_id, exc)
                bloqueado = True
                break
            if estado is None:
                # Otro despachador ya entregó o cerró el evento: no hay fallo que contar.
                continue
            failed += 1
            if estado == DEAD:
                dead += 1
                continue
            # Pendiente: se corta la entrega para no adelantar eventos posteriores.
            bloqueado = True
            break
        if not bloqueado and len(rows) == DISPATCH_BATCH:
            # Quedan más pendientes que este lote: otra pasada dentro de este mismo despacho.
            self._trabajo_pendiente.set()
        return DispatchReport(delivered=delivered, failed=failed, dead=dead, aplazados=aplazados)

    def _aplazar(self, event_id: str | None, exc: BaseException) -> None:
        """Registra un aplazamiento por almacenamiento. No cambia los intentos del evento.

        Los transitorios solo se registran en log: anotarlos con la base bloqueada costaría otra
        espera. Los persistentes se anotan en el evento y en la memoria del proceso. Si la base no
        admite la anotación, queda al menos la memoria del proceso.
        """
        if not _es_persistente(exc):
            LOG.warning(
                "Entrega aplazada por almacenamiento transitorio (%s); no consume intentos",
                _causa_sqlite(exc),
            )
            return
        texto = _texto_persistente(exc)
        self._ultimo_error_persistente = texto
        LOG.error("Error persistente de almacenamiento; el evento queda pendiente: %s", texto)
        if event_id is None:
            return
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    "UPDATE event_outbox SET last_error = ? WHERE event_id = ? AND status = ?",
                    (texto, event_id, PENDING),
                )
        except (StorageError, sqlite3.Error):
            LOG.warning(
                "No se pudo anotar el error persistente en el evento; queda en memoria",
                exc_info=True,
            )

    def _marcar_entregado(self, event_id: str) -> bool:
        """Pasa el evento a entregado solo si sigue pendiente. Devuelve True si lo hizo esta llamada.

        Un evento que ya está `dead` no vuelve a `delivered`: sus efectos quedan registrados en
        `event_deliveries`, así que reencolarlo después no los repite.
        """
        with self._database.transaction() as connection:
            cursor = connection.execute(
                "UPDATE event_outbox SET status = ?, last_error = NULL "
                "WHERE event_id = ? AND status = ?",
                (DELIVERED, event_id, PENDING),
            )
            return cursor.rowcount == 1

    def _deliver(self, event: Event) -> _Fallo | None:
        """Entrega el evento a los consumidores pendientes. Devuelve el primer fallo, si lo hay."""
        for consumer in self._consumers.values():
            if not consumer.accepts(event):
                continue
            try:
                with self._database.transaction() as connection:
                    # La comprobación va dentro de la transacción de escritura: otro despachador
                    # que confirme esta entrega antes de que empiece esta transacción la hace
                    # visible aquí, y el consumidor no se ejecuta dos veces.
                    if self._delivered_to(event.event_id, consumer.name):
                        continue
                    try:
                        _run_consumer(consumer, event, connection)
                    except Exception as exc:
                        if _es_almacenamiento(exc):
                            raise  # el error viene de la base, no del consumidor
                        raise _FalloConsumidor(consumer.name, exc) from exc
                    connection.execute(
                        "INSERT OR IGNORE INTO event_deliveries (event_id, consumer, delivered_at) "
                        "VALUES (?, ?, ?)",
                        (event.event_id, consumer.name, to_iso(self._clock())),
                    )
            except _FalloConsumidor as fallo:
                return _Fallo(consumidor=fallo.consumidor, exc=fallo.exc)
            # Frontera de entrega: cualquier error de almacenamiento se aplaza; cualquier otro es
            # fallo del consumidor y consume un intento para que max_attempts lo cierre.
            except Exception as exc:  # noqa: BLE001
                if _es_almacenamiento(exc):
                    return _Fallo(consumidor=None, exc=exc)
                return _Fallo(consumidor=consumer.name, exc=exc)
        return None

    def _delivered_to(self, event_id: str, consumer: str) -> bool:
        rows = self._database.fetchall(
            "SELECT 1 FROM event_deliveries WHERE event_id = ? AND consumer = ?",
            (event_id, consumer),
        )
        return bool(rows)

    def _record_failure(self, event_id: str, failure: tuple[str, Exception]) -> str | None:
        """Anota un fallo de entrega y devuelve el nuevo estado del evento.

        Lectura y escritura van en una misma transacción de escritura: dos despachadores, de esta
        instancia o de otra, no pierden incrementos. Si el evento ya no está pendiente (lo entregó
        o lo cerró otro despachador), no se modifica y se devuelve None.
        """
        consumer, exc = failure
        message = f"{consumer}: {type(exc).__name__}: {str(exc)[:MAX_ERROR_LENGTH]}"
        with self._database.transaction() as connection:
            rows = connection.execute(
                "SELECT attempts, status FROM event_outbox WHERE event_id = ?", (event_id,)
            ).fetchall()
            if not rows or rows[0][1] != PENDING:
                return None
            attempts = int(rows[0][0]) + 1
            status = DEAD if attempts >= self._max_attempts else PENDING
            connection.execute(
                "UPDATE event_outbox SET attempts = ?, last_error = ?, status = ? "
                "WHERE event_id = ?",
                (attempts, message, status, event_id),
            )
            return status


def verificar_consumidores(database: Database, outbox: EventOutbox) -> None:
    """Comprueba que el bus arrancado tiene el mismo conjunto de consumidores que la base.

    La primera vez guarda el conjunto. Después, un bus con otro conjunto no arranca: marcaría los
    eventos como entregados sin que su consumidor los recibiera. Cambiar el conjunto exige una
    migración versionada que actualice la clave. Debe llamarse antes del primer despacho.
    """
    esperados = json.dumps(list(outbox.nombres_de_consumidores()), ensure_ascii=False)
    with database.transaction() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO platform_metadata (key, value) VALUES (?, ?)",
            (CLAVE_CONSUMIDORES, esperados),
        )
        fila = connection.execute(
            "SELECT value FROM platform_metadata WHERE key = ?", (CLAVE_CONSUMIDORES,)
        ).fetchone()
    guardados = str(fila[0]) if fila is not None else ""
    if guardados != esperados:
        raise ConfigurationError(
            f"Los consumidores de este arranque ({esperados}) no coinciden con los de la base "
            f"({guardados}). No se arranca: un bus con otros consumidores marcaría eventos como "
            "entregados sin que su consumidor los recibiera. Cambiar el conjunto requiere una "
            "migración versionada."
        )
    # Verificado: el conjunto del arranque es el de la base. Desde aquí no se registra nadie más.
    outbox.sellar()


def _sumar(a: DispatchReport, b: DispatchReport) -> DispatchReport:
    return DispatchReport(
        delivered=a.delivered + b.delivered,
        failed=a.failed + b.failed,
        dead=a.dead + b.dead,
        aplazados=a.aplazados + b.aplazados,
    )


def _run_consumer(consumer: Consumer, event: Event, connection: sqlite3.Connection) -> None:
    """Ejecuta el consumidor bajo su autorizador y lo retira al terminar, incluso si falla."""
    connection.set_authorizer(_consumer_policy(bool(getattr(consumer, "writes_audit", False))))
    try:
        consumer.handle(event, connection)
    finally:
        connection.set_authorizer(None)


def _append(connection: sqlite3.Connection, event: Event) -> None:
    connection.execute(
        "INSERT INTO event_outbox (event_id, name, category, company_id, actor, occurred_at, "
        "payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            event.event_id,
            event.name,
            event.category.value,
            event.company_id,
            event.actor,
            event.occurred_at,
            json.dumps(event.payload, ensure_ascii=False, sort_keys=True),
        ),
    )


def _to_event(row: tuple[Any, ...]) -> Event:
    return Event(
        event_id=str(row[0]),
        name=str(row[1]),
        category=Category(str(row[2])),
        occurred_at=str(row[5]),
        company_id=None if row[3] is None else str(row[3]),
        actor=None if row[4] is None else str(row[4]),
        payload=dict(json.loads(str(row[6]))),
    )
