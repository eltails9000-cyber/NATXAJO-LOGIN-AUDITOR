"""Persistencia de objetivos, ejecuciones, resultados y exportaciones (migración 14).

Abrir una ejecución y su evento de auditoría, o cerrarla con sus resultados, se hace en una sola
transacción. Las tablas son añadir-solo: los disparadores impiden modificar o borrar lo ya guardado.
Una ejecución se cierra una única vez, y los resultados solo se insertan mientras está en curso.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas.autorizaciones import Declaracion, Verificacion
from natxajo_auditor.pruebas.modelo import ResultadoCaso
from natxajo_auditor.pruebas.verificacion import Desafio
from natxajo_auditor.storage.database import Database

_RESULTADO_CAMPOS: Final = (
    "position, case_id, form_id, form_type, account, outcome, expected, observed, "
    "http_status, duration_ms, reason"
)


class RepositorioPruebas:
    def __init__(self, database: Database) -> None:
        self._db = database

    def objetivos(self) -> list[dict[str, object]]:
        filas = self._db.fetchall(
            "SELECT origin, registered_at, registered_by FROM http_targets ORDER BY origin"
        )
        return [
            {"origen": origen, "registrado_en": momento, "registrado_por": usuario}
            for origen, momento, usuario in filas
        ]

    def objetivos_registrados(self) -> frozenset[str]:
        return frozenset(
            origen for (origen,) in self._db.fetchall("SELECT origin FROM http_targets")
        )

    def es_cuenta_de_plataforma(self, usuario: str) -> bool:
        """Las cuentas de la plataforma nunca se usan como cuentas sintéticas de prueba."""
        return bool(self._db.fetchall("SELECT 1 FROM accounts WHERE username = ?", (usuario,)))

    def declaracion_mas_reciente(self, origen: str) -> Declaracion | None:
        """La declaración más reciente del objetivo. Las anteriores quedan como historial."""
        filas = self._db.fetchall(
            "SELECT id, origin, reference, reason, declared_by, declared_at, expires_at, "
            "evidence_sha256 FROM http_authorizations WHERE origin = ? "
            "ORDER BY declared_at DESC, rowid DESC LIMIT 1",
            (origen,),
        )
        if not filas:
            return None
        (id_, origen_, referencia, motivo, usuario, declarada, expira, evidencia) = filas[0]
        return Declaracion(
            id=str(id_),
            origen=str(origen_),
            referencia=str(referencia),
            motivo=str(motivo),
            declarada_por=str(usuario),
            declarada_en=str(declarada),
            expira_en=str(expira),
            evidencia_sha256=None if evidencia is None else str(evidencia),
        )

    def revocada(self, autorizacion_id: str) -> bool:
        return bool(
            self._db.fetchall(
                "SELECT 1 FROM http_authorization_revocations WHERE authorization_id = ?",
                (autorizacion_id,),
            )
        )

    def verificacion_mas_reciente(self, autorizacion_id: str) -> Verificacion | None:
        """La verificación más reciente de una declaración. Define las direcciones autorizadas."""
        filas = self._db.fetchall(
            "SELECT id, method, addresses, verified_by, verified_at FROM http_verifications "
            "WHERE authorization_id = ? ORDER BY verified_at DESC, rowid DESC LIMIT 1",
            (autorizacion_id,),
        )
        if not filas:
            return None
        (id_, metodo, direcciones, usuario, verificada) = filas[0]
        return Verificacion(
            id=str(id_),
            metodo=str(metodo),
            direcciones=frozenset(json.loads(str(direcciones))),
            verificada_por=str(usuario),
            verificada_en=str(verificada),
        )

    def insertar_declaracion(
        self,
        conexion: sqlite3.Connection,
        *,
        id_: str,
        origen: str,
        referencia: str,
        motivo: str,
        declarada_por: str,
        declarada_en: str,
        expira_en: str,
        evidencia_sha256: str | None,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_authorizations (id, origin, reference, reason, declared_by, "
            "declared_at, expires_at, evidence_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                id_,
                origen,
                referencia,
                motivo,
                declarada_por,
                declarada_en,
                expira_en,
                evidencia_sha256,
            ),
        )

    def insertar_revocacion(
        self,
        conexion: sqlite3.Connection,
        *,
        autorizacion_id: str,
        motivo: str,
        revocada_por: str,
        revocada_en: str,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_authorization_revocations (authorization_id, reason, revoked_by, "
            "revoked_at) VALUES (?, ?, ?, ?)",
            (autorizacion_id, motivo, revocada_por, revocada_en),
        )

    def registrar_caducidad(
        self,
        conexion: sqlite3.Connection,
        *,
        autorizacion_id: str,
        expira_en: str,
        observada_por: str,
        observada_en: str,
    ) -> bool:
        """Anota que la declaración caducó. Devuelve True solo la primera vez: una segunda observación no
        añade fila y el llamador no debe emitir otro evento de auditoría."""
        cursor = conexion.execute(
            "INSERT INTO http_authorization_expirations (authorization_id, expires_at, observed_by, "
            "observed_at) VALUES (?, ?, ?, ?) ON CONFLICT(authorization_id) DO NOTHING",
            (autorizacion_id, expira_en, observada_por, observada_en),
        )
        return cursor.rowcount == 1

    def insertar_verificacion(
        self,
        conexion: sqlite3.Connection,
        *,
        id_: str,
        autorizacion_id: str,
        metodo: str,
        direcciones: frozenset[str],
        verificada_por: str,
        verificada_en: str,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_verifications (id, authorization_id, method, addresses, verified_by, "
            "verified_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                id_,
                autorizacion_id,
                metodo,
                json.dumps(sorted(direcciones)),
                verificada_por,
                verificada_en,
            ),
        )

    def insertar_desafio(
        self,
        conexion: sqlite3.Connection,
        *,
        id_: str,
        autorizacion_id: str,
        metodo: str,
        huella_token: str,
        creado_por: str,
        creado_en: str,
        expira_en: str,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_verification_challenges (id, authorization_id, method, token_sha256, "
            "created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (id_, autorizacion_id, metodo, huella_token, creado_por, creado_en, expira_en),
        )

    def desafio(self, desafio_id: str) -> Desafio | None:
        filas = self._db.fetchall(
            "SELECT id, authorization_id, method, token_sha256, created_by, created_at, expires_at "
            "FROM http_verification_challenges WHERE id = ?",
            (desafio_id,),
        )
        if not filas:
            return None
        (id_, autorizacion, metodo, huella, usuario, creado, expira) = filas[0]
        return Desafio(
            id=str(id_),
            autorizacion_id=str(autorizacion),
            metodo=str(metodo),
            huella_token=str(huella),
            creado_por=str(usuario),
            creado_en=str(creado),
            expira_en=str(expira),
        )

    def desafio_consumido(self, desafio_id: str) -> bool:
        return bool(
            self._db.fetchall(
                "SELECT 1 FROM http_verification_results WHERE challenge_id = ?",
                (desafio_id,),
            )
        )

    def insertar_uso_desafio(
        self,
        conexion: sqlite3.Connection,
        *,
        verificacion_id: str,
        desafio_id: str,
    ) -> None:
        """Consume un desafío. Si ya estaba consumido, UNIQUE lanza IntegrityError en la misma transacción."""
        conexion.execute(
            "INSERT INTO http_verification_results (verification_id, challenge_id) VALUES (?, ?)",
            (verificacion_id, desafio_id),
        )

    def registrar_objetivo(
        self,
        conexion: sqlite3.Connection,
        origen: str,
        usuario: str,
        momento: str,
    ) -> None:
        existe = conexion.execute("SELECT 1 FROM http_targets WHERE origin = ?", (origen,))
        if existe.fetchone() is not None:
            raise ValidationError("el objetivo ya está registrado")
        conexion.execute(
            "INSERT INTO http_targets (origin, registered_at, registered_by) VALUES (?, ?, ?)",
            (origen, momento, usuario),
        )

    def abrir_ejecucion(
        self,
        conexion: sqlite3.Connection,
        *,
        run_id: str,
        suite: str,
        origen: str,
        esquema_sha256: str,
        usuario: str,
        iniciado_en: str,
        casos: int,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_runs (id, suite, origin, schema_sha256, requested_by, started_at, "
            "finished_at, status, cases, requests) VALUES (?, ?, ?, ?, ?, ?, NULL, 'en_curso', ?, 0)",
            (run_id, suite, origen, esquema_sha256, usuario, iniciado_en, casos),
        )

    def registrar_resultado(
        self,
        conexion: sqlite3.Connection,
        run_id: str,
        resultado: ResultadoCaso,
    ) -> None:
        """Añade un resultado a una ejecución en curso. La clave (ejecución, posición) impide duplicarlo."""
        conexion.execute(
            f"INSERT INTO http_results ({_RESULTADO_CAMPOS}, run_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                resultado.posicion,
                resultado.caso_id,
                resultado.formulario_id,
                resultado.tipo,
                resultado.cuenta,
                resultado.resultado.value,
                resultado.esperado,
                resultado.observado,
                resultado.codigo_http,
                resultado.duracion_ms,
                resultado.motivo,
                run_id,
            ),
        )

    def progreso(self, conexion: sqlite3.Connection, run_id: str, solicitudes: int) -> None:
        """Guarda cuántas solicitudes llevan enviadas. Así una ejecución interrumpida conserva su avance."""
        conexion.execute(
            "UPDATE http_runs SET requests = ? WHERE id = ? AND status = 'en_curso'",
            (solicitudes, run_id),
        )

    def conteo_resultados(self, conexion: sqlite3.Connection, run_id: str) -> dict[str, int]:
        filas = conexion.execute(
            "SELECT outcome, COUNT(*) FROM http_results WHERE run_id = ? GROUP BY outcome",
            (run_id,),
        ).fetchall()
        return {resultado: cantidad for resultado, cantidad in filas}

    def cerrar_ejecucion(
        self,
        conexion: sqlite3.Connection,
        *,
        run_id: str,
        estado: str,
        terminado_en: str,
        solicitudes: int,
        motivo: str | None,
    ) -> None:
        """Cierra una ejecución en curso. El disparador impide cerrarla dos veces."""
        conexion.execute(
            "UPDATE http_runs SET status = ?, finished_at = ?, requests = ?, close_reason = ? "
            "WHERE id = ?",
            (estado, terminado_en, solicitudes, motivo, run_id),
        )

    def renovar_arrendamiento(
        self, conexion: sqlite3.Connection, *, run_id: str, instante: str
    ) -> None:
        """Marca la ejecución como viva en este instante. Solo la usa el proceso que la ejecuta."""
        conexion.execute(
            "INSERT INTO http_run_leases (run_id, renewed_at) VALUES (?, ?) "
            "ON CONFLICT(run_id) DO UPDATE SET renewed_at = excluded.renewed_at",
            (run_id, instante),
        )

    def arrendamiento(self, conexion: sqlite3.Connection, run_id: str) -> str | None:
        """Último instante en que el proceso que ejecuta la ejecución dio señales de vida."""
        filas = conexion.execute(
            "SELECT renewed_at FROM http_run_leases WHERE run_id = ?", (run_id,)
        ).fetchall()
        return str(filas[0][0]) if filas else None

    def ejecuciones_en_curso(self) -> list[tuple[str, int]]:
        """Ejecuciones sin cerrar, con las solicitudes registradas hasta su último resultado."""
        return [
            (id_, solicitudes)
            for id_, solicitudes in self._db.fetchall(
                "SELECT id, requests FROM http_runs WHERE status = 'en_curso' ORDER BY started_at"
            )
        ]

    def ejecuciones(self, limite: int) -> list[dict[str, object]]:
        filas = self._db.fetchall(
            "SELECT id, suite, origin, requested_by, started_at, finished_at, status, cases, requests "
            "FROM http_runs ORDER BY started_at DESC, id LIMIT ?",
            (limite,),
        )
        return [_ejecucion_resumen(fila) for fila in filas]

    def ejecucion(self, run_id: str) -> dict[str, object] | None:
        # Huella y motivo de cierre van al final: _ejecucion_resumen lee las nueve primeras columnas.
        cabecera = self._db.fetchall(
            "SELECT id, suite, origin, requested_by, started_at, finished_at, status, cases, "
            "requests, schema_sha256, close_reason FROM http_runs WHERE id = ?",
            (run_id,),
        )
        if not cabecera:
            return None
        filas = self._db.fetchall(
            f"SELECT {_RESULTADO_CAMPOS} FROM http_results WHERE run_id = ? ORDER BY position",
            (run_id,),
        )
        ejecucion = _ejecucion_resumen(cabecera[0])
        ejecucion["esquema_sha256"] = cabecera[0][9]
        ejecucion["motivo_cierre"] = cabecera[0][10]
        ejecucion["resultados"] = [_resultado_registro(fila) for fila in filas]
        return ejecucion

    def registrar_exportacion(
        self,
        conexion: sqlite3.Connection,
        *,
        export_id: str,
        run_id: str,
        formato: str,
        usuario: str,
        ruta_relativa: str,
        sha256: str,
        tamano: int,
        creado_en: str,
    ) -> None:
        conexion.execute(
            "INSERT INTO http_exports (id, run_id, format, requested_by, relative_path, sha256, "
            "size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (export_id, run_id, formato, usuario, ruta_relativa, sha256, tamano, creado_en),
        )

    def exportaciones(self) -> list[dict[str, object]]:
        filas = self._db.fetchall(
            "SELECT id, run_id, format, requested_by, relative_path, sha256, size_bytes, created_at "
            "FROM http_exports ORDER BY created_at, id"
        )
        return [
            {
                "id": id_,
                "run_id": run_id,
                "formato": formato,
                "solicitado_por": usuario,
                "ruta": ruta,
                "sha256": sha256,
                "tamano_bytes": tamano,
                "creado_en": creado_en,
            }
            for id_, run_id, formato, usuario, ruta, sha256, tamano, creado_en in filas
        ]


def _ejecucion_resumen(fila: tuple[object, ...]) -> dict[str, object]:
    id_, suite, origen, usuario, iniciado, terminado, estado, casos, solicitudes = fila[:9]
    return {
        "id": id_,
        "suite": suite,
        "origen": origen,
        "solicitado_por": usuario,
        "iniciado_en": iniciado,
        "terminado_en": terminado,
        "estado": estado,
        "casos": casos,
        "solicitudes": solicitudes,
    }


def _resultado_registro(fila: tuple[object, ...]) -> dict[str, object]:
    (
        posicion,
        caso,
        formulario,
        tipo,
        cuenta,
        resultado,
        esperado,
        observado,
        codigo,
        duracion,
        motivo,
    ) = fila
    return {
        "posicion": posicion,
        "caso": caso,
        "formulario": formulario,
        "tipo": tipo,
        "cuenta": cuenta,
        "resultado": resultado,
        "esperado": esperado,
        "observado": observado,
        "codigo_http": codigo,
        "duracion_ms": duracion,
        "motivo": motivo,
    }
