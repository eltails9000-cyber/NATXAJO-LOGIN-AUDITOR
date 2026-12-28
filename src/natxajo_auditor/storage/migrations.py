"""Migraciones versionadas. Cada migración se aplica una sola vez, dentro de una transacción."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage.database import Database


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]
    # Sentencias que deshacen la migración. Vacío significa que no es reversible.
    down: tuple[str, ...] = ()


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="metadatos_de_plataforma",
        statements=(
            """
            CREATE TABLE platform_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
        ),
    ),
    Migration(
        version=2,
        name="eventos_de_auditoria",
        statements=(
            """
            CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
        ),
    ),
    Migration(
        version=3,
        name="estado_de_modulos",
        statements=(
            """
            CREATE TABLE module_states (
                module_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
        ),
    ),
    Migration(
        version=4,
        name="plugins",
        statements=(
            """
            CREATE TABLE plugin_publishers (
                key_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                public_key TEXT NOT NULL,
                trust_level TEXT NOT NULL CHECK (
                    trust_level IN ('official', 'verified', 'third_party', 'revoked')
                ),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE plugin_installs (
                plugin_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                publisher_key_id TEXT NOT NULL REFERENCES plugin_publishers (key_id),
                integrity_sha256 TEXT NOT NULL,
                dependencies TEXT NOT NULL,
                installed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE plugin_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plugin_id TEXT NOT NULL,
                version TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
                findings TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
        ),
    ),
    Migration(
        version=5,
        name="seguridad",
        statements=(
            """
            CREATE TABLE accounts (
                username TEXT PRIMARY KEY CHECK (length(username) BETWEEN 3 AND 40),
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
                failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
                locked_until TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE roles (
                name TEXT PRIMARY KEY,
                builtin INTEGER NOT NULL CHECK (builtin IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE role_grants (
                role_name TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
                permission TEXT NOT NULL,
                PRIMARY KEY (role_name, permission)
            )
            """,
            """
            CREATE TABLE role_parents (
                role_name TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
                parent_name TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
                PRIMARY KEY (role_name, parent_name)
            )
            """,
            """
            CREATE TABLE account_roles (
                username TEXT NOT NULL REFERENCES accounts (username) ON DELETE CASCADE,
                role_name TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
                PRIMARY KEY (username, role_name)
            )
            """,
            """
            CREATE TABLE permission_grants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL REFERENCES accounts (username) ON DELETE CASCADE,
                permission TEXT NOT NULL,
                minutes INTEGER NOT NULL CHECK (minutes BETWEEN 1 AND 240),
                reason TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                approved_by TEXT,
                status TEXT NOT NULL CHECK (
                    status IN ('pending', 'active', 'rejected', 'revoked')
                ),
                expires_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL REFERENCES accounts (username) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                last_activity TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                reauth_at TEXT,
                revoked_at TEXT
            )
            """,
        ),
    ),
    Migration(
        version=6,
        name="empresas",
        statements=(
            """
            CREATE TABLE companies (
                id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 3 AND 40),
                name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            "INSERT INTO companies (id, name) VALUES ('plataforma', 'Plataforma')",
            # Las cuentas existentes pertenecían a la única instalación, que no tenía clientes.
            # SQLite no admite una clave foránea en ADD COLUMN con valor por defecto, así que la
            # integridad se garantiza con los disparadores de abajo.
            "ALTER TABLE accounts ADD COLUMN company_id TEXT NOT NULL DEFAULT 'plataforma'",
            "CREATE INDEX accounts_company_id ON accounts (company_id)",
            """
            CREATE TRIGGER accounts_company_must_exist_insert BEFORE INSERT ON accounts
            WHEN NOT EXISTS (SELECT 1 FROM companies WHERE id = NEW.company_id)
            BEGIN SELECT RAISE(ABORT, 'la empresa de la cuenta no existe'); END
            """,
            """
            CREATE TRIGGER accounts_company_must_exist_update BEFORE UPDATE OF company_id ON accounts
            WHEN NOT EXISTS (SELECT 1 FROM companies WHERE id = NEW.company_id)
            BEGIN SELECT RAISE(ABORT, 'la empresa de la cuenta no existe'); END
            """,
            """
            CREATE TRIGGER accounts_company_is_immutable BEFORE UPDATE OF company_id ON accounts
            WHEN OLD.company_id <> NEW.company_id
            BEGIN SELECT RAISE(ABORT, 'la empresa de una cuenta no puede cambiarse'); END
            """,
            """
            CREATE TRIGGER companies_id_is_immutable BEFORE UPDATE OF id ON companies
            BEGIN SELECT RAISE(ABORT, 'el identificador de empresa no puede cambiarse'); END
            """,
            """
            CREATE TRIGGER companies_with_accounts_cannot_be_deleted BEFORE DELETE ON companies
            WHEN EXISTS (SELECT 1 FROM accounts WHERE company_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'la empresa tiene cuentas'); END
            """,
            """
            CREATE TRIGGER platform_company_cannot_be_deleted BEFORE DELETE ON companies
            WHEN OLD.id = 'plataforma'
            BEGIN SELECT RAISE(ABORT, 'la empresa de plataforma no puede borrarse'); END
            """,
        ),
        down=(
            "DROP TRIGGER platform_company_cannot_be_deleted",
            "DROP TRIGGER companies_with_accounts_cannot_be_deleted",
            "DROP TRIGGER companies_id_is_immutable",
            "DROP TRIGGER accounts_company_is_immutable",
            "DROP TRIGGER accounts_company_must_exist_update",
            "DROP TRIGGER accounts_company_must_exist_insert",
            "DROP INDEX accounts_company_id",
            "ALTER TABLE accounts DROP COLUMN company_id",
            "DROP TABLE companies",
        ),
    ),
    Migration(
        version=7,
        name="instalacion",
        statements=(
            """
            CREATE TABLE installation (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                state TEXT NOT NULL CHECK (state IN ('pending', 'completed')),
                code_hash TEXT,
                code_expires_at TEXT,
                code_failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (code_failed_attempts >= 0),
                completed_at TEXT,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
            # Una instalación que ya tiene cuentas se considera completada: no debe reabrirse.
            """
            INSERT INTO installation (id, state, completed_at)
            SELECT 1,
                   CASE WHEN EXISTS (SELECT 1 FROM accounts) THEN 'completed' ELSE 'pending' END,
                   CASE WHEN EXISTS (SELECT 1 FROM accounts) THEN CURRENT_TIMESTAMP END
            """,
            """
            CREATE TRIGGER installation_is_locked_after_completion BEFORE UPDATE ON installation
            WHEN OLD.state = 'completed'
            BEGIN SELECT RAISE(ABORT, 'la instalación ya está completada y no puede modificarse'); END
            """,
            """
            CREATE TRIGGER installation_cannot_be_deleted BEFORE DELETE ON installation
            BEGIN SELECT RAISE(ABORT, 'la instalación no puede borrarse'); END
            """,
        ),
        down=(
            "DROP TRIGGER installation_cannot_be_deleted",
            "DROP TRIGGER installation_is_locked_after_completion",
            "DROP TABLE installation",
        ),
    ),
    Migration(
        version=8,
        name="eventos",
        statements=(
            """
            CREATE TABLE event_outbox (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                category TEXT NOT NULL CHECK (category IN ('operativo', 'seguridad')),
                company_id TEXT,
                actor TEXT,
                occurred_at TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'delivered', 'dead')),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                last_error TEXT
            )
            """,
            "CREATE INDEX event_outbox_status ON event_outbox (status, seq)",
            """
            CREATE TABLE event_deliveries (
                event_id TEXT NOT NULL REFERENCES event_outbox (event_id) ON DELETE CASCADE,
                consumer TEXT NOT NULL,
                delivered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (event_id, consumer)
            )
            """,
            "ALTER TABLE audit_events ADD COLUMN event_id TEXT",
            (
                "ALTER TABLE audit_events ADD COLUMN category TEXT NOT NULL DEFAULT 'operativo' "
                "CHECK (category IN ('operativo', 'seguridad'))"
            ),
            "ALTER TABLE audit_events ADD COLUMN company_id TEXT",
            "ALTER TABLE audit_events ADD COLUMN actor TEXT",
            # Clasificación de los eventos ya registrados, según su tipo.
            (
                "UPDATE audit_events SET category = 'seguridad' WHERE "
                "event_type LIKE 'account.%' OR event_type LIKE 'session.%' "
                "OR event_type LIKE 'grant.%' OR event_type LIKE 'operation.%' "
                "OR event_type IN ('plugin.rejected', 'plugin.reviewed', 'plugin.publisher_revoked')"
            ),
            "CREATE UNIQUE INDEX audit_events_event_id ON audit_events (event_id)",
            "CREATE INDEX audit_events_company_id ON audit_events (company_id)",
        ),
        down=(
            "DROP INDEX audit_events_company_id",
            "DROP INDEX audit_events_event_id",
            "ALTER TABLE audit_events DROP COLUMN actor",
            "ALTER TABLE audit_events DROP COLUMN company_id",
            "ALTER TABLE audit_events DROP COLUMN category",
            "ALTER TABLE audit_events DROP COLUMN event_id",
            "DROP TABLE event_deliveries",
            "DROP INDEX event_outbox_status",
            "DROP TABLE event_outbox",
        ),
    ),
    Migration(
        version=9,
        name="editores_de_confianza",
        # Invariantes de los editores en la propia base, con independencia del código que escriba:
        # la clave no cambia, un editor revocado no vuelve a estar activo y no se borran editores.
        statements=(
            """
            CREATE TRIGGER plugin_publishers_key_is_immutable
            BEFORE UPDATE OF key_id, public_key ON plugin_publishers
            BEGIN
                SELECT RAISE(ABORT, 'la clave de un editor es inmutable');
            END
            """,
            """
            CREATE TRIGGER plugin_publishers_revocation_is_final
            BEFORE UPDATE OF trust_level ON plugin_publishers
            WHEN OLD.trust_level = 'revoked' AND NEW.trust_level <> 'revoked'
            BEGIN
                SELECT RAISE(ABORT, 'un editor revocado no puede volver a estar activo');
            END
            """,
            """
            CREATE TRIGGER plugin_publishers_cannot_be_deleted
            BEFORE DELETE ON plugin_publishers
            BEGIN
                SELECT RAISE(ABORT, 'los editores no se eliminan: se revocan');
            END
            """,
        ),
        down=(
            "DROP TRIGGER plugin_publishers_cannot_be_deleted",
            "DROP TRIGGER plugin_publishers_revocation_is_final",
            "DROP TRIGGER plugin_publishers_key_is_immutable",
        ),
    ),
    Migration(
        version=10,
        name="evaluaciones_e_informes",
        statements=(
            """
            CREATE TABLE audit_runs (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                company_id TEXT NOT NULL REFERENCES companies(id),
                username TEXT NOT NULL,
                profile TEXT NOT NULL CHECK (length(profile) BETWEEN 1 AND 40),
                overrides TEXT NOT NULL,
                authorization_reference TEXT NOT NULL
                    CHECK (length(authorization_reference) BETWEEN 3 AND 200),
                snapshot_sha256 TEXT NOT NULL CHECK (length(snapshot_sha256) = 64),
                engine_version TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                passed INTEGER NOT NULL CHECK (passed >= 0),
                failed INTEGER NOT NULL CHECK (failed >= 0),
                not_evaluable INTEGER NOT NULL CHECK (not_evaluable >= 0),
                risk TEXT NOT NULL
                    CHECK (risk IN ('ninguno', 'bajo', 'medio', 'alto', 'critico'))
            )
            """,
            """
            CREATE TABLE audit_findings (
                run_id TEXT NOT NULL REFERENCES audit_runs(id),
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                path TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('cumple', 'no_cumple', 'no_evaluable')),
                severity TEXT NOT NULL CHECK (severity IN ('bajo', 'medio', 'alto', 'critico')),
                observed TEXT,
                expected TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                PRIMARY KEY (run_id, rule_id)
            )
            """,
            """
            CREATE TRIGGER audit_runs_are_immutable
            BEFORE UPDATE ON audit_runs
            BEGIN
                SELECT RAISE(ABORT, 'una evaluación no se modifica');
            END
            """,
            """
            CREATE TRIGGER audit_runs_cannot_be_deleted
            BEFORE DELETE ON audit_runs
            BEGIN
                SELECT RAISE(ABORT, 'una evaluación no se elimina');
            END
            """,
            """
            CREATE TRIGGER audit_findings_are_immutable
            BEFORE UPDATE ON audit_findings
            BEGIN
                SELECT RAISE(ABORT, 'los hallazgos no se modifican');
            END
            """,
            """
            CREATE TRIGGER audit_findings_cannot_be_deleted
            BEFORE DELETE ON audit_findings
            BEGIN
                SELECT RAISE(ABORT, 'los hallazgos no se eliminan');
            END
            """,
            """
            CREATE TABLE report_exports (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                run_id TEXT NOT NULL REFERENCES audit_runs(id),
                company_id TEXT NOT NULL REFERENCES companies(id),
                format TEXT NOT NULL CHECK (format IN ('json', 'csv', 'html', 'txt')),
                username TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TRIGGER report_exports_are_immutable
            BEFORE UPDATE ON report_exports
            BEGIN
                SELECT RAISE(ABORT, 'un informe exportado no se modifica');
            END
            """,
            """
            CREATE TRIGGER report_exports_cannot_be_deleted
            BEFORE DELETE ON report_exports
            BEGIN
                SELECT RAISE(ABORT, 'un informe exportado no se elimina');
            END
            """,
        ),
        down=(
            "DROP TRIGGER report_exports_cannot_be_deleted",
            "DROP TRIGGER report_exports_are_immutable",
            "DROP TABLE report_exports",
            "DROP TRIGGER audit_findings_cannot_be_deleted",
            "DROP TRIGGER audit_findings_are_immutable",
            "DROP TABLE audit_findings",
            "DROP TRIGGER audit_runs_cannot_be_deleted",
            "DROP TRIGGER audit_runs_are_immutable",
            "DROP TABLE audit_runs",
        ),
    ),
    Migration(
        version=11,
        name="cuarentena_y_version_anterior_de_plugins",
        statements=(
            # Un plugin en cuarentena no puede habilitarse. La clave incluye la versión: liberar
            # o actualizar no afecta a una cuarentena de otra versión.
            """
            CREATE TABLE plugin_quarantine (
                plugin_id TEXT NOT NULL,
                version TEXT NOT NULL,
                reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 200),
                username TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (plugin_id, version)
            )
            """,
            # Una sola versión anterior por plugin: la que se restaura al revertir.
            """
            CREATE TABLE plugin_history (
                plugin_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                publisher_key_id TEXT NOT NULL REFERENCES plugin_publishers (key_id),
                integrity_sha256 TEXT NOT NULL CHECK (length(integrity_sha256) = 64),
                dependencies TEXT NOT NULL,
                retired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """,
        ),
        down=(
            "DROP TABLE plugin_history",
            "DROP TABLE plugin_quarantine",
        ),
    ),
    Migration(
        version=12,
        name="vinculo_de_revisiones_y_auditoria_inmutable",
        statements=(
            # Una aprobación vale solo para el editor, la versión y el SHA-256 que el revisor vio.
            # Las filas anteriores a esta migración no tienen estos datos: no autorizan nada.
            (
                "ALTER TABLE plugin_reviews ADD COLUMN publisher_key_id TEXT NOT NULL DEFAULT '' "
                "CHECK (length(publisher_key_id) <= 64)"
            ),
            (
                "ALTER TABLE plugin_reviews ADD COLUMN integrity_sha256 TEXT NOT NULL DEFAULT '' "
                "CHECK (length(integrity_sha256) IN (0, 64))"
            ),
            """
            CREATE TRIGGER plugin_reviews_are_immutable BEFORE UPDATE ON plugin_reviews
            BEGIN SELECT RAISE(ABORT, 'una decisión de revisión no se modifica'); END
            """,
            """
            CREATE TRIGGER plugin_reviews_cannot_be_deleted BEFORE DELETE ON plugin_reviews
            BEGIN SELECT RAISE(ABORT, 'una decisión de revisión no se elimina'); END
            """,
            # Los eventos de auditoría solo se añaden. Quien tenga acceso a la base no puede
            # reescribir ni borrar el historial sin dejar la base en un estado que el motor rechace.
            """
            CREATE TRIGGER audit_events_are_immutable BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'un evento de auditoría no se modifica'); END
            """,
            """
            CREATE TRIGGER audit_events_cannot_be_deleted BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'un evento de auditoría no se elimina'); END
            """,
        ),
        down=(
            "DROP TRIGGER audit_events_cannot_be_deleted",
            "DROP TRIGGER audit_events_are_immutable",
            "DROP TRIGGER plugin_reviews_cannot_be_deleted",
            "DROP TRIGGER plugin_reviews_are_immutable",
            "ALTER TABLE plugin_reviews DROP COLUMN integrity_sha256",
            "ALTER TABLE plugin_reviews DROP COLUMN publisher_key_id",
        ),
    ),
    Migration(
        version=13,
        name="reencolado_controlado_de_eventos",
        # Contadores de reencolado: cuántas veces se devolvió un evento fallido a la cola y cuándo.
        # La constancia completa (quién y cuándo) queda en la auditoría, que no se reescribe.
        statements=(
            (
                "ALTER TABLE event_outbox ADD COLUMN requeues INTEGER NOT NULL DEFAULT 0 "
                "CHECK (requeues >= 0)"
            ),
            "ALTER TABLE event_outbox ADD COLUMN last_requeued_at TEXT",
        ),
        down=(
            "ALTER TABLE event_outbox DROP COLUMN last_requeued_at",
            "ALTER TABLE event_outbox DROP COLUMN requeues",
        ),
    ),
    Migration(
        version=14,
        name="pruebas_http",
        # Motor de pruebas HTTP. Los objetivos, las ejecuciones, los resultados y las exportaciones
        # no se modifican ni se borran. Un resultado solo se inserta en una ejecución en curso, y una
        # ejecución se cierra una única vez. Ninguna tabla guarda contraseñas, cookies ni cuerpos de
        # respuesta: solo códigos, tiempos, resultados y motivos.
        statements=(
            """
            CREATE TABLE http_targets (
                origin TEXT PRIMARY KEY CHECK (origin GLOB 'http*' AND length(origin) BETWEEN 8 AND 300),
                registered_at TEXT NOT NULL,
                registered_by TEXT NOT NULL CHECK (length(registered_by) BETWEEN 3 AND 40)
            )
            """,
            """
            CREATE TRIGGER http_targets_are_immutable BEFORE UPDATE ON http_targets
            BEGIN SELECT RAISE(ABORT, 'los objetivos registrados no se modifican'); END
            """,
            """
            CREATE TRIGGER http_targets_are_not_deleted BEFORE DELETE ON http_targets
            BEGIN SELECT RAISE(ABORT, 'los objetivos registrados no se borran'); END
            """,
            """
            CREATE TABLE http_runs (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                suite TEXT NOT NULL CHECK (length(suite) BETWEEN 1 AND 60),
                origin TEXT NOT NULL REFERENCES http_targets(origin),
                schema_sha256 TEXT NOT NULL CHECK (length(schema_sha256) = 64),
                requested_by TEXT NOT NULL CHECK (length(requested_by) BETWEEN 3 AND 40),
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL CHECK (status IN ('en_curso', 'completada', 'cancelada')),
                cases INTEGER NOT NULL CHECK (cases >= 0),
                requests INTEGER NOT NULL DEFAULT 0 CHECK (requests >= 0),
                CHECK ((status = 'en_curso') = (finished_at IS NULL))
            )
            """,
            """
            CREATE TRIGGER http_runs_close_once BEFORE UPDATE ON http_runs
            WHEN OLD.status <> 'en_curso'
            BEGIN SELECT RAISE(ABORT, 'una ejecución cerrada no se modifica'); END
            """,
            """
            CREATE TRIGGER http_runs_are_not_deleted BEFORE DELETE ON http_runs
            BEGIN SELECT RAISE(ABORT, 'las ejecuciones no se borran'); END
            """,
            """
            CREATE TABLE http_results (
                run_id TEXT NOT NULL REFERENCES http_runs(id),
                position INTEGER NOT NULL CHECK (position >= 1),
                case_id TEXT NOT NULL CHECK (length(case_id) BETWEEN 1 AND 120),
                form_id TEXT NOT NULL CHECK (length(form_id) BETWEEN 1 AND 60),
                form_type TEXT NOT NULL,
                account TEXT,
                outcome TEXT NOT NULL CHECK (outcome IN ('PASS', 'FAIL', 'BLOCKED', 'ERROR', 'SKIPPED')),
                expected TEXT NOT NULL,
                observed TEXT NOT NULL,
                http_status INTEGER CHECK (http_status IS NULL OR http_status BETWEEN 0 AND 999),
                duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
                reason TEXT NOT NULL CHECK (length(reason) <= 300),
                PRIMARY KEY (run_id, position)
            )
            """,
            """
            CREATE TRIGGER http_results_only_while_open BEFORE INSERT ON http_results
            WHEN (SELECT status FROM http_runs WHERE id = NEW.run_id) <> 'en_curso'
            BEGIN SELECT RAISE(ABORT, 'los resultados solo se añaden a una ejecución en curso'); END
            """,
            """
            CREATE TRIGGER http_results_are_immutable BEFORE UPDATE ON http_results
            BEGIN SELECT RAISE(ABORT, 'los resultados no se modifican'); END
            """,
            """
            CREATE TRIGGER http_results_are_not_deleted BEFORE DELETE ON http_results
            BEGIN SELECT RAISE(ABORT, 'los resultados no se borran'); END
            """,
            """
            CREATE TABLE http_exports (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                run_id TEXT NOT NULL REFERENCES http_runs(id),
                format TEXT NOT NULL CHECK (format IN ('json', 'csv', 'html', 'txt')),
                requested_by TEXT NOT NULL CHECK (length(requested_by) BETWEEN 3 AND 40),
                relative_path TEXT NOT NULL UNIQUE CHECK (length(relative_path) BETWEEN 1 AND 300),
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TRIGGER http_exports_only_for_closed_runs BEFORE INSERT ON http_exports
            WHEN (SELECT status FROM http_runs WHERE id = NEW.run_id) = 'en_curso'
            BEGIN SELECT RAISE(ABORT, 'no se exporta una ejecución en curso'); END
            """,
            """
            CREATE TRIGGER http_exports_are_immutable BEFORE UPDATE ON http_exports
            BEGIN SELECT RAISE(ABORT, 'las exportaciones no se modifican'); END
            """,
            """
            CREATE TRIGGER http_exports_are_not_deleted BEFORE DELETE ON http_exports
            BEGIN SELECT RAISE(ABORT, 'las exportaciones no se borran'); END
            """,
        ),
        down=(
            "DROP TABLE http_exports",
            "DROP TABLE http_results",
            "DROP TABLE http_runs",
            "DROP TABLE http_targets",
        ),
    ),
    Migration(
        version=15,
        name="pruebas_motivo_cierre",
        # Motivo de cierre de cada ejecución del motor de pruebas: distingue la cancelación del
        # operador, el fallo técnico, el cambio de DNS y la ejecución interrumpida y recuperada.
        # Columna nueva y nula: las ejecuciones ya cerradas conservan NULL.
        statements=(
            (
                "ALTER TABLE http_runs ADD COLUMN close_reason TEXT CHECK (close_reason IS NULL OR "
                "close_reason IN ('cancelada_por_operador', 'fallo_tecnico', 'cambio_dns', "
                "'interrumpida_recuperada'))"
            ),
        ),
        down=("ALTER TABLE http_runs DROP COLUMN close_reason",),
    ),
    Migration(
        version=16,
        name="pruebas_arrendamiento",
        # Arrendamiento de cada ejecución en curso: el proceso que la ejecuta renueva esta fila con cada
        # solicitud. Otro proceso solo puede recuperar una ejecución cuyo arrendamiento ha caducado, así
        # que la GUI, la terminal y la CLI no se cierran las ejecuciones unas a otras.
        # Tabla operativa: no guarda evidencia, por lo que no está protegida al revertir.
        statements=(
            (
                "CREATE TABLE http_run_leases ("
                "run_id TEXT PRIMARY KEY REFERENCES http_runs(id), "
                "renewed_at TEXT NOT NULL)"
            ),
        ),
        down=("DROP TABLE http_run_leases",),
    ),
    Migration(
        version=17,
        name="pruebas_excepciones_publicas",
        # Excepción autorizada para contactar un objetivo con direcciones públicas. Es evidencia de quién
        # la autorizó y por qué: no se modifica ni se borra, y revertirla exige discard_data=True.
        statements=(
            (
                "CREATE TABLE http_public_exceptions ("
                "origin TEXT PRIMARY KEY REFERENCES http_targets(origin), "
                "reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 300), "
                "authorized_by TEXT NOT NULL CHECK (length(authorized_by) BETWEEN 3 AND 40), "
                "authorized_at TEXT NOT NULL)"
            ),
            (
                "CREATE TRIGGER http_public_exceptions_are_immutable "
                "BEFORE UPDATE ON http_public_exceptions "
                "BEGIN SELECT RAISE(ABORT, 'las excepciones autorizadas no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_public_exceptions_are_not_deleted "
                "BEFORE DELETE ON http_public_exceptions "
                "BEGIN SELECT RAISE(ABORT, 'las excepciones autorizadas no se borran'); END"
            ),
        ),
        down=(
            "DROP TRIGGER http_public_exceptions_are_not_deleted",
            "DROP TRIGGER http_public_exceptions_are_immutable",
            "DROP TABLE http_public_exceptions",
        ),
    ),
    Migration(
        version=18,
        name="pruebas_autorizaciones",
        # Autorización de un objetivo con direcciones públicas. Tres registros distintos, todos de solo
        # añadir: la declaración del administrador (quién, referencia, motivo, caducidad), la verificación
        # técnica de control (método y direcciones que recogió) y la revocación. Una verificación o una
        # revocación nunca modifica la declaración: se añade otra fila. Las excepciones anteriores
        # (http_public_exceptions) no se convierten: no tienen verificación y no autorizan nada.
        statements=(
            (
                "CREATE TABLE http_authorizations ("
                "id TEXT PRIMARY KEY CHECK (length(id) = 36), "
                "origin TEXT NOT NULL REFERENCES http_targets(origin), "
                "reference TEXT NOT NULL CHECK (length(reference) BETWEEN 3 AND 120), "
                "reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 300), "
                "declared_by TEXT NOT NULL CHECK (length(declared_by) BETWEEN 3 AND 40), "
                "declared_at TEXT NOT NULL, "
                "expires_at TEXT NOT NULL, "
                "evidence_sha256 TEXT CHECK (evidence_sha256 IS NULL OR length(evidence_sha256) = 64))"
            ),
            (
                "CREATE TRIGGER http_authorizations_are_immutable "
                "BEFORE UPDATE ON http_authorizations "
                "BEGIN SELECT RAISE(ABORT, 'las declaraciones de autorización no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_authorizations_are_not_deleted "
                "BEFORE DELETE ON http_authorizations "
                "BEGIN SELECT RAISE(ABORT, 'las declaraciones de autorización no se borran'); END"
            ),
            (
                "CREATE TABLE http_authorization_revocations ("
                "authorization_id TEXT PRIMARY KEY REFERENCES http_authorizations(id), "
                "reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 300), "
                "revoked_by TEXT NOT NULL CHECK (length(revoked_by) BETWEEN 3 AND 40), "
                "revoked_at TEXT NOT NULL)"
            ),
            (
                "CREATE TRIGGER http_authorization_revocations_are_immutable "
                "BEFORE UPDATE ON http_authorization_revocations "
                "BEGIN SELECT RAISE(ABORT, 'las revocaciones no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_authorization_revocations_are_not_deleted "
                "BEFORE DELETE ON http_authorization_revocations "
                "BEGIN SELECT RAISE(ABORT, 'las revocaciones no se borran'); END"
            ),
            (
                "CREATE TABLE http_verifications ("
                "id TEXT PRIMARY KEY CHECK (length(id) = 36), "
                "authorization_id TEXT NOT NULL REFERENCES http_authorizations(id), "
                "method TEXT NOT NULL CHECK (method IN ('dns_txt', 'http_token')), "
                "addresses TEXT NOT NULL CHECK (length(addresses) BETWEEN 2 AND 4000), "
                "verified_by TEXT NOT NULL CHECK (length(verified_by) BETWEEN 3 AND 40), "
                "verified_at TEXT NOT NULL)"
            ),
            (
                "CREATE TRIGGER http_verifications_are_immutable "
                "BEFORE UPDATE ON http_verifications "
                "BEGIN SELECT RAISE(ABORT, 'las verificaciones no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_verifications_are_not_deleted "
                "BEFORE DELETE ON http_verifications "
                "BEGIN SELECT RAISE(ABORT, 'las verificaciones no se borran'); END"
            ),
        ),
        down=(
            "DROP TRIGGER http_verifications_are_not_deleted",
            "DROP TRIGGER http_verifications_are_immutable",
            "DROP TABLE http_verifications",
            "DROP TRIGGER http_authorization_revocations_are_not_deleted",
            "DROP TRIGGER http_authorization_revocations_are_immutable",
            "DROP TABLE http_authorization_revocations",
            "DROP TRIGGER http_authorizations_are_not_deleted",
            "DROP TRIGGER http_authorizations_are_immutable",
            "DROP TABLE http_authorizations",
        ),
    ),
    Migration(
        version=19,
        name="verificacion_autorizaciones",
        # Desafíos de verificación técnica. Solo se guarda la huella SHA-256 del token: el token se muestra
        # una vez al administrador y no se puede recuperar. Un desafío pertenece a una declaración concreta.
        # Cuando una verificación se completa, se añade una fila de uso que lo consume: la unicidad de
        # challenge_id impide reutilizar un desafío aunque dos peticiones lleguen a la vez.
        statements=(
            (
                "CREATE TABLE http_verification_challenges ("
                "id TEXT PRIMARY KEY CHECK (length(id) = 36), "
                "authorization_id TEXT NOT NULL REFERENCES http_authorizations(id), "
                "method TEXT NOT NULL CHECK (method IN ('dns_txt', 'http_token')), "
                "token_sha256 TEXT NOT NULL CHECK (length(token_sha256) = 64), "
                "created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 3 AND 40), "
                "created_at TEXT NOT NULL, "
                "expires_at TEXT NOT NULL)"
            ),
            (
                "CREATE TRIGGER http_verification_challenges_are_immutable "
                "BEFORE UPDATE ON http_verification_challenges "
                "BEGIN SELECT RAISE(ABORT, 'los desafíos de verificación no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_verification_challenges_are_not_deleted "
                "BEFORE DELETE ON http_verification_challenges "
                "BEGIN SELECT RAISE(ABORT, 'los desafíos de verificación no se borran'); END"
            ),
            (
                "CREATE TABLE http_verification_results ("
                "verification_id TEXT PRIMARY KEY REFERENCES http_verifications(id), "
                "challenge_id TEXT NOT NULL UNIQUE REFERENCES http_verification_challenges(id))"
            ),
            (
                "CREATE TRIGGER http_verification_results_are_immutable "
                "BEFORE UPDATE ON http_verification_results "
                "BEGIN SELECT RAISE(ABORT, 'los usos de desafíos no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_verification_results_are_not_deleted "
                "BEFORE DELETE ON http_verification_results "
                "BEGIN SELECT RAISE(ABORT, 'los usos de desafíos no se borran'); END"
            ),
        ),
        down=(
            "DROP TRIGGER http_verification_results_are_not_deleted",
            "DROP TRIGGER http_verification_results_are_immutable",
            "DROP TABLE http_verification_results",
            "DROP TRIGGER http_verification_challenges_are_not_deleted",
            "DROP TRIGGER http_verification_challenges_are_immutable",
            "DROP TABLE http_verification_challenges",
        ),
    ),
    Migration(
        version=20,
        name="caducidad_autorizaciones",
        # Registro de caducidad. Una declaración caduca sin ningún proceso que lo anote: su vigencia se evalúa
        # cada vez que se consulta. Cuando una operación observa por primera vez que una declaración caducó, se
        # añade una fila aquí, en la misma transacción que su evento de auditoría. La clave primaria impide una
        # segunda fila para la misma declaración: así la caducidad queda registrada una sola vez.
        statements=(
            (
                "CREATE TABLE http_authorization_expirations ("
                "authorization_id TEXT PRIMARY KEY REFERENCES http_authorizations(id), "
                "expires_at TEXT NOT NULL, "
                "observed_by TEXT NOT NULL CHECK (length(observed_by) BETWEEN 3 AND 40), "
                "observed_at TEXT NOT NULL)"
            ),
            (
                "CREATE TRIGGER http_authorization_expirations_are_immutable "
                "BEFORE UPDATE ON http_authorization_expirations "
                "BEGIN SELECT RAISE(ABORT, 'las caducidades registradas no se modifican'); END"
            ),
            (
                "CREATE TRIGGER http_authorization_expirations_are_not_deleted "
                "BEFORE DELETE ON http_authorization_expirations "
                "BEGIN SELECT RAISE(ABORT, 'las caducidades registradas no se borran'); END"
            ),
        ),
        down=(
            "DROP TRIGGER http_authorization_expirations_are_not_deleted",
            "DROP TRIGGER http_authorization_expirations_are_immutable",
            "DROP TABLE http_authorization_expirations",
        ),
    ),
    Migration(
        version=21,
        name="recuperacion_contrasena",
        # Solicitudes de recuperación de contraseña. Sin correo verificado, un administrador autoriza
        # cada recuperación con un código de un solo uso (solo se guarda su hash). Una solicitud cerrada
        # no se modifica ni se borra. Una cuenta tiene como máximo una solicitud abierta: el índice único
        # parcial lo garantiza aunque lleguen peticiones simultáneas. Nadie puede aprobar la recuperación
        # de su propia cuenta: la restricción CHECK lo impone aunque se escriba la tabla directamente.
        statements=(
            """
            CREATE TABLE account_recovery_requests (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                username TEXT NOT NULL REFERENCES accounts (username),
                company_id TEXT NOT NULL REFERENCES companies (id),
                status TEXT NOT NULL CHECK (status IN (
                    'pendiente', 'aprobada', 'usada', 'bloqueada', 'caducada', 'rechazada'
                )),
                requested_at TEXT NOT NULL,
                request_expires_at TEXT NOT NULL,
                approved_by TEXT CHECK (approved_by IS NULL OR length(approved_by) BETWEEN 3 AND 40),
                approved_at TEXT,
                code_hash TEXT,
                code_expires_at TEXT,
                code_failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (code_failed_attempts >= 0),
                decided_by TEXT CHECK (decided_by IS NULL OR length(decided_by) BETWEEN 3 AND 40),
                decided_at TEXT,
                used_at TEXT,
                closed_at TEXT,
                CHECK (approved_by IS NULL OR approved_by <> username),
                CHECK (status <> 'aprobada' OR (
                    approved_by IS NOT NULL AND code_hash IS NOT NULL AND code_expires_at IS NOT NULL
                )),
                CHECK (status <> 'usada' OR (code_hash IS NULL AND used_at IS NOT NULL)),
                CHECK ((status IN ('pendiente', 'aprobada')) = (closed_at IS NULL))
            )
            """,
            (
                "CREATE UNIQUE INDEX account_recovery_one_open ON account_recovery_requests (username) "
                "WHERE status IN ('pendiente', 'aprobada')"
            ),
            (
                "CREATE INDEX account_recovery_company_status "
                "ON account_recovery_requests (company_id, status)"
            ),
            (
                "CREATE INDEX account_recovery_username_requested "
                "ON account_recovery_requests (username, requested_at)"
            ),
            (
                "CREATE TRIGGER account_recovery_cannot_be_deleted "
                "BEFORE DELETE ON account_recovery_requests "
                "BEGIN SELECT RAISE(ABORT, 'las solicitudes de recuperación no se borran'); END"
            ),
            (
                "CREATE TRIGGER account_recovery_closed_is_final "
                "BEFORE UPDATE ON account_recovery_requests "
                "WHEN OLD.status NOT IN ('pendiente', 'aprobada') "
                "BEGIN SELECT RAISE(ABORT, 'una solicitud de recuperación cerrada no se modifica'); END"
            ),
            (
                "CREATE TRIGGER account_recovery_used_only_after_approval "
                "BEFORE UPDATE OF status ON account_recovery_requests "
                "WHEN NEW.status = 'usada' AND OLD.status <> 'aprobada' "
                "BEGIN SELECT RAISE(ABORT, 'una recuperación solo se usa después de aprobarse'); END"
            ),
        ),
        down=(
            "DROP TRIGGER account_recovery_used_only_after_approval",
            "DROP TRIGGER account_recovery_closed_is_final",
            "DROP TRIGGER account_recovery_cannot_be_deleted",
            "DROP INDEX account_recovery_username_requested",
            "DROP INDEX account_recovery_company_status",
            "DROP INDEX account_recovery_one_open",
            "DROP TABLE account_recovery_requests",
        ),
    ),
    Migration(
        version=22,
        name="clave_recuperacion",
        # Claves de recuperación de los administradores. Solo se guarda el hash, y solo mientras la clave está
        # activa. Una cuenta tiene como máximo una activa. Las filas no se borran, una clave cerrada no vuelve
        # a abrirse, y ni su cuenta ni sus fechas ni su hash pueden cambiarse por otros.
        statements=(
            """
            CREATE TABLE account_recovery_keys (
                id TEXT PRIMARY KEY CHECK (length(id) = 36),
                username TEXT NOT NULL REFERENCES accounts (username),
                status TEXT NOT NULL CHECK (status IN ('activa', 'usada', 'revocada', 'caducada')),
                key_hash TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL CHECK (expires_at > created_at),
                failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
                locked_until TEXT,
                closed_at TEXT,
                close_reason TEXT,
                CHECK ((status = 'activa') = (key_hash IS NOT NULL)),
                CHECK ((status = 'activa') = (closed_at IS NULL)),
                CHECK ((status = 'activa') = (close_reason IS NULL))
            )
            """,
            (
                "CREATE UNIQUE INDEX account_recovery_keys_one_active "
                "ON account_recovery_keys (username) WHERE status = 'activa'"
            ),
            (
                "CREATE TRIGGER account_recovery_keys_cannot_be_deleted "
                "BEFORE DELETE ON account_recovery_keys "
                "BEGIN SELECT RAISE(ABORT, 'las claves de recuperación no se borran'); END"
            ),
            (
                "CREATE TRIGGER account_recovery_keys_closed_is_final "
                "BEFORE UPDATE ON account_recovery_keys WHEN OLD.status <> 'activa' "
                "BEGIN SELECT RAISE(ABORT, 'una clave de recuperación cerrada no se modifica'); END"
            ),
            (
                "CREATE TRIGGER account_recovery_keys_identity_is_immutable "
                "BEFORE UPDATE ON account_recovery_keys "
                "WHEN NEW.id IS NOT OLD.id OR NEW.username IS NOT OLD.username "
                "OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at "
                "OR (NEW.key_hash IS NOT NULL AND NEW.key_hash IS NOT OLD.key_hash) "
                "BEGIN SELECT RAISE(ABORT, 'los datos de una clave de recuperación no cambian'); END"
            ),
        ),
        down=(
            "DROP TRIGGER account_recovery_keys_identity_is_immutable",
            "DROP TRIGGER account_recovery_keys_closed_is_final",
            "DROP TRIGGER account_recovery_keys_cannot_be_deleted",
            "DROP INDEX account_recovery_keys_one_active",
            "DROP TABLE account_recovery_keys",
        ),
    ),
)

# Tablas cuyas filas se pierden al revertir una migración. Con filas dentro, la reversión se niega
# salvo que se pida explícitamente con discard_data=True.
PROTECTED_BY_MIGRATION: dict[int, tuple[str, ...]] = {
    # Empresas creadas por el administrador, y la cola de eventos con evidencia de entrega y la
    # trazabilidad de auditoría (event_id, categoría, empresa, actor) que la migración 8 añade.
    6: ("companies",),
    8: ("event_outbox", "event_deliveries", "audit_events"),
    10: ("audit_runs", "audit_findings", "report_exports"),
    17: ("http_public_exceptions",),
    18: ("http_authorizations", "http_authorization_revocations", "http_verifications"),
    19: ("http_verification_challenges", "http_verification_results"),
    20: ("http_authorization_expirations",),
    21: ("account_recovery_requests",),
    22: ("account_recovery_keys",),
    11: ("plugin_quarantine", "plugin_history"),
    12: ("plugin_reviews",),
    14: ("http_targets", "http_runs", "http_results", "http_exports"),
    15: ("http_runs",),
}

# Tablas que una migración reversible borra sin que haga falta confirmarlo: no guardan evidencia ni
# trabajo pendiente, y al volver a aplicar la migración se reconstruyen. Cada DROP TABLE de una
# reversión debe figurar aquí o en PROTECTED_BY_MIGRATION; tests/test_reversion_protegida lo comprueba.
DERIVED_TABLES: dict[int, tuple[str, ...]] = {
    # El estado de instalación se recalcula a partir de las cuentas al reaplicar la migración.
    7: ("installation",),
    # Los arrendamientos caducan solos: son control operativo, no evidencia.
    16: ("http_run_leases",),
}

# Filas que cuentan como datos protegidos. La migración 6 siembra la empresa 'plataforma', que no
# crea el administrador: revertir la 6 solo exige confirmación si hay empresas creadas después.
PROTECTED_FILTER: dict[str, str] = {"companies": "id <> 'plataforma'"}

_BOOKKEEPING = (
    "CREATE TABLE IF NOT EXISTS schema_migrations ("
    "version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
    "applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
)


def apply_migrations(
    database: Database, migrations: tuple[Migration, ...] = MIGRATIONS
) -> list[int]:
    """Aplica las migraciones pendientes y devuelve las versiones aplicadas en esta llamada."""
    _check_definitions(migrations)
    database.execute(_BOOKKEEPING)
    known = {migration.version for migration in migrations}
    applied = {int(row[0]) for row in database.fetchall("SELECT version FROM schema_migrations")}
    unknown = sorted(applied - known)
    if unknown:
        raise StorageError(f"La base de datos tiene migraciones desconocidas: {unknown}")

    newly_applied: list[int] = []
    for migration in sorted(migrations, key=lambda item: item.version):
        if migration.version in applied:
            continue
        try:
            with database.transaction() as connection:
                for statement in migration.statements:
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (?, ?)",
                    (migration.version, migration.name),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Falló la migración {migration.version}: {exc}") from exc
        newly_applied.append(migration.version)
    return newly_applied


def pending_versions(
    database: Database, migrations: tuple[Migration, ...] = MIGRATIONS
) -> list[int]:
    """Versiones que aún no están aplicadas. Una base sin tabla de control tiene todas pendientes."""
    table = database.fetchall(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
    )
    applied: set[int] = set()
    if table:
        applied = {
            int(row[0]) for row in database.fetchall("SELECT version FROM schema_migrations")
        }
    return [
        m.version
        for m in sorted(migrations, key=lambda item: item.version)
        if m.version not in applied
    ]


def rollback_migrations(
    database: Database,
    target_version: int,
    migrations: tuple[Migration, ...] = MIGRATIONS,
    *,
    discard_data: bool = False,
) -> list[int]:
    """Revierte, de la más reciente a la más antigua, las migraciones posteriores a target_version.

    Antes de ejecutar nada comprueba que todas las migraciones a revertir son reversibles y que no
    borran filas sin permiso: si una tabla de PROTECTED_BY_MIGRATION tiene filas, la reversión se
    rechaza salvo discard_data=True. Cada reversión es transaccional. Devuelve las versiones
    revertidas.
    """
    _check_definitions(migrations)
    known = {migration.version: migration for migration in migrations}
    applied = sorted(
        int(row[0]) for row in database.fetchall("SELECT version FROM schema_migrations")
    )
    to_revert = [version for version in reversed(applied) if version > target_version]
    if not discard_data:
        for version in to_revert:
            for table in PROTECTED_BY_MIGRATION.get(version, ()):
                count = _filas_protegidas(database, table)
                if count:
                    raise StorageError(
                        f"revertir la migración {version} borraría {count} fila(s) de {table}; "
                        "confirme la pérdida con discard_data=True"
                    )
    for version in to_revert:
        migration = known.get(version)
        if migration is None:
            raise StorageError(f"no se puede revertir la migración desconocida {version}")
        if not migration.down:
            raise StorageError(f"la migración {version} ({migration.name}) no es reversible")
        if _needs_drop_column(migration) and sqlite3.sqlite_version_info < MIN_SQLITE_DROP_COLUMN:
            # Se comprueba antes de cambiar nada: una reversión a medias sería peor que no empezar.
            raise StorageError(
                f"la migración {version} ({migration.name}) necesita SQLite "
                f"{_format_version(MIN_SQLITE_DROP_COLUMN)} o posterior para DROP COLUMN; "
                f"este intérprete usa SQLite {_format_version(sqlite3.sqlite_version_info)}"
            )
    for version in to_revert:
        migration = known[version]
        try:
            with database.transaction() as connection:
                for statement in migration.down:
                    connection.execute(statement)
                connection.execute("DELETE FROM schema_migrations WHERE version = ?", (version,))
        except sqlite3.Error as exc:
            raise StorageError(f"Falló la reversión de la migración {version}: {exc}") from exc
    return to_revert


# DROP COLUMN existe desde SQLite 3.35.0. Revertir una migración que lo usa exige esa versión.
MIN_SQLITE_DROP_COLUMN: tuple[int, int, int] = (3, 35, 0)


def _needs_drop_column(migration: Migration) -> bool:
    return any("DROP COLUMN" in statement.upper() for statement in migration.down)


def _filas_protegidas(database: Database, tabla: str) -> int:
    # Una base que nunca llegó a crear la tabla no tiene nada que proteger.
    existe = database.fetchall(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (tabla,)
    )
    if not existe:
        return 0
    filtro = PROTECTED_FILTER.get(tabla)
    where = f" WHERE {filtro}" if filtro else ""
    return int(database.fetchall(f"SELECT COUNT(*) FROM {tabla}{where}")[0][0])


def _format_version(version: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in version)


def _check_definitions(migrations: tuple[Migration, ...]) -> None:
    versions = [migration.version for migration in migrations]
    if versions != sorted(set(versions)) or any(version < 1 for version in versions):
        raise StorageError(
            "Las versiones de migración deben ser enteros positivos, únicos y ascendentes"
        )
