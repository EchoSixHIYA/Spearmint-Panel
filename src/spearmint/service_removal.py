"""Remove a service registration while leaving the workload in place."""

import sqlite3
import time
from contextlib import ExitStack
from uuid import uuid4

from . import auth, frp_runtime
from .catalog import get_service, require_idle
from .control import ControlError
from .native_process import process_driver
from .peer.operation_policy import required_version
from .peer.projection import publish
from .peer.grove_service_admin import GroveServiceAdmin
from .state import State, StateError, audit


def latest_operation(db: sqlite3.Connection, service_id: str) -> str | None:
    row = db.execute("SELECT id FROM operation WHERE service_id=? ORDER BY rowid DESC LIMIT 1", (service_id,)).fetchone()
    return row[0] if row else None


def unregister(state: State, service_id: str, *, actor: auth.Actor | GroveServiceAdmin | None = None,
               version: int | None = None, handover: bool = False) -> None:
    frp_runtime.reconcile(state)
    with state.connect() as db:
        db.execute("BEGIN")
        service = get_service(db, service_id)
        previous_operation = latest_operation(db, service_id) if service else None
    if service is None and actor is None:
        raise StateError("Unknown service ID")
    if service is not None and service.driver == "process" and not service.existing_system_service:
        if process_driver(state).inspect(service).status not in {"stopped", "failed"}:
            raise ControlError(409, "Stop the managed process before unregistering it")

    def check_registration(db, expected_operation):
        if isinstance(actor, GroveServiceAdmin):
            actor.require(db)
        elif actor is not None:
            session = auth.active_session(db, actor.token_hash, int(time.time()))
            if session is None or session["id"] != actor.account_id:
                raise ControlError(401, "Sign in required")
            if session["role"] != "node_admin":
                raise ControlError(403, "Node administrator required")
        current = get_service(db, service_id)
        if current is None and actor is not None:
            return False
        if current != service or (version is not None and version != current.version):
            raise ControlError(409, "The service changed. Refresh its details before unregistering")
        if actor is not None and required_version(db, service_id) == 2:
            raise ControlError(409, "Unregister services requiring independent approval from the node terminal")
        try:
            require_idle(db, service_id)
        except StateError as error:
            raise ControlError(409, str(error)) from error
        if latest_operation(db, service_id) != expected_operation:
            raise ControlError(409, "The service changed during the check. Retry unregistering")
        if db.execute("SELECT 1 FROM frp_exposure WHERE service_id=? AND status IN (?,?,?)",
                      (service_id, *frp_runtime.ACTIVE)).fetchone():
            raise ControlError(409, "Revoke the active FRP mappings before unregistering this service")
        return True

    def release_failed(reservation):
        with state.connect(write=True) as db:
            db.execute("UPDATE operation SET status='failed', message=?, updated_at=? WHERE id=? AND status='running'",
                       ('系统托管交接未完成', int(time.time()), reservation))

    # Do not hold a SQLite writer across host calls and startup observation.
    # Recheck both the session and the service revision before committing.
    with ExitStack() as undo:
        if handover:
            from .service_handoff import handoff
            if actor is None:
                raise ControlError(403, 'Administrator session required for handoff')
            with state.connect(write=True) as db:
                if not check_registration(db, previous_operation):
                    raise ControlError(409, 'Service no longer registered')
                reservation = uuid4().hex
                now = int(time.time())
                db.execute("INSERT INTO operation VALUES (?,?,?,?,?,'start','running',?,?,?)",
                           (reservation, service_id, actor.operation_actor, actor.address, 'handoff:' + reservation,
                            '正在交给系统托管', now, now))
            undo.callback(release_failed, reservation)
            task = undo.enter_context(handoff(state, service))
        with state.connect(write=True) as db:
            if handover and not db.execute(
                    "UPDATE operation SET status='succeeded', message=?, updated_at=? WHERE id=? AND status='running'",
                    ('已交给系统托管', int(time.time()), reservation)).rowcount:
                raise ControlError(409, 'Service handoff interrupted')
            if not check_registration(db, reservation if handover else previous_operation):
                if handover:
                    raise ControlError(409, 'Service registration changed during handoff')
                return
            if handover:
                audit(db, actor.operation_actor, actor.address, "service.handed_off", task)
            db.execute("DELETE FROM service WHERE id=?", (service_id,))
            publish(db, service_id)
            audit(db, actor.operation_actor if actor else "admin", actor.address if actor else "local",
                  "service.unregistered", service_id)
