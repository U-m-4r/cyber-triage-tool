"""Flask application factory, request policy and command-line entry point."""
import hmac
import logging
import os
import sys
from pathlib import Path

# Support direct execution as well as the WSGI and module entry points.
ROOT_DIR = str(Path(__file__).resolve().parents[1])
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from flask import Flask, current_app, g, request
from flask_cors import CORS
from pymongo.errors import PyMongoError
from werkzeug.exceptions import HTTPException

from backend.config import load_config
from backend.db import DatabaseUnavailable, check_connection, close_db, get_db, init_db
from backend.integration import DEMO_IDS as DEMO_IDS
from backend.integration import LIVE_CASES, now, persist_intake
from backend.routes.cases import _case_response as _case_response
from backend.routes.cases import create_cases_blueprint
from backend.routes.intake import create_intake_blueprint
from backend.routes.models import get_cached_supervised_detector as get_cached_supervised_detector
from backend.routes.models import create_models_blueprint
from backend.routes.models import scorer as scorer
from backend.routes.reports import create_reports_blueprint
from backend.routes.shared import _api_error, _clean_mongo_doc, _is_demo_case
from backend.routes.shared import compute_sha256 as compute_sha256
from backend import screening as screening


logger = logging.getLogger(__name__)


def _request_token():
    """Extract a token from Authorization: Bearer <t> or the X-API-Key header."""
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("X-API-Key", "").strip()


def create_app(config=None):
    """Build an application without network access, schema writes or demo seeding."""
    application = Flask(__name__)
    application.config.update(load_config(config))
    CORS(application, origins=application.config["CORS_ORIGINS"])
    # Resolve the shared services at request time, including for isolated app instances.
    def database_available():
        return check_connection()

    def database():
        return get_db()

    def save_intake(*args, **kwargs):
        return persist_intake(*args, **kwargs)

    application.register_blueprint(create_cases_blueprint(
        check_connection=database_available, get_db=database,
    ))
    application.register_blueprint(create_intake_blueprint(
        check_connection=database_available, get_db=database, persist_intake=save_intake,
    ))
    application.register_blueprint(create_models_blueprint(check_connection=database_available))
    application.register_blueprint(create_reports_blueprint(
        check_connection=database_available,
        get_db=database,
        api_error=_api_error,
        is_demo_case=_is_demo_case,
        clean_mongo_doc=_clean_mongo_doc,
    ))

    @application.after_request
    def describe_intake_reuse(response):
        if getattr(g, 'intake_reused', False) and response.is_json and response.status_code < 300:
            data = response.get_json()
            data['intake_reused'] = True
            data['intake_message'] = 'Existing complete intake reused; no new artifacts or custody entries created.'
            response.set_data(application.json.dumps(data))
        return response

    @application.before_request
    def protect_api():
        # One policy also covers routes added later. Health checks expose no case data.
        if request.path.startswith("/api/") and request.path not in {
            "/api/health", "/api/ready", "/api/forensics/capabilities"
        } and request.method != "OPTIONS":
            token = current_app.config["API_TOKEN"]
            if token and not hmac.compare_digest(_request_token().encode(), token.encode()):
                return _api_error("Missing or invalid API token.", 401, "UNAUTHORIZED")
        if request.path in {"/api/analyze", "/api/ingest", "/api/forensics/ingest"} and request.method == "POST":
            case_id = request.form.get("caseId")
            if case_id:
                if not check_connection():
                    return _api_error("Case intake requires an available database.", 503, "DB_UNAVAILABLE")
                if not get_db().cases.find_one({**LIVE_CASES, "id": case_id}, {"_id": 1}):
                    return _api_error("Case not found.", 404, "CASE_NOT_FOUND")

    @application.errorhandler(PyMongoError)
    @application.errorhandler(DatabaseUnavailable)
    def database_error(error):
        logger.warning("Database operation failed (%s)", type(error).__name__)
        return _api_error("Database unavailable; the operation was not confirmed.", 503, "DB_UNAVAILABLE")

    @application.errorhandler(HTTPException)
    def http_error(error):
        return _api_error(error.description, error.code, f"HTTP_{error.code}")

    @application.errorhandler(Exception)
    def unexpected_error(error):
        logger.error("Request failed (%s)", type(error).__name__)
        return _api_error("Request failed. Check server diagnostics.", 500, "INTERNAL_ERROR")

    @application.cli.command("check-config")
    def check_config_command():
        """Validate configuration without connecting to services or printing secrets."""
        import click
        click.echo(f"Configuration valid: environment={application.config['APP_ENV']}, "
                   f"database={application.config['DB_MODE']}, "
                   f"auth={'enabled' if application.config['API_TOKEN'] else 'disabled'}")

    @application.cli.command("init-db")
    def init_database_command():
        """Explicitly create indexes; never insert sample investigations."""
        import click
        try:
            init_db()
            click.echo("Database indexes initialized.")
        except (PyMongoError, DatabaseUnavailable):
            raise click.ClickException("Database unavailable; check configuration and service.") from None
        finally:
            close_db(application)

    @application.cli.command('recover-intake')
    @__import__('click').argument('intake_id')
    def recover_intake_command(intake_id):
        """Unlock a crashed local intake, only after its owning process has exited."""
        import click
        import socket
        db = get_db()
        doc = db.ingestions.find_one({'id':intake_id, 'recoverable':True})
        if not doc or doc.get('worker_host') != socket.gethostname():
            raise click.ClickException('No stalled intake owned by this host.')
        pid = doc.get('worker_pid')
        if type(pid) is not int or pid <= 0:
            raise click.ClickException('Owning process identity unavailable; manual reconciliation required.')
        if os.name == 'nt':
            import ctypes
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.restype = ctypes.c_void_p
            handle = kernel.OpenProcess(0x1000, False, pid)
            if handle:
                kernel.CloseHandle(ctypes.c_void_p(handle))
                raise click.ClickException('Owning process still exists; stop it before recovering this intake.')
            if ctypes.get_last_error() != 87:  # invalid PID; access denied is not proof of death
                raise click.ClickException('Cannot verify that owning process has exited.')
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                pass
            except PermissionError:
                raise click.ClickException('Cannot verify owning process.') from None
            else:
                raise click.ClickException('Owning process still exists; stop it before recovering this intake.')
        if doc['status'] == 'processing':
            db.ingestions.update_one({'_id':doc['_id'], 'status':'processing', 'worker_pid':pid},
                {'$set':{'status':'failed','recovered_at':now(),
                     'recovery':'Retry the same evidence/request key to resume without duplicates.'}})
        db.intake_locks.delete_one({'intake_id':intake_id, 'worker_pid':pid})
        click.echo('Stalled intake unlocked. Retry the same file/request key; existing records retain their IDs.')

    return application


# Keep the existing WSGI entry point and imports compatible; construction is inert.
app = create_app()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    logger.info("Starting Cyber Triage: environment=%s, database=%s, auth=%s",
                app.config["APP_ENV"], app.config["DB_MODE"], bool(app.config["API_TOKEN"]))
    try:
        app.run(host="127.0.0.1", port=5001, debug=app.config["DEBUG"])
    finally:
        close_db(app)
