from flask import Flask

from app.config import Config, get_resource_root
from app.database.migrations import (
    upgrade_demo_schema,
    upgrade_phase1_discovery_schema,
    upgrade_phase2_identity_schema,
    upgrade_phase6_schema
)
from app.extensions import db, socketio
from app.monitoring.monitoring_manager import MonitoringManager
from app.routes.demo import demo_bp
from app.routes.discovery import discovery_bp
from app.routes.monitoring import monitoring_bp
from app.routes.pages import dashboard_bp
from app.routes.trusted_devices import trusted_devices_bp
from app.services.discovery_service import (
    DiscoveryService,
    create_default_registry
)


def create_app(config=None):
    resource_root = get_resource_root()
    app = Flask(
        __name__,
        template_folder=str(resource_root / "templates"),
        static_folder=str(resource_root / "static")
    )
    app.config.from_object(Config)

    if config is not None:
        app.config.from_mapping(config)

    db.init_app(app)
    socketio.init_app(
        app,
        async_mode=app.config["SOCKETIO_ASYNC_MODE"]
    )
    app.register_blueprint(trusted_devices_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(demo_bp)
    app.register_blueprint(discovery_bp)
    app.register_blueprint(dashboard_bp)
    app.extensions["monitoring_manager"] = MonitoringManager(
        app,
        socketio,
        queue_size=app.config["MONITORING_QUEUE_SIZE"],
        stop_timeout=app.config["MONITORING_STOP_TIMEOUT"]
    )
    registry = create_default_registry()
    app.extensions["discovery_registry"] = registry
    app.extensions["discovery_service"] = DiscoveryService(app, registry)

    with app.app_context():
        db.create_all()
        upgrade_phase6_schema()
        upgrade_demo_schema()
        upgrade_phase1_discovery_schema()
        upgrade_phase2_identity_schema()

    return app
