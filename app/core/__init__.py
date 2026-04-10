import os
from flask import Flask
from flask_socketio import SocketIO
from flask_cors import CORS

socketio = SocketIO(cors_allowed_origins="*", async_mode="threading", ping_timeout=30, ping_interval=10)

# __file__ is /project/app/core/__init__.py
# project root is 2 levels up from app/core/
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def create_app(config_object=None):
    app = Flask(
        __name__,
        template_folder=os.path.join(_PROJECT_ROOT, "templates"),
        static_folder=os.path.join(_PROJECT_ROOT, "static"),
    )

    if config_object is None:
        from app.core.config import Config
        config_object = Config

    app.config.from_object(config_object)

    # Enable CORS for all Flask routes (covers REST API + initial page load)
    CORS(app, resources={r"/*": {"origins": "*"}})

    socketio.init_app(app)

    from app.routes.main import bp as main_bp
    app.register_blueprint(main_bp)

    from app.sockets import events  # noqa: F401

    return app
