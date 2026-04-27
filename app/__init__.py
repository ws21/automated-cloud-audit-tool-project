from flask import Flask, redirect, url_for

# Database
from app.models.database import init_db

# Blueprints
from app.routes.auth_routes import auth_bp
from app.routes.user_routes import user_bp
from app.routes.audit_routes import audit_bp
from app.routes.admin_routes import admin_bp


def create_app():

    app = Flask(__name__)

    # Secret key for session
    app.secret_key = "!@#$%^&*()"

    # Initialize database
    init_db()

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(admin_bp)

    # Home route
    @app.route("/")
    def home():
        return redirect(url_for("auth.login"))

    return app