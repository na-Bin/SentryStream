from routes.users import users_bp
from routes.logs import logs_bp
from routes.dashboard import dashboard_bp
from auth import auth_bp
import os
import logging
from flask import Flask
from flask_login import LoginManager
from werkzeug.middleware.proxy_fix import ProxyFix
from db_models import db

# Configure logging
logging.basicConfig(level=logging.DEBUG)

login_manager = LoginManager()

# Create the app
app = Flask(__name__)
app.secret_key = os.environ.get(
    "SESSION_SECRET", "dev-secret-key-change-in-production")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Configure the database
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///siem.db"
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}

# Configure Flask-Login
app.config["LOGIN_VIEW"] = "auth.login"
app.config["LOGIN_MESSAGE"] = "Please log in to access this page."
app.config["LOGIN_MESSAGE_CATEGORY"] = "info"

# Configure upload settings
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
os.makedirs("models", exist_ok=True)  # For storing trained ML models

# Initialize extensions
db.init_app(app)
login_manager.init_app(app)


@login_manager.user_loader
def load_user(user_id):
    from db_models import User
    return User.query.get(int(user_id))


with app.app_context():
    # Import models to ensure they're registered
    import db_models as models
    db.create_all()

    # Create default admin user if none exists
    from db_models import User, Role
    from werkzeug.security import generate_password_hash

    if not User.query.first():
        # Create roles
        admin_role = Role(name='admin', description='Full system access')
        analyst_role = Role(name='analyst', description='Log analysis access')
        viewer_role = Role(name='viewer', description='Read-only access')

        db.session.add(admin_role)
        db.session.add(analyst_role)
        db.session.add(viewer_role)

        # Create default admin user
        admin_user = User(
            username='admin',
            email='admin@siem.local',
            password_hash=generate_password_hash('admin123'),
            role=admin_role,
            is_active=True
        )

        db.session.add(admin_user)
        db.session.commit()
        logging.info("Created default admin user (admin/admin123)")

# Register blueprints

app.register_blueprint(auth_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(logs_bp)
app.register_blueprint(users_bp)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
