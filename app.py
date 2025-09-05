import os
import logging
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from sqlalchemy.orm import DeclarativeBase
from werkzeug.middleware.proxy_fix import ProxyFix

# Configure logging
logging.basicConfig(level=logging.DEBUG)

class Base(DeclarativeBase):
    pass

db = SQLAlchemy(model_class=Base)

# Create the app
app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "dev-secret-key-change-in-production")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Configure the database
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///siem.db")
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max file size

# Initialize extensions
db.init_app(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'auth.login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'info'

# Import models and routes
from db_models import User, Role, LogEntry, Anomaly, Alert, AuditLog, SyslogServer
from auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.logs import logs_bp
from routes.users import users_bp
from routes.realtime import realtime_bp

# Register blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(dashboard_bp, url_prefix='/dashboard')
app.register_blueprint(logs_bp, url_prefix='/logs')
app.register_blueprint(users_bp, url_prefix='/users')
app.register_blueprint(realtime_bp, url_prefix='/realtime')

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    from flask import redirect, url_for
    from flask_login import current_user
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))
    return redirect(url_for('auth.login'))

def create_default_data():
    """Create default roles and admin user if they don't exist"""
    try:
        # Create roles
        if not Role.query.first():
            admin_role = Role(name='admin', description='Administrator with full access')
            analyst_role = Role(name='analyst', description='Security analyst with analysis access')
            viewer_role = Role(name='viewer', description='Read-only access')
            
            db.session.add_all([admin_role, analyst_role, viewer_role])
            db.session.commit()
            
        # Create default admin user
        if not User.query.filter_by(username='admin').first():
            from werkzeug.security import generate_password_hash
            admin_role = Role.query.filter_by(name='admin').first()
            admin_user = User(
                username='admin',
                email='admin@siem.local',
                password_hash=generate_password_hash('admin123'),
                role=admin_role,
                is_active=True
            )
            db.session.add(admin_user)
            db.session.commit()
            logging.info("Default admin user created: admin/admin123")
            
    except Exception as e:
        logging.error(f"Error creating default data: {e}")
        db.session.rollback()

with app.app_context():
    db.create_all()
    create_default_data()

# Start background services
from services.syslog_client import SyslogService
syslog_service = SyslogService(app)
syslog_service.start()
