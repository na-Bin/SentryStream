from sqlalchemy import Text, JSON
from datetime import datetime
from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()


class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(200))
    users = db.relationship('User', backref='role', lazy=True)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    last_login = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class LogEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False)
    source = db.Column(db.String(100))  # Source system/application
    level = db.Column(db.String(20))    # INFO, WARNING, ERROR, etc.
    message = db.Column(Text, nullable=False)
    raw_data = db.Column(Text)          # Original raw log data
    features = db.Column(JSON)          # Extracted features for ML
    processed = db.Column(db.Boolean, default=False)
    uploaded_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Anomaly(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    log_entry_id = db.Column(db.Integer, db.ForeignKey(
        'log_entry.id'), nullable=False)
    # isolation_forest, lof, svm
    algorithm = db.Column(db.String(50), nullable=False)
    score = db.Column(db.Float, nullable=False)           # Anomaly score
    # low, medium, high, critical
    severity = db.Column(db.String(20), default='medium')
    # AI-generated description
    description = db.Column(Text)
    acknowledged = db.Column(db.Boolean, default=False)
    acknowledged_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    acknowledged_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    log_entry = db.relationship('LogEntry', backref='anomalies')


class ModelConfig(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    algorithm = db.Column(db.String(50), nullable=False)
    parameters = db.Column(JSON)
    model_path = db.Column(db.String(200))  # Path to saved model file
    trained_at = db.Column(db.DateTime, default=datetime.utcnow)
    training_samples = db.Column(db.Integer)
    is_active = db.Column(db.Boolean, default=True)


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    anomaly_id = db.Column(db.Integer, db.ForeignKey(
        'anomaly.id'), nullable=False)
    alert_type = db.Column(db.String(50), default='anomaly')
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(Text)
    severity = db.Column(db.String(20), default='medium')
    # open, investigating, resolved
    status = db.Column(db.String(20), default='open')
    assigned_to = db.Column(db.Integer, db.ForeignKey('user.id'))
    resolved_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    resolved_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    anomaly = db.relationship('Anomaly', backref='alerts')


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    resource = db.Column(db.String(100))
    details = db.Column(Text)
    ip_address = db.Column(db.String(50))
    user_agent = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship('User', backref='audit_logs')
