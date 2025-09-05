from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from app import db

class Role(db.Model):
    __tablename__ = 'roles'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    users = db.relationship('User', backref='role', lazy='dynamic')
    
    def __init__(self, name=None, description=None, **kwargs):
        super().__init__(**kwargs)
        if name:
            self.name = name
        if description:
            self.description = description

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    last_login = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Foreign keys
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=False)
    
    # Relationships
    audit_logs = db.relationship('AuditLog', backref='user', lazy='dynamic')
    
    def __init__(self, username=None, email=None, password_hash=None, role=None, role_id=None, is_active=True, **kwargs):
        super().__init__(**kwargs)
        if username:
            self.username = username
        if email:
            self.email = email
        if password_hash:
            self.password_hash = password_hash
        if role:
            self.role = role
        if role_id:
            self.role_id = role_id
        if is_active is not None:
            self.is_active = is_active
    
    @property
    def is_active(self):
        return self._is_active if hasattr(self, '_is_active') else True
    
    @is_active.setter 
    def is_active(self, value):
        self._is_active = value

class LogEntry(db.Model):
    __tablename__ = 'log_entries'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    source = db.Column(db.String(128), nullable=False, index=True)
    level = db.Column(db.String(16), nullable=False, index=True)
    message = db.Column(db.Text, nullable=False)
    raw_log = db.Column(db.Text)
    processed = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    anomalies = db.relationship('Anomaly', backref='log_entry', lazy='dynamic', cascade='all, delete-orphan')
    
    def __init__(self, timestamp=None, source=None, level=None, message=None, raw_log=None, **kwargs):
        super().__init__(**kwargs)
        if timestamp:
            self.timestamp = timestamp
        if source:
            self.source = source
        if level:
            self.level = level
        if message:
            self.message = message
        if raw_log:
            self.raw_log = raw_log

class Anomaly(db.Model):
    __tablename__ = 'anomalies'
    
    id = db.Column(db.Integer, primary_key=True)
    algorithm = db.Column(db.String(64), nullable=False)
    score = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(16), nullable=False)  # low, medium, high, critical
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Foreign keys
    log_entry_id = db.Column(db.Integer, db.ForeignKey('log_entries.id'), nullable=False)
    
    # Relationships
    alerts = db.relationship('Alert', backref='anomaly', lazy='dynamic')
    
    def __init__(self, algorithm=None, score=None, severity=None, description=None, log_entry=None, **kwargs):
        super().__init__(**kwargs)
        if algorithm:
            self.algorithm = algorithm
        if score is not None:
            self.score = score
        if severity:
            self.severity = severity
        if description:
            self.description = description
        if log_entry:
            self.log_entry = log_entry

class Alert(db.Model):
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255))
    severity = db.Column(db.String(16), nullable=False)
    status = db.Column(db.String(16), default='open')  # open, investigating, resolved
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Foreign keys
    anomaly_id = db.Column(db.Integer, db.ForeignKey('anomalies.id'), nullable=False)
    
    def __init__(self, title=None, severity=None, status='open', anomaly=None, **kwargs):
        super().__init__(**kwargs)
        if title:
            self.title = title
        if severity:
            self.severity = severity
        if status:
            self.status = status
        if anomaly:
            self.anomaly = anomaly

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(64), nullable=False)
    resource = db.Column(db.String(128))
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Foreign keys
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    
    def __init__(self, action=None, resource=None, details=None, ip_address=None, user=None, **kwargs):
        super().__init__(**kwargs)
        if action:
            self.action = action
        if resource:
            self.resource = resource
        if details:
            self.details = details
        if ip_address:
            self.ip_address = ip_address
        if user:
            self.user = user

class SyslogServer(db.Model):
    __tablename__ = 'syslog_servers'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, default=514)
    protocol = db.Column(db.String(8), default='UDP')  # UDP or TCP
    is_active = db.Column(db.Boolean, default=True)
    is_connected = db.Column(db.Boolean, default=False)
    last_connected = db.Column(db.DateTime)
    last_error = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def __init__(self, name=None, host=None, port=514, protocol='UDP', is_active=True, **kwargs):
        super().__init__(**kwargs)
        if name:
            self.name = name
        if host:
            self.host = host
        if port:
            self.port = port
        if protocol:
            self.protocol = protocol
        if is_active is not None:
            self.is_active = is_active
