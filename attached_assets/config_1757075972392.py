"""
Configuration settings for the SIEM system
"""

import os
from pathlib import Path

# Base directory
BASE_DIR = Path(__file__).resolve().parent

# Flask configuration
class Config:
    # Security
    SECRET_KEY = os.environ.get('SESSION_SECRET', 'dev-secret-key-change-in-production')
    
    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', f'sqlite:///{BASE_DIR / "siem.db"}')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_recycle': 300,
        'pool_pre_ping': True,
    }
    
    # File uploads
    UPLOAD_FOLDER = BASE_DIR / 'uploads'
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max file size
    ALLOWED_EXTENSIONS = {'txt', 'log', 'csv', 'json', 'syslog'}
    
    # Model storage
    MODEL_FOLDER = BASE_DIR / 'models'
    
    # Flask-Login
    LOGIN_VIEW = 'auth.login'
    LOGIN_MESSAGE = 'Please log in to access this page.'
    LOGIN_MESSAGE_CATEGORY = 'info'
    
    # Logging
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'DEBUG')
    LOG_FILE = BASE_DIR / 'logs' / 'siem.log'
    
    # Anomaly detection settings
    ANOMALY_DETECTION = {
        'min_training_samples': 50,
        'max_training_samples': 5000,
        'batch_size': 100,
        'contamination_rate': 0.05,
        'algorithms': {
            'isolation_forest': {
                'contamination': 0.05,
                'n_estimators': 100,
                'random_state': 42,
                'max_samples': 'auto',
                'max_features': 1.0
            },
            'lof': {
                'n_neighbors': 20,
                'contamination': 0.05,
                'leaf_size': 30,
                'metric': 'minkowski'
            },
            'svm': {
                'kernel': 'rbf',
                'gamma': 'scale',
                'nu': 0.05,
                'degree': 3
            }
        }
    }
    
    # Text analysis settings
    TEXT_ANALYSIS = {
        'spacy_model': 'en_core_web_sm',
        'max_features': 100,
        'min_df': 1,
        'max_df': 0.95,
        'ngram_range': (1, 2),
        'max_messages_analysis': 1000,
        'max_entities': 50
    }
    
    # Performance settings
    PERFORMANCE = {
        'pagination_per_page': 50,
        'max_log_display': 10000,
        'auto_refresh_interval': 30,  # seconds
        'model_retrain_interval': 24,  # hours
        'cleanup_old_logs_days': 90
    }
    
    # Alert settings
    ALERTS = {
        'severity_thresholds': {
            'isolation_forest': {
                'critical': -0.6,
                'high': -0.4,
                'medium': -0.2
            },
            'lof': {
                'critical': -3.0,
                'high': -2.0,
                'medium': -1.0
            },
            'svm': {
                'critical': -0.8,
                'high': -0.6,
                'medium': -0.4
            }
        },
        'auto_acknowledge_resolved_hours': 24
    }

class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_ECHO = True

class ProductionConfig(Config):
    DEBUG = False
    SQLALCHEMY_ECHO = False
    
    # Enhanced security for production
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Logging to file in production
    LOG_TO_FILE = True

class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False

# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}

# Get current configuration
def get_config():
    return config[os.environ.get('FLASK_ENV', 'default')]

# Create necessary directories
def create_directories():
    """Create necessary directories if they don't exist"""
    directories = [
        Config.UPLOAD_FOLDER,
        Config.MODEL_FOLDER,
        Config.LOG_FILE.parent
    ]
    
    for directory in directories:
        directory.mkdir(parents=True, exist_ok=True)

# Initialize directories
create_directories()
