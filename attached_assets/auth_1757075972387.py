from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash
from db_models import User, AuditLog, db
import logging

auth_bp = Blueprint('auth', __name__)


def log_audit(action, resource=None, details=None):
    """Log user actions for security auditing"""
    if current_user.is_authenticated:
        audit = AuditLog(
            user_id=current_user.id,
            action=action,
            resource=resource,
            details=details,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string
        )
        db.session.add(audit)
        db.session.commit()


@auth_bp.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))
    return redirect(url_for('auth.login'))


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        if not username or not password:
            flash('Username and password are required.', 'error')
            return render_template('login.html')

        user = User.query.filter_by(username=username).first()

        if user and user.is_active and check_password_hash(user.password_hash, password):
            login_user(user)
            user.last_login = db.session.query(
                db.func.current_timestamp()).scalar()
            db.session.commit()

            log_audit('login', 'authentication',
                      f'Successful login for user {username}')

            next_page = request.args.get('next')
            if next_page:
                return redirect(next_page)
            return redirect(url_for('dashboard.index'))
        else:
            log_audit('login_failed', 'authentication',
                      f'Failed login attempt for user {username}')
            flash('Invalid username or password.', 'error')

    return render_template('login.html')


@auth_bp.route('/logout')
@login_required
def logout():
    log_audit('logout', 'authentication', f'User logged out')
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))


def require_role(role_name):
    """Decorator to require specific role for access"""
    def decorator(f):
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('auth.login'))

            if current_user.role.name != role_name and current_user.role.name != 'admin':
                flash('Access denied. Insufficient privileges.', 'error')
                return redirect(url_for('dashboard.index'))

            return f(*args, **kwargs)
        decorated_function.__name__ = f.__name__
        return decorated_function
    return decorator


def require_any_role(*role_names):
    """Decorator to require any of the specified roles for access"""
    def decorator(f):
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('auth.login'))

            if current_user.role.name not in role_names and current_user.role.name != 'admin':
                flash('Access denied. Insufficient privileges.', 'error')
                return redirect(url_for('dashboard.index'))

            return f(*args, **kwargs)
        decorated_function.__name__ = f.__name__
        return decorated_function
    return decorator
