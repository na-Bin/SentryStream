from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash
from datetime import datetime
from db_models import User, AuditLog, db

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            flash('Please enter both username and password.', 'error')
            return render_template('login.html')
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.is_active and check_password_hash(user.password_hash, password):
            login_user(user)
            user.last_login = datetime.utcnow()
            
            # Log successful login
            audit = AuditLog(
                user=user,
                action='login',
                ip_address=request.remote_addr,
                details=f'Successful login from {request.remote_addr}'
            )
            db.session.add(audit)
            db.session.commit()
            
            flash(f'Welcome back, {user.username}!', 'success')
            next_page = request.args.get('next')
            if next_page:
                return redirect(next_page)
            return redirect(url_for('dashboard.index'))
        else:
            # Log failed login attempt
            if user:
                audit = AuditLog(
                    user=user,
                    action='login_failed',
                    ip_address=request.remote_addr,
                    details=f'Failed login attempt from {request.remote_addr}'
                )
                db.session.add(audit)
                db.session.commit()
            
            flash('Invalid username or password.', 'error')
    
    return render_template('login.html')

@auth_bp.route('/logout')
@login_required
def logout():
    # Log logout
    audit = AuditLog(
        user=current_user,
        action='logout',
        ip_address=request.remote_addr,
        details=f'User logged out from {request.remote_addr}'
    )
    db.session.add(audit)
    db.session.commit()
    
    logout_user()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('auth.login'))
