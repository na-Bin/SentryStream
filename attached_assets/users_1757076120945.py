from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from werkzeug.security import generate_password_hash
from db_models import User, Role, AuditLog, db
from auth import require_role, log_audit
from sqlalchemy import desc
import logging

users_bp = Blueprint('users', __name__, url_prefix='/users')


@users_bp.route('/')
@login_required
@require_role('admin')
def index():
    """User management page"""
    try:
        page = request.args.get('page', 1, type=int)
        role_filter = request.args.get('role', '')
        search = request.args.get('search', '')

        # Build query
        query = User.query

        if role_filter:
            query = query.join(Role).filter(Role.name == role_filter)

        if search:
            query = query.filter(
                db.or_(
                    User.username.ilike(f'%{search}%'),
                    User.email.ilike(f'%{search}%')
                )
            )

        users = query.order_by(User.username).paginate(
            page=page, per_page=20, error_out=False
        )

        # Get all roles for the dropdown
        roles = Role.query.all()

        return render_template('users.html',
                               users=users,
                               roles=roles,
                               role_filter=role_filter,
                               search=search)

    except Exception as e:
        logging.error(f"Error loading users: {e}")
        return render_template('users.html', error="Failed to load users")


@users_bp.route('/create', methods=['POST'])
@login_required
@require_role('admin')
def create():
    """Create new user"""
    try:
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        role_id = request.form.get('role_id', type=int)

        # Validation
        if not username or not email or not password:
            flash('All fields are required', 'error')
            return redirect(url_for('users.index'))

        if len(password) < 6:
            flash('Password must be at least 6 characters long', 'error')
            return redirect(url_for('users.index'))

        # Check for existing user
        existing_user = User.query.filter(
            db.or_(User.username == username, User.email == email)
        ).first()

        if existing_user:
            flash('Username or email already exists', 'error')
            return redirect(url_for('users.index'))

        # Validate role
        role = Role.query.get(role_id)
        if not role:
            flash('Invalid role selected', 'error')
            return redirect(url_for('users.index'))

        # Create user
        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            role_id=role_id,
            is_active=True
        )

        db.session.add(user)
        db.session.commit()

        log_audit('user_create', 'users',
                  f'Created user {username} with role {role.name}')
        flash(f'User {username} created successfully', 'success')

    except Exception as e:
        logging.error(f"Error creating user: {e}")
        flash('Failed to create user', 'error')
        db.session.rollback()

    return redirect(url_for('users.index'))


@users_bp.route('/update/<int:user_id>', methods=['POST'])
@login_required
@require_role('admin')
def update(user_id):
    """Update user"""
    try:
        user = User.query.get_or_404(user_id)

        # Prevent admin from modifying their own account
        if user.id == current_user.id:
            flash('Cannot modify your own account', 'error')
            return redirect(url_for('users.index'))

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        role_id = request.form.get('role_id', type=int)
        is_active = request.form.get('is_active') == 'on'
        password = request.form.get('password', '').strip()

        # Validation
        if not username or not email:
            flash('Username and email are required', 'error')
            return redirect(url_for('users.index'))

        # Check for duplicate username/email (excluding current user)
        existing_user = User.query.filter(
            db.or_(User.username == username, User.email == email),
            User.id != user_id
        ).first()

        if existing_user:
            flash('Username or email already exists', 'error')
            return redirect(url_for('users.index'))

        # Validate role
        role = Role.query.get(role_id)
        if not role:
            flash('Invalid role selected', 'error')
            return redirect(url_for('users.index'))

        # Update user
        user.username = username
        user.email = email
        user.role_id = role_id
        user.is_active = is_active

        if password:
            if len(password) < 6:
                flash('Password must be at least 6 characters long', 'error')
                return redirect(url_for('users.index'))
            user.password_hash = generate_password_hash(password)

        db.session.commit()

        log_audit('user_update', 'users',
                  f'Updated user {username} (ID: {user_id})')
        flash(f'User {username} updated successfully', 'success')

    except Exception as e:
        logging.error(f"Error updating user: {e}")
        flash('Failed to update user', 'error')
        db.session.rollback()

    return redirect(url_for('users.index'))


@users_bp.route('/delete/<int:user_id>', methods=['POST'])
@login_required
@require_role('admin')
def delete(user_id):
    """Delete user"""
    try:
        user = User.query.get_or_404(user_id)

        # Prevent admin from deleting their own account
        if user.id == current_user.id:
            flash('Cannot delete your own account', 'error')
            return redirect(url_for('users.index'))

        username = user.username
        db.session.delete(user)
        db.session.commit()

        log_audit('user_delete', 'users',
                  f'Deleted user {username} (ID: {user_id})')
        flash(f'User {username} deleted successfully', 'success')

    except Exception as e:
        logging.error(f"Error deleting user: {e}")
        flash('Failed to delete user', 'error')
        db.session.rollback()

    return redirect(url_for('users.index'))


@users_bp.route('/audit')
@login_required
@require_role('admin')
def audit():
    """Audit log view"""
    try:
        page = request.args.get('page', 1, type=int)
        user_filter = request.args.get('user', '')
        action_filter = request.args.get('action', '')

        # Build query
        query = AuditLog.query.join(User)

        if user_filter:
            query = query.filter(User.username.ilike(f'%{user_filter}%'))

        if action_filter:
            query = query.filter(AuditLog.action.ilike(f'%{action_filter}%'))

        audit_logs = query.order_by(desc(AuditLog.created_at)).paginate(
            page=page, per_page=50, error_out=False
        )

        # Get unique actions for filter
        actions = db.session.query(AuditLog.action).distinct().all()

        return render_template('users.html',
                               audit_logs=audit_logs,
                               actions=[a[0] for a in actions if a[0]],
                               user_filter=user_filter,
                               action_filter=action_filter,
                               view='audit')

    except Exception as e:
        logging.error(f"Error loading audit logs: {e}")
        return render_template('users.html', error="Failed to load audit logs", view='audit')


@users_bp.route('/api/user/<int:user_id>')
@login_required
@require_role('admin')
def api_user_detail(user_id):
    """API endpoint for user details"""
    try:
        user = User.query.get_or_404(user_id)

        return jsonify({
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': user.role.name,
            'is_active': user.is_active,
            'last_login': user.last_login.isoformat() if user.last_login else None,
            'created_at': user.created_at.isoformat()
        })

    except Exception as e:
        logging.error(f"Error getting user details: {e}")
        return jsonify({'error': 'Failed to get user details'}), 500
