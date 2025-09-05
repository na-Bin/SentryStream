from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from werkzeug.security import generate_password_hash
from sqlalchemy import desc, distinct
from db_models import db, User, Role, AuditLog

def get_user_role_name():
    """Safely get the current user's role name"""
    try:
        if current_user and current_user.is_authenticated and hasattr(current_user, 'role') and current_user.role:
            return current_user.role.name
        return None
    except Exception as e:
        print(f"Error getting user role: {e}")
        db.session.rollback()
        return None

users_bp = Blueprint('users', __name__)

@users_bp.route('/')
@login_required
def index():
    user_role = get_user_role_name()
    if not user_role or user_role != 'admin':
        flash('You do not have permission to access user management.', 'error')
        return redirect(url_for('dashboard.index'))
    
    try:
        page = request.args.get('page', 1, type=int)
        search = request.args.get('search', '')
        role_filter = request.args.get('role', '')
        
        # Build query
        query = User.query
        
        # Apply filters
        if search:
            query = query.filter(
                db.or_(
                    User.username.contains(search),
                    User.email.contains(search)
                )
            )
        
        if role_filter:
            query = query.join(Role).filter(Role.name == role_filter)
        
        # Paginate - Handle PostgreSQL compatibility  
        try:
            ordered_query = query.order_by(User.created_at)
            total = ordered_query.count()
            users = ordered_query.offset((page - 1) * 20).limit(20).all()
            
            # Create a simple pagination-like object
            class SimplePagination:
                def __init__(self, items, page, per_page, total):
                    self.items = items
                    self.page = page
                    self.per_page = per_page
                    self.total = total
                    self.has_prev = page > 1
                    self.has_next = (page - 1) * per_page + len(items) < total
                    self.prev_num = page - 1 if self.has_prev else None
                    self.next_num = page + 1 if self.has_next else None
            
            users = SimplePagination(users, page, 20, total)
        except Exception as e:
            print(f"Error paginating users: {e}")
            users = SimplePagination([], 1, 20, 0)
        
        # Get all roles for filter dropdown
        roles = Role.query.all()
        
        return render_template('users.html',
                             users=users,
                             roles=roles,
                             search=search,
                             role_filter=role_filter)
                             
    except Exception as e:
        return render_template('users.html', error=str(e))

@users_bp.route('/audit')
@login_required
def audit():
    user_role = get_user_role_name()
    if not user_role or user_role != 'admin':
        flash('You do not have permission to access audit logs.', 'error')
        return redirect(url_for('dashboard.index'))
    
    try:
        page = request.args.get('page', 1, type=int)
        user_filter = request.args.get('user', '')
        action_filter = request.args.get('action', '')
        
        # Build query
        query = AuditLog.query
        
        # Apply filters
        if user_filter:
            query = query.join(User).filter(User.username.contains(user_filter))
        
        if action_filter:
            query = query.filter(AuditLog.action == action_filter)
        
        # Paginate
        audit_logs = query.order_by(desc(AuditLog.created_at)).paginate(
            page=page, per_page=50, error_out=False
        )
        
        # Get unique actions for filter
        actions = [a[0] for a in db.session.query(distinct(AuditLog.action)).all()]
        roles = Role.query.all()
        
        return render_template('users.html',
                             view='audit',
                             audit_logs=audit_logs,
                             actions=actions,
                             roles=roles,
                             user_filter=user_filter,
                             action_filter=action_filter)
                             
    except Exception as e:
        return render_template('users.html', view='audit', error=str(e))

@users_bp.route('/create', methods=['POST'])
@login_required
def create():
    if current_user.role.name != 'admin':
        flash('You do not have permission to create users.', 'error')
        return redirect(url_for('users.index'))
    
    try:
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        role_id = request.form.get('role_id', type=int)
        
        # Validation
        if not all([username, email, password, role_id]):
            flash('All fields are required.', 'error')
            return redirect(url_for('users.index'))
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            flash('Username already exists.', 'error')
            return redirect(url_for('users.index'))
        
        if User.query.filter_by(email=email).first():
            flash('Email already exists.', 'error')
            return redirect(url_for('users.index'))
        
        # Create user
        role = Role.query.get(role_id)
        if not role:
            flash('Invalid role selected.', 'error')
            return redirect(url_for('users.index'))
        
        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            role=role,
            is_active=True
        )
        
        db.session.add(user)
        db.session.commit()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='user_create',
            resource=f'user:{username}',
            details=f'Created user {username} with role {role.name}',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
        flash(f'User {username} created successfully.', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'Error creating user: {str(e)}', 'error')
    
    return redirect(url_for('users.index'))
