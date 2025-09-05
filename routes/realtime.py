import socket
import threading
from flask import Blueprint, render_template, request, redirect, url_for, flash, Response
from flask_login import login_required, current_user
from db_models import db, SyslogServer, AuditLog
from services.syslog_client import SyslogService
from datetime import datetime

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

realtime_bp = Blueprint('realtime', __name__)

@realtime_bp.route('/')
@login_required
def index():
    user_role = get_user_role_name()
    if not user_role or user_role not in ['admin', 'analyst']:
        flash('You do not have permission to access real-time monitoring.', 'error')
        return redirect(url_for('dashboard.index'))
    
    try:
        servers = SyslogServer.query.order_by(SyslogServer.created_at).all()
        return render_template('realtime.html', servers=servers)
    except Exception as e:
        return render_template('realtime.html', error=str(e))

@realtime_bp.route('/add_server', methods=['POST'])
@login_required
def add_server():
    user_role = get_user_role_name()
    if not user_role or user_role not in ['admin', 'analyst']:
        flash('You do not have permission to add syslog servers.', 'error')
        return redirect(url_for('realtime.index'))
    
    try:
        name = request.form.get('name', '').strip()
        host = request.form.get('host', '').strip()
        port = request.form.get('port', 514, type=int)
        protocol = request.form.get('protocol', 'UDP')
        
        if not all([name, host]):
            flash('Server name and host are required.', 'error')
            return redirect(url_for('realtime.index'))
        
        # Test connection
        connection_test = test_syslog_connection(host, port, protocol)
        
        # Create server record
        server = SyslogServer(
            name=name,
            host=host,
            port=port,
            protocol=protocol,
            is_active=True,
            is_connected=connection_test['success'],
            last_error=None if connection_test['success'] else connection_test['error']
        )
        
        if connection_test['success']:
            server.last_connected = datetime.utcnow()
        
        db.session.add(server)
        db.session.commit()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='syslog_server_add',
            resource=f'syslog:{host}:{port}',
            details=f'Added syslog server {name} ({host}:{port}/{protocol})',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
        if connection_test['success']:
            flash(f'Syslog server {name} added and connected successfully.', 'success')
            # Start monitoring this server
            from app import syslog_service
            syslog_service.add_server(server)
        else:
            flash(f'Syslog server {name} added but connection failed: {connection_test["error"]}', 'warning')
        
    except Exception as e:
        db.session.rollback()
        flash(f'Error adding syslog server: {str(e)}', 'error')
    
    return redirect(url_for('realtime.index'))

@realtime_bp.route('/toggle_server/<int:server_id>', methods=['POST'])
@login_required
def toggle_server(server_id):
    if current_user.role.name not in ['admin', 'analyst']:
        flash('You do not have permission to manage syslog servers.', 'error')
        return redirect(url_for('realtime.index'))
    
    try:
        server = SyslogServer.query.get_or_404(server_id)
        server.is_active = not server.is_active
        
        from app import syslog_service
        if server.is_active:
            # Test connection before activating
            connection_test = test_syslog_connection(server.host, server.port, server.protocol)
            if connection_test['success']:
                server.is_connected = True
                server.last_connected = datetime.utcnow()
                server.last_error = None
                syslog_service.add_server(server)
                flash(f'Syslog server {server.name} activated and connected.', 'success')
            else:
                server.is_connected = False
                server.last_error = connection_test['error']
                flash(f'Failed to activate server {server.name}: {connection_test["error"]}', 'error')
        else:
            syslog_service.remove_server(server_id)
            server.is_connected = False
            flash(f'Syslog server {server.name} deactivated.', 'info')
        
        db.session.commit()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='syslog_server_toggle',
            resource=f'syslog:{server.host}:{server.port}',
            details=f'{"Activated" if server.is_active else "Deactivated"} syslog server {server.name}',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
    except Exception as e:
        db.session.rollback()
        flash(f'Error updating syslog server: {str(e)}', 'error')
    
    return redirect(url_for('realtime.index'))

@realtime_bp.route('/delete_server/<int:server_id>', methods=['POST'])
@login_required
def delete_server(server_id):
    if current_user.role.name != 'admin':
        flash('You do not have permission to delete syslog servers.', 'error')
        return redirect(url_for('realtime.index'))
    
    try:
        server = SyslogServer.query.get_or_404(server_id)
        server_name = server.name
        
        # Stop monitoring if active
        if server.is_active:
            from app import syslog_service
            syslog_service.remove_server(server_id)
        
        db.session.delete(server)
        db.session.commit()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='syslog_server_delete',
            resource=f'syslog:{server.host}:{server.port}',
            details=f'Deleted syslog server {server_name}',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
        flash(f'Syslog server {server_name} deleted successfully.', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'Error deleting syslog server: {str(e)}', 'error')
    
    return redirect(url_for('realtime.index'))

@realtime_bp.route('/test_connection', methods=['POST'])
@login_required
def test_connection():
    try:
        host = request.form.get('host', '').strip()
        port = request.form.get('port', 514, type=int)
        protocol = request.form.get('protocol', 'UDP')
        
        if not host:
            flash('Host is required for connection test.', 'error')
            return redirect(url_for('realtime.index'))
        
        result = test_syslog_connection(host, port, protocol)
        
        if result['success']:
            flash(f'Connection to {host}:{port} ({protocol}) successful!', 'success')
        else:
            flash(f'Connection to {host}:{port} ({protocol}) failed: {result["error"]}', 'error')
        
    except Exception as e:
        flash(f'Error testing connection: {str(e)}', 'error')
    
    return redirect(url_for('realtime.index'))

@realtime_bp.route('/stream')
@login_required
def stream():
    """Server-Sent Events endpoint for real-time log streaming"""
    def generate():
        from app import syslog_service
        while True:
            try:
                # Get latest log from queue (non-blocking)
                log_data = syslog_service.get_latest_log()
                if log_data:
                    yield f"data: {log_data}\n\n"
                else:
                    # Send heartbeat every 30 seconds
                    yield f"data: {{}}\n\n"
                
                # Small delay to prevent overwhelming the client
                import time
                time.sleep(1)
                
            except Exception as e:
                yield f"data: {{'error': '{str(e)}'}}\n\n"
                break
    
    return Response(generate(), mimetype='text/event-stream')

def test_syslog_connection(host, port, protocol):
    """Test connection to syslog server"""
    try:
        if protocol.upper() == 'UDP':
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            # For UDP, we can't really test connection, so just try to create socket
            test_message = b"<13>Test connection from SIEM system"
            sock.sendto(test_message, (host, port))
            sock.close()
        else:  # TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex((host, port))
            sock.close()
            if result != 0:
                return {'success': False, 'error': 'Connection refused'}
        
        return {'success': True, 'error': None}
        
    except socket.timeout:
        return {'success': False, 'error': 'Connection timeout'}
    except socket.gaierror:
        return {'success': False, 'error': 'Invalid hostname or address'}
    except Exception as e:
        return {'success': False, 'error': str(e)}
