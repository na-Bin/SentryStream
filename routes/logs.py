import os
import json
import csv
import re
from io import StringIO
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, send_file
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from sqlalchemy import desc, distinct
from db_models import db, LogEntry, Anomaly, AuditLog
from services.anomaly_detector import AnomalyDetector
from services.log_parser import LogParser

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

logs_bp = Blueprint('logs', __name__)

@logs_bp.route('/')
@login_required
def index():
    try:
        page = request.args.get('page', 1, type=int)
        source_filter = request.args.get('source', '')
        level_filter = request.args.get('level', '')
        search = request.args.get('search', '')
        
        # Build query
        query = LogEntry.query
        
        # Apply filters
        if source_filter:
            query = query.filter(LogEntry.source == source_filter)
        
        if level_filter:
            query = query.filter(LogEntry.level == level_filter)
        
        if search:
            query = query.filter(LogEntry.message.contains(search))
        
        # Paginate - Handle PostgreSQL compatibility
        try:
            ordered_query = query.order_by(desc(LogEntry.timestamp))
            total = ordered_query.count()
            logs = ordered_query.offset((page - 1) * 50).limit(50).all()
            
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
            
            logs = SimplePagination(logs, page, 50, total)
        except Exception as e:
            print(f"Error paginating logs: {e}")
            logs = SimplePagination([], 1, 50, 0)
        
        # Get unique sources and levels for filters
        sources = [s[0] for s in db.session.query(distinct(LogEntry.source)).all()]
        levels = [l[0] for l in db.session.query(distinct(LogEntry.level)).all()]
        
        return render_template('logs.html',
                             logs=logs,
                             sources=sources,
                             levels=levels,
                             source_filter=source_filter,
                             level_filter=level_filter,
                             search=search)
                             
    except Exception as e:
        return render_template('logs.html', error=str(e))

@logs_bp.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    user_role = get_user_role_name()
    if not user_role or user_role not in ['admin', 'analyst']:
        flash('You do not have permission to upload logs.', 'error')
        return redirect(url_for('logs.index'))
    
    if request.method == 'POST':
        try:
            if 'file' not in request.files:
                flash('No file selected.', 'error')
                return render_template('upload.html')
            
            file = request.files['file']
            source_name = request.form.get('source_name', '').strip()
            file_format = request.form.get('file_format', 'auto')
            
            if file.filename == '':
                flash('No file selected.', 'error')
                return render_template('upload.html')
            
            if not source_name:
                flash('Source name is required.', 'error')
                return render_template('upload.html')
            
            # Read file content
            content = file.read().decode('utf-8', errors='ignore')
            
            # Parse logs based on format
            parser = LogParser()
            logs = parser.parse_content(content, file_format, source_name)
            
            if not logs:
                flash('No valid log entries found in the file.', 'error')
                return render_template('upload.html')
            
            # Save logs to database
            log_entries = []
            for log_data in logs:
                log_entry = LogEntry(
                    timestamp=log_data['timestamp'],
                    source=log_data['source'],
                    level=log_data['level'],
                    message=log_data['message'],
                    raw_log=log_data.get('raw_log'),
                    processed=False
                )
                log_entries.append(log_entry)
            
            db.session.add_all(log_entries)
            db.session.commit()
            
            # Log audit entry
            audit = AuditLog(
                user=current_user,
                action='file_upload',
                resource=f'log_file:{file.filename}',
                details=f'Uploaded {len(log_entries)} log entries from {source_name}',
                ip_address=request.remote_addr
            )
            db.session.add(audit)
            db.session.commit()
            
            flash(f'Successfully uploaded {len(log_entries)} log entries.', 'success')
            return redirect(url_for('logs.index'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Error processing file: {str(e)}', 'error')
            return render_template('upload.html')
    
    return render_template('upload.html')

@logs_bp.route('/analyze', methods=['POST'])
@login_required
def analyze():
    if current_user.role.name not in ['admin', 'analyst']:
        flash('You do not have permission to analyze logs.', 'error')
        return redirect(url_for('logs.index'))
    
    try:
        # Get unprocessed logs
        unprocessed_logs = LogEntry.query.filter_by(processed=False).all()
        
        if not unprocessed_logs:
            flash('No unprocessed logs found.', 'info')
            return redirect(url_for('logs.index'))
        
        # Run anomaly detection
        detector = AnomalyDetector()
        detector.load_models()
        
        anomaly_count = 0
        for log in unprocessed_logs:
            anomalies = detector.detect_anomalies(log)
            if anomalies:
                anomaly_count += len(anomalies)
            log.processed = True
        
        db.session.commit()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='log_analysis',
            details=f'Analyzed {len(unprocessed_logs)} logs, found {anomaly_count} anomalies',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
        flash(f'Analysis complete. Processed {len(unprocessed_logs)} logs and found {anomaly_count} anomalies.', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'Error during analysis: {str(e)}', 'error')
    
    return redirect(url_for('logs.index'))

@logs_bp.route('/retrain_models', methods=['POST'])
@login_required
def retrain_models():
    if current_user.role.name != 'admin':
        flash('You do not have permission to retrain models.', 'error')
        return redirect(url_for('logs.index'))
    
    try:
        detector = AnomalyDetector()
        detector.retrain_models()
        
        # Log audit entry
        audit = AuditLog(
            user=current_user,
            action='model_retrain',
            details='Retrained all anomaly detection models',
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()
        
        flash('Models retrained successfully.', 'success')
        
    except Exception as e:
        flash(f'Error retraining models: {str(e)}', 'error')
    
    return redirect(url_for('logs.index'))

@logs_bp.route('/api/log/<int:log_id>')
@login_required
def api_log_detail(log_id):
    try:
        log = LogEntry.query.get_or_404(log_id)
        anomalies = Anomaly.query.filter_by(log_entry_id=log.id).all()
        
        return jsonify({
            'id': log.id,
            'timestamp': log.timestamp.isoformat(),
            'source': log.source,
            'level': log.level,
            'message': log.message,
            'raw_log': log.raw_log,
            'anomalies': [{
                'algorithm': a.algorithm,
                'score': a.score,
                'severity': a.severity,
                'description': a.description
            } for a in anomalies]
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@logs_bp.route('/export')
@login_required
def export_logs():
    try:
        # Create CSV export
        output = StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow(['Timestamp', 'Source', 'Level', 'Message', 'Anomalies'])
        
        # Write log data
        logs = LogEntry.query.order_by(desc(LogEntry.timestamp)).limit(1000).all()
        for log in logs:
            anomaly_info = ', '.join([f"{a.algorithm}({a.severity})" for a in log.anomalies])
            writer.writerow([
                log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                log.source,
                log.level,
                log.message,
                anomaly_info
            ])
        
        output.seek(0)
        
        # Create response
        from flask import Response
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=siem_logs_export.csv'}
        )
        
    except Exception as e:
        flash(f'Error exporting logs: {str(e)}', 'error')
        return redirect(url_for('logs.index'))
