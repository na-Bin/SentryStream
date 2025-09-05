import os
import logging
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, current_app
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from db_models import LogEntry, Anomaly, db
from auth import require_any_role, log_audit
from log_processor import LogProcessor
from anomaly_detector import detector
from sqlalchemy import desc
from datetime import datetime

logs_bp = Blueprint('logs', __name__, url_prefix='/logs')
log_processor = LogProcessor()

ALLOWED_EXTENSIONS = {'txt', 'log', 'csv', 'json', 'syslog'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@logs_bp.route('/')
@login_required
def index():
    """Log viewing page"""
    try:
        page = request.args.get('page', 1, type=int)
        source_filter = request.args.get('source', '')
        level_filter = request.args.get('level', '')
        search = request.args.get('search', '')

        # Build query
        query = LogEntry.query

        if source_filter:
            query = query.filter(LogEntry.source.ilike(f'%{source_filter}%'))

        if level_filter:
            query = query.filter(LogEntry.level == level_filter)

        if search:
            query = query.filter(LogEntry.message.ilike(f'%{search}%'))

        logs = query.order_by(desc(LogEntry.timestamp)).paginate(
            page=page, per_page=50, error_out=False
        )

        # Get unique sources and levels for filters
        sources = db.session.query(LogEntry.source).distinct().all()
        levels = db.session.query(LogEntry.level).distinct().all()

        return render_template('logs.html',
                               logs=logs,
                               sources=[s[0] for s in sources if s[0]],
                               levels=[l[0] for l in levels if l[0]],
                               source_filter=source_filter,
                               level_filter=level_filter,
                               search=search)

    except Exception as e:
        logging.error(f"Error loading logs: {e}")
        return render_template('logs.html', error="Failed to load logs")


@logs_bp.route('/upload')
@login_required
@require_any_role('admin', 'analyst')
def upload():
    """Log upload page"""
    return render_template('upload.html')


@logs_bp.route('/upload', methods=['POST'])
@login_required
@require_any_role('admin', 'analyst')
def upload_file():
    """Handle log file upload"""
    try:
        if 'file' not in request.files:
            flash('No file selected', 'error')
            return redirect(url_for('logs.upload'))

        file = request.files['file']
        if file.filename == '':
            flash('No file selected', 'error')
            return redirect(url_for('logs.upload'))

        if not allowed_file(file.filename):
            flash('Invalid file type. Allowed: txt, log, csv, json, syslog', 'error')
            return redirect(url_for('logs.upload'))

        source_name = request.form.get('source_name', 'Unknown')
        file_format = request.form.get('file_format', 'auto')

        # Auto-detect format if not specified
        if file_format == 'auto':
            ext = file.filename.rsplit('.', 1)[1].lower()
            if ext in ['json']:
                file_format = 'json'
            elif ext in ['csv']:
                file_format = 'csv'
            else:
                file_format = 'syslog'

        # Save uploaded file
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{timestamp}_{filename}"
        file_path = os.path.join(current_app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)

        # Process the file
        try:
            log_entries = log_processor.process_file(
                file_path, file_format, source_name, current_user.id
            )

            # Save log entries to database
            for entry in log_entries:
                db.session.add(entry)

            db.session.commit()

            # Log the upload
            log_audit('file_upload', 'logs',
                      f'Uploaded {len(log_entries)} log entries from {filename}')

            flash(
                f'Successfully uploaded {len(log_entries)} log entries', 'success')

            # Clean up uploaded file
            os.remove(file_path)

        except Exception as e:
            logging.error(f"Error processing uploaded file: {e}")
            flash(f'Error processing file: {str(e)}', 'error')
            # Clean up uploaded file
            if os.path.exists(file_path):
                os.remove(file_path)

        return redirect(url_for('logs.index'))

    except Exception as e:
        logging.error(f"Error handling file upload: {e}")
        flash('Upload failed', 'error')
        return redirect(url_for('logs.upload'))


@logs_bp.route('/analyze', methods=['POST'])
@login_required
@require_any_role('admin', 'analyst')
def analyze():
    """Trigger anomaly detection analysis"""
    try:
        # Get unprocessed logs
        unprocessed_logs = LogEntry.query.filter(
            LogEntry.processed == False).all()

        if not unprocessed_logs:
            flash('No unprocessed logs found', 'info')
            return redirect(url_for('logs.index'))

        # Check if models are trained
        if not any(detector.models.values()):
            # Train models on all available logs
            all_logs = LogEntry.query.limit(
                1000).all()  # Limit for performance
            if len(all_logs) < 50:
                flash(
                    'Not enough data to train models (minimum 50 logs required)', 'warning')
                return redirect(url_for('logs.index'))

            success = detector.train_models(all_logs)
            if not success:
                flash('Failed to train anomaly detection models', 'error')
                return redirect(url_for('logs.index'))

            flash('Models trained successfully', 'success')

        # Detect anomalies
        anomalies = detector.detect_anomalies(unprocessed_logs)

        # Save anomalies to database
        for anomaly in anomalies:
            db.session.add(anomaly)

        # Mark logs as processed
        for log_entry in unprocessed_logs:
            log_entry.processed = True

        db.session.commit()

        log_audit('analysis', 'anomaly_detection',
                  f'Analyzed {len(unprocessed_logs)} logs, found {len(anomalies)} anomalies')

        if anomalies:
            flash(
                f'Analysis complete: {len(anomalies)} anomalies detected', 'warning')
        else:
            flash(
                f'Analysis complete: No anomalies detected in {len(unprocessed_logs)} logs', 'success')

        return redirect(url_for('logs.index'))

    except Exception as e:
        logging.error(f"Error during analysis: {e}")
        flash('Analysis failed', 'error')
        return redirect(url_for('logs.index'))


@logs_bp.route('/retrain', methods=['POST'])
@login_required
@require_any_role('admin')
def retrain_models():
    """Retrain anomaly detection models"""
    try:
        # Get all logs for training
        all_logs = LogEntry.query.limit(5000).all()  # Limit for performance

        if len(all_logs) < 50:
            flash('Not enough data to train models (minimum 50 logs required)', 'warning')
            return redirect(url_for('logs.index'))

        success = detector.train_models(all_logs, retrain=True)

        if success:
            log_audit('model_training', 'ml_models',
                      f'Retrained models on {len(all_logs)} logs')
            flash('Models retrained successfully', 'success')
        else:
            flash('Failed to retrain models', 'error')

        return redirect(url_for('logs.index'))

    except Exception as e:
        logging.error(f"Error retraining models: {e}")
        flash('Model retraining failed', 'error')
        return redirect(url_for('logs.index'))


@logs_bp.route('/api/log/<int:log_id>')
@login_required
def api_log_detail(log_id):
    """API endpoint for log entry details"""
    try:
        log_entry = LogEntry.query.get_or_404(log_id)
        anomalies = Anomaly.query.filter(Anomaly.log_entry_id == log_id).all()

        return jsonify({
            'id': log_entry.id,
            'timestamp': log_entry.timestamp.isoformat(),
            'source': log_entry.source,
            'level': log_entry.level,
            'message': log_entry.message,
            'raw_data': log_entry.raw_data,
            'features': log_entry.features,
            'anomalies': [{
                'algorithm': a.algorithm,
                'score': a.score,
                'severity': a.severity,
                'description': a.description,
                'created_at': a.created_at.isoformat()
            } for a in anomalies]
        })

    except Exception as e:
        logging.error(f"Error getting log details: {e}")
        return jsonify({'error': 'Failed to get log details'}), 500


@logs_bp.route('/export')
@login_required
@require_any_role('admin', 'analyst')
def export_logs():
    """Export logs to CSV"""
    try:
        import csv
        from io import StringIO
        from flask import Response

        output = StringIO()
        writer = csv.writer(output)

        # Write header
        writer.writerow(['timestamp', 'source', 'level', 'message'])

        # Write data
        logs = LogEntry.query.order_by(
            desc(LogEntry.timestamp)).limit(10000).all()
        for log in logs:
            writer.writerow([
                log.timestamp.isoformat(),
                log.source,
                log.level,
                log.message
            ])

        output.seek(0)

        log_audit('export', 'logs', f'Exported {len(logs)} log entries')

        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=logs_export.csv'}
        )

    except Exception as e:
        logging.error(f"Error exporting logs: {e}")
        flash('Export failed', 'error')
        return redirect(url_for('logs.index'))
