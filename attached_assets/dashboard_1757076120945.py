from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required, current_user
from db_models import LogEntry, Anomaly, Alert, AuditLog, db
from sqlalchemy import func, desc
from datetime import datetime, timedelta
import logging

dashboard_bp = Blueprint('dashboard', __name__, url_prefix='/dashboard')


@dashboard_bp.route('/')
@login_required
def index():
    """Main dashboard view"""
    try:
        # Get statistics for the last 24 hours
        last_24h = datetime.utcnow() - timedelta(hours=24)

        stats = {
            'total_logs': LogEntry.query.count(),
            'logs_24h': LogEntry.query.filter(LogEntry.created_at >= last_24h).count(),
            'total_anomalies': Anomaly.query.count(),
            'anomalies_24h': Anomaly.query.filter(Anomaly.created_at >= last_24h).count(),
            'open_alerts': Alert.query.filter(Alert.status == 'open').count(),
            'critical_alerts': Alert.query.filter(
                Alert.severity == 'critical',
                Alert.status == 'open'
            ).count()
        }

        # Get recent anomalies
        recent_anomalies = db.session.query(Anomaly, LogEntry).join(
            LogEntry, Anomaly.log_entry_id == LogEntry.id
        ).order_by(desc(Anomaly.created_at)).limit(10).all()

        # Get anomaly distribution by algorithm
        anomaly_distribution = db.session.query(
            Anomaly.algorithm,
            func.count(Anomaly.id).label('count')
        ).group_by(Anomaly.algorithm).all()
        anomaly_distribution = [list(row) for row in anomaly_distribution]

        # Get severity distribution
        severity_distribution = db.session.query(
            Anomaly.severity,
            func.count(Anomaly.id).label('count')
        ).group_by(Anomaly.severity).all()
        severity_distribution = [list(row) for row in severity_distribution]

        # Get hourly log volume for the last 24 hours
        hourly_logs = db.session.query(
            func.strftime('%H', LogEntry.created_at).label('hour'),
            func.count(LogEntry.id).label('count')
        ).filter(
            LogEntry.created_at >= last_24h
        ).group_by(func.strftime('%H', LogEntry.created_at)).all()
        hourly_logs = [list(row) for row in hourly_logs]

        return render_template(
            'dashboard.html',
            stats=stats or {},
            recent_anomalies=recent_anomalies or [],
            anomaly_distribution=anomaly_distribution or [],
            severity_distribution=severity_distribution or [],
            hourly_logs=hourly_logs or []
        )

    except Exception as e:
        logging.error(f"Error loading dashboard: {e}")
        return render_template(
            'dashboard.html',
            error="Failed to load dashboard data",
            stats={},
            recent_anomalies=[],
            anomaly_distribution=[],
            severity_distribution=[],
            hourly_logs=[]
        )


@dashboard_bp.route('/api/stats')
@login_required
def api_stats():
    """API endpoint for dashboard statistics"""
    try:
        last_24h = datetime.utcnow() - timedelta(hours=24)

        stats = {
            'total_logs': LogEntry.query.count(),
            'logs_24h': LogEntry.query.filter(LogEntry.created_at >= last_24h).count(),
            'total_anomalies': Anomaly.query.count(),
            'anomalies_24h': Anomaly.query.filter(Anomaly.created_at >= last_24h).count(),
            'open_alerts': Alert.query.filter(Alert.status == 'open').count(),
            'critical_alerts': Alert.query.filter(
                Alert.severity == 'critical',
                Alert.status == 'open'
            ).count()
        }

        return jsonify(stats)

    except Exception as e:
        logging.error(f"Error getting stats: {e}")
        return jsonify({'error': 'Failed to get statistics'}), 500


@dashboard_bp.route('/api/anomaly-trends')
@login_required
def api_anomaly_trends():
    """API endpoint for anomaly trends chart"""
    try:
        days = request.args.get('days', 7, type=int)
        start_date = datetime.utcnow() - timedelta(days=days)

        # Get daily anomaly counts
        daily_anomalies = db.session.query(
            func.date(Anomaly.created_at).label('date'),
            func.count(Anomaly.id).label('count')
        ).filter(
            Anomaly.created_at >= start_date
        ).group_by(func.date(Anomaly.created_at)).all()

        # Format for Chart.js
        labels = []
        data = []

        for date, count in daily_anomalies:
            labels.append(date.strftime('%Y-%m-%d'))
            data.append(count)

        return jsonify({
            'labels': labels,
            'data': data
        })

    except Exception as e:
        logging.error(f"Error getting anomaly trends: {e}")
        return jsonify({'error': 'Failed to get anomaly trends'}), 500


@dashboard_bp.route('/api/log-sources')
@login_required
def api_log_sources():
    """API endpoint for log sources distribution"""
    try:
        sources = db.session.query(
            LogEntry.source,
            func.count(LogEntry.id).label('count')
        ).group_by(LogEntry.source).order_by(desc('count')).limit(10).all()

        labels = [source for source, count in sources]
        data = [count for source, count in sources]

        return jsonify({
            'labels': labels,
            'data': data
        })

    except Exception as e:
        logging.error(f"Error getting log sources: {e}")
        return jsonify({'error': 'Failed to get log sources'}), 500


@dashboard_bp.route('/alerts')
@login_required
def alerts():
    """Alerts management page"""
    try:
        page = request.args.get('page', 1, type=int)
        status_filter = request.args.get('status', 'all')
        severity_filter = request.args.get('severity', 'all')

        # Build query
        query = db.session.query(Alert, Anomaly, LogEntry).join(
            Anomaly, Alert.anomaly_id == Anomaly.id
        ).join(
            LogEntry, Anomaly.log_entry_id == LogEntry.id
        )

        if status_filter != 'all':
            query = query.filter(Alert.status == status_filter)

        if severity_filter != 'all':
            query = query.filter(Alert.severity == severity_filter)

        alerts = query.order_by(desc(Alert.created_at)).paginate(
            page=page, per_page=20, error_out=False
        )

        return render_template('alerts.html',
                               alerts=alerts,
                               status_filter=status_filter,
                               severity_filter=severity_filter)

    except Exception as e:
        logging.error(f"Error loading alerts: {e}")
        return render_template('alerts.html', error="Failed to load alerts")
