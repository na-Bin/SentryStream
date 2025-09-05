from flask import Blueprint, render_template, request
from flask_login import login_required, current_user
from sqlalchemy import func, desc
from datetime import datetime, timedelta
from db_models import db, LogEntry, Anomaly, Alert

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/')
@login_required
def index():
    try:
        # Calculate statistics
        stats = {}
        now = datetime.utcnow()
        yesterday = now - timedelta(days=1)
        
        # Total logs and logs in last 24h
        stats['total_logs'] = LogEntry.query.count()
        stats['logs_24h'] = LogEntry.query.filter(LogEntry.created_at >= yesterday).count()
        
        # Total anomalies and anomalies in last 24h
        stats['total_anomalies'] = Anomaly.query.count()
        stats['anomalies_24h'] = Anomaly.query.filter(Anomaly.created_at >= yesterday).count()
        
        # Open alerts and critical alerts
        stats['open_alerts'] = Alert.query.filter_by(status='open').count()
        stats['critical_alerts'] = Alert.query.filter_by(status='open', severity='critical').count()
        
        # Hourly log data for last 24 hours
        hourly_logs = db.session.query(
            func.strftime('%H', LogEntry.created_at).label('hour'),
            func.count(LogEntry.id).label('count')
        ).filter(
            LogEntry.created_at >= yesterday
        ).group_by(
            func.strftime('%H', LogEntry.created_at)
        ).all()
        
        # Anomaly distribution by algorithm
        anomaly_distribution = db.session.query(
            Anomaly.algorithm,
            func.count(Anomaly.id).label('count')
        ).group_by(Anomaly.algorithm).all()
        
        # Severity distribution
        severity_distribution = db.session.query(
            Alert.severity,
            func.count(Alert.id).label('count')
        ).filter_by(status='open').group_by(Alert.severity).all()
        
        # Recent anomalies (last 10)
        recent_anomalies = db.session.query(Anomaly, LogEntry).join(
            LogEntry, Anomaly.log_entry_id == LogEntry.id
        ).order_by(desc(Anomaly.created_at)).limit(10).all()
        
        return render_template('dashboard.html',
                             stats=stats,
                             hourly_logs=hourly_logs,
                             anomaly_distribution=anomaly_distribution,
                             severity_distribution=severity_distribution,
                             recent_anomalies=recent_anomalies)
                             
    except Exception as e:
        return render_template('dashboard.html', error=str(e))

@dashboard_bp.route('/alerts')
@login_required
def alerts():
    try:
        page = request.args.get('page', 1, type=int)
        status_filter = request.args.get('status', 'all')
        severity_filter = request.args.get('severity', 'all')
        search = request.args.get('search', '')
        
        # Build query
        query = db.session.query(Alert, Anomaly, LogEntry).join(
            Anomaly, Alert.anomaly_id == Anomaly.id
        ).join(
            LogEntry, Anomaly.log_entry_id == LogEntry.id
        )
        
        # Apply filters
        if status_filter != 'all':
            query = query.filter(Alert.status == status_filter)
        
        if severity_filter != 'all':
            query = query.filter(Alert.severity == severity_filter)
        
        if search:
            query = query.filter(
                db.or_(
                    Alert.title.contains(search),
                    Anomaly.description.contains(search),
                    LogEntry.message.contains(search)
                )
            )
        
        # Paginate
        ordered_query = query.order_by(desc(Alert.created_at))
        total = ordered_query.count()
        alerts = ordered_query.offset((page - 1) * 20).limit(20).all()
        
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
        
        alerts = SimplePagination(alerts, page, 20, total)
        
        return render_template('alerts.html',
                             alerts=alerts,
                             status_filter=status_filter,
                             severity_filter=severity_filter)
                             
    except Exception as e:
        return render_template('alerts.html', error=str(e))
