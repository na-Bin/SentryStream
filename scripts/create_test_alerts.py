db.session.commit()
db.session.add(anomaly)
db.session.commit()
db.session.commit()

from models import db, LogEntry, Anomaly, Alert
from app import app
from datetime import datetime, timezone, timedelta
import random

with app.app_context():
    # Create a log entry
    log = LogEntry(
        timestamp=datetime.now(timezone.utc),
        source="system",
        level="ERROR",
        message="Test log for alert generation",
        raw_log="Raw log message"
    )
    db.session.add(log)
    db.session.commit()

    # Create an anomaly for the log entry
    anomaly = Anomaly(
        algorithm="test_algo",
        score=random.uniform(0.7, 1.0),
        severity="high",
        description="Test anomaly for alert",
        log_entry=log
    )
    db.session.add(anomaly)
    db.session.commit()

    # Create a few alerts for the anomaly
    for i in range(3):
        alert = Alert(
            title=f"Test Alert {i+1}",
            severity=random.choice(["high", "critical", "medium"]),
            status=random.choice(["open", "investigating", "resolved"]),
            anomaly=anomaly
        )
        db.session.add(alert)
    db.session.commit()

    print("Test alerts created.")
