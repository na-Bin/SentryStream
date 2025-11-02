import random
from datetime import datetime, timedelta
from app import app
from models import db, LogEntry

levels = ['INFO', 'WARNING', 'ERROR', 'DEBUG']
sources = ['auth', 'system', 'network', 'application']

messages = [
    "User login successful",
    "User login failed",
    "File not found",
    "Connection timeout",
    "Disk space low",
    "Unauthorized access attempt",
    "Service started",
    "Service stopped",
    "Configuration changed",
    "Scheduled task executed"
]

with app.app_context():
    now = datetime.utcnow()
    for hour in range(24):
        for i in range(random.randint(10, 30)):
            log_time = now - \
                timedelta(hours=hour, minutes=random.randint(0, 59))
            log = LogEntry(
                timestamp=log_time,
                created_at=log_time,
                source=random.choice(sources),
                level=random.choice(levels),
                message=random.choice(messages),
                raw_log="Raw log data example"
            )
            db.session.add(log)
    db.session.commit()
    print("Generated log entries for each hour in the last 24 hours.")
