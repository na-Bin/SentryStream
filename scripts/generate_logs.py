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
    for i in range(120):  # Generate 120 logs
        log = LogEntry(
            timestamp=datetime.utcnow() - timedelta(minutes=random.randint(0, 10000)),
            source=random.choice(sources),
            level=random.choice(levels),
            message=random.choice(messages),
            raw_log="Raw log data example"
        )
        db.session.add(log)
    db.session.commit()
    print("Generated 120 fake log entries.")
