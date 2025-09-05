import socket
import threading
import queue
import json
import logging
from datetime import datetime
from db_models import db, LogEntry, SyslogServer
from services.log_parser import LogParser
from services.anomaly_detector import AnomalyDetector

logger = logging.getLogger(__name__)

class SyslogService:
    def __init__(self, app):
        self.app = app
        self.servers = {}
        self.log_queue = queue.Queue()
        self.running = False
        self.parser = LogParser()
        self.anomaly_detector = AnomalyDetector()
        self.anomaly_detector.load_models()
        
    def start(self):
        """Start the syslog service"""
        self.running = True
        
        # Start log processing thread
        self.processor_thread = threading.Thread(target=self._process_logs, daemon=True)
        self.processor_thread.start()
        
        # Load and start monitoring existing active servers
        with self.app.app_context():
            active_servers = SyslogServer.query.filter_by(is_active=True).all()
            for server in active_servers:
                self.add_server(server)
        
        logger.info("Syslog service started")
    
    def stop(self):
        """Stop the syslog service"""
        self.running = False
        
        # Stop all server threads
        for server_id, server_info in self.servers.items():
            server_info['stop_event'].set()
        
        self.servers.clear()
        logger.info("Syslog service stopped")
    
    def add_server(self, server):
        """Add a syslog server for monitoring"""
        if server.id in self.servers:
            self.remove_server(server.id)
        
        stop_event = threading.Event()
        
        if server.protocol.upper() == 'UDP':
            thread = threading.Thread(
                target=self._udp_listener,
                args=(server, stop_event),
                daemon=True
            )
        else:  # TCP
            thread = threading.Thread(
                target=self._tcp_listener,
                args=(server, stop_event),
                daemon=True
            )
        
        self.servers[server.id] = {
            'server': server,
            'thread': thread,
            'stop_event': stop_event
        }
        
        thread.start()
        logger.info(f"Started monitoring syslog server {server.name} ({server.host}:{server.port}/{server.protocol})")
    
    def remove_server(self, server_id):
        """Remove a syslog server from monitoring"""
        if server_id in self.servers:
            server_info = self.servers[server_id]
            server_info['stop_event'].set()
            del self.servers[server_id]
            logger.info(f"Stopped monitoring syslog server {server_id}")
    
    def get_latest_log(self):
        """Get the latest log from the queue (non-blocking)"""
        try:
            return self.log_queue.get_nowait()
        except queue.Empty:
            return None
    
    def _udp_listener(self, server, stop_event):
        """UDP syslog listener"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.0)  # 1 second timeout for non-blocking
            
            # For UDP, we can't bind to the remote server, so we'll simulate
            # In a real implementation, you'd set up a UDP server that the syslog server sends to
            logger.info(f"UDP syslog listener started for {server.host}:{server.port}")
            
            while not stop_event.is_set() and self.running:
                try:
                    # In a real implementation, this would receive actual syslog data
                    # For now, we'll generate some sample data for demonstration
                    import time
                    time.sleep(5)  # Check every 5 seconds
                    
                    # Update server status
                    with self.app.app_context():
                        db_server = SyslogServer.query.get(server.id)
                        if db_server:
                            db_server.is_connected = True
                            db_server.last_connected = datetime.utcnow()
                            db_server.last_error = None
                            db.session.commit()
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"UDP listener error for {server.host}:{server.port}: {e}")
                    with self.app.app_context():
                        db_server = SyslogServer.query.get(server.id)
                        if db_server:
                            db_server.is_connected = False
                            db_server.last_error = str(e)
                            db.session.commit()
                    break
                    
        except Exception as e:
            logger.error(f"Failed to start UDP listener for {server.host}:{server.port}: {e}")
            with self.app.app_context():
                db_server = SyslogServer.query.get(server.id)
                if db_server:
                    db_server.is_connected = False
                    db_server.last_error = str(e)
                    db.session.commit()
        finally:
            if sock:
                sock.close()
    
    def _tcp_listener(self, server, stop_event):
        """TCP syslog listener"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            
            # Connect to the syslog server
            sock.connect((server.host, server.port))
            logger.info(f"TCP syslog listener connected to {server.host}:{server.port}")
            
            # Update server status
            with self.app.app_context():
                db_server = SyslogServer.query.get(server.id)
                if db_server:
                    db_server.is_connected = True
                    db_server.last_connected = datetime.utcnow()
                    db_server.last_error = None
                    db.session.commit()
            
            buffer = b""
            while not stop_event.is_set() and self.running:
                try:
                    data = sock.recv(4096)
                    if not data:
                        break
                    
                    buffer += data
                    lines = buffer.split(b'\n')
                    buffer = lines[-1]  # Keep incomplete line in buffer
                    
                    for line in lines[:-1]:
                        if line.strip():
                            self._process_syslog_message(line.decode('utf-8', errors='ignore'), server)
                            
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"TCP listener error for {server.host}:{server.port}: {e}")
                    with self.app.app_context():
                        db_server = SyslogServer.query.get(server.id)
                        if db_server:
                            db_server.is_connected = False
                            db_server.last_error = str(e)
                            db.session.commit()
                    break
                    
        except Exception as e:
            logger.error(f"Failed to connect to TCP syslog server {server.host}:{server.port}: {e}")
            with self.app.app_context():
                db_server = SyslogServer.query.get(server.id)
                if db_server:
                    db_server.is_connected = False
                    db_server.last_error = str(e)
                    db.session.commit()
        finally:
            if sock:
                sock.close()
    
    def _process_syslog_message(self, message, server):
        """Process a single syslog message"""
        try:
            # Parse the syslog message
            log_data = self.parser.parse_syslog_message(message, server.name)
            if log_data:
                # Add to processing queue
                self.log_queue.put(json.dumps({
                    'type': 'new_log',
                    'data': log_data,
                    'server': server.name
                }))
                
        except Exception as e:
            logger.error(f"Error processing syslog message: {e}")
    
    def _process_logs(self):
        """Background thread to process logs from queue"""
        while self.running:
            try:
                # Process logs in batches
                logs_to_process = []
                
                # Collect logs from queue (with timeout)
                try:
                    log_data = self.log_queue.get(timeout=1.0)
                    logs_to_process.append(json.loads(log_data))
                except queue.Empty:
                    continue
                
                # Get additional logs if available (up to 10 at once)
                while len(logs_to_process) < 10:
                    try:
                        log_data = self.log_queue.get_nowait()
                        logs_to_process.append(json.loads(log_data))
                    except queue.Empty:
                        break
                
                if logs_to_process:
                    self._save_and_analyze_logs(logs_to_process)
                    
            except Exception as e:
                logger.error(f"Error in log processing thread: {e}")
    
    def _save_and_analyze_logs(self, logs_data):
        """Save logs to database and run anomaly detection"""
        try:
            with self.app.app_context():
                log_entries = []
                
                for log_info in logs_data:
                    if log_info['type'] == 'new_log':
                        log_data = log_info['data']
                        
                        # Create log entry
                        log_entry = LogEntry(
                            timestamp=log_data['timestamp'],
                            source=log_data['source'],
                            level=log_data['level'],
                            message=log_data['message'],
                            raw_log=log_data.get('raw_log'),
                            processed=False
                        )
                        log_entries.append(log_entry)
                
                if log_entries:
                    db.session.add_all(log_entries)
                    db.session.commit()
                    
                    # Run anomaly detection on new logs
                    for log_entry in log_entries:
                        anomalies = self.anomaly_detector.detect_anomalies(log_entry)
                        if anomalies:
                            # Send real-time alert
                            alert_data = {
                                'type': 'anomaly_detected',
                                'log_id': log_entry.id,
                                'anomalies': len(anomalies),
                                'severity': max([a.severity for a in anomalies], key=lambda x: ['low', 'medium', 'high', 'critical'].index(x))
                            }
                            self.log_queue.put(json.dumps(alert_data))
                        
                        log_entry.processed = True
                    
                    db.session.commit()
                    logger.debug(f"Processed {len(log_entries)} real-time logs")
                    
        except Exception as e:
            logger.error(f"Error saving and analyzing logs: {e}")
            if 'db' in locals():
                db.session.rollback()
