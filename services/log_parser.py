import re
import json
import csv
from datetime import datetime
from io import StringIO
import logging

logger = logging.getLogger(__name__)

class LogParser:
    def __init__(self):
        # Common syslog patterns
        self.syslog_patterns = [
            # RFC3164 format: <priority>timestamp hostname tag: message
            r'^<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$',
            # RFC5424 format: <priority>version timestamp hostname app-name proc-id msg-id structured-data message
            r'^<(\d+)>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$',
            # Simple timestamp format
            r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\w+)\s+(.*)$',
            # Another common format
            r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$'
        ]
        
        # Level mapping for syslog priorities
        self.priority_to_level = {
            0: 'EMERGENCY', 1: 'ALERT', 2: 'CRITICAL', 3: 'ERROR',
            4: 'WARNING', 5: 'NOTICE', 6: 'INFO', 7: 'DEBUG'
        }
    
    def parse_content(self, content, file_format, source_name):
        """Parse log content based on format"""
        logs = []
        
        try:
            if file_format == 'json':
                logs = self._parse_json(content, source_name)
            elif file_format == 'csv':
                logs = self._parse_csv(content, source_name)
            elif file_format == 'syslog':
                logs = self._parse_syslog(content, source_name)
            else:  # auto-detect
                logs = self._auto_detect_and_parse(content, source_name)
            
            logger.info(f"Parsed {len(logs)} log entries from {file_format} format")
            
        except Exception as e:
            logger.error(f"Error parsing content: {e}")
        
        return logs
    
    def parse_syslog_message(self, message, source_name):
        """Parse a single syslog message in real-time"""
        try:
            log_data = self._parse_syslog_line(message.strip(), source_name)
            if log_data:
                return log_data
        except Exception as e:
            logger.error(f"Error parsing syslog message: {e}")
        
        return None
    
    def _auto_detect_and_parse(self, content, source_name):
        """Auto-detect format and parse accordingly"""
        lines = content.strip().split('\n')
        if not lines:
            return []
        
        first_line = lines[0].strip()
        
        # Try to detect JSON
        if first_line.startswith('{') or first_line.startswith('['):
            return self._parse_json(content, source_name)
        
        # Try to detect CSV
        if ',' in first_line and ('timestamp' in first_line.lower() or 'time' in first_line.lower()):
            return self._parse_csv(content, source_name)
        
        # Default to syslog/plain text
        return self._parse_syslog(content, source_name)
    
    def _parse_json(self, content, source_name):
        """Parse JSON log format"""
        logs = []
        
        try:
            # Try parsing as JSON array
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    log_entry = self._extract_log_from_json(item, source_name)
                    if log_entry:
                        logs.append(log_entry)
            else:
                # Single JSON object
                log_entry = self._extract_log_from_json(data, source_name)
                if log_entry:
                    logs.append(log_entry)
        
        except json.JSONDecodeError:
            # Try parsing as JSON Lines (one JSON object per line)
            for line in content.strip().split('\n'):
                line = line.strip()
                if line:
                    try:
                        data = json.loads(line)
                        log_entry = self._extract_log_from_json(data, source_name)
                        if log_entry:
                            logs.append(log_entry)
                    except json.JSONDecodeError:
                        continue
        
        return logs
    
    def _extract_log_from_json(self, data, source_name):
        """Extract log entry from JSON object"""
        try:
            # Common field mappings
            timestamp_fields = ['timestamp', 'time', '@timestamp', 'datetime', 'date']
            level_fields = ['level', 'severity', 'priority', 'log_level']
            message_fields = ['message', 'msg', 'text', 'content', 'log']
            source_fields = ['source', 'host', 'hostname', 'server', 'service']
            
            # Extract timestamp
            timestamp = None
            for field in timestamp_fields:
                if field in data:
                    timestamp = self._parse_timestamp(str(data[field]))
                    break
            
            if not timestamp:
                timestamp = datetime.utcnow()
            
            # Extract level
            level = 'INFO'  # default
            for field in level_fields:
                if field in data:
                    level = str(data[field]).upper()
                    break
            
            # Extract message
            message = ''
            for field in message_fields:
                if field in data:
                    message = str(data[field])
                    break
            
            if not message:
                # Use entire JSON as message if no specific message field
                message = json.dumps(data)
            
            # Extract source
            source = source_name
            for field in source_fields:
                if field in data:
                    source = str(data[field])
                    break
            
            return {
                'timestamp': timestamp,
                'source': source,
                'level': level,
                'message': message,
                'raw_log': json.dumps(data)
            }
            
        except Exception as e:
            logger.error(f"Error extracting log from JSON: {e}")
            return None
    
    def _parse_csv(self, content, source_name):
        """Parse CSV log format"""
        logs = []
        
        try:
            reader = csv.DictReader(StringIO(content))
            
            for row in reader:
                # Map common CSV column names
                timestamp = None
                level = 'INFO'
                message = ''
                source = source_name
                
                # Try to find timestamp column
                timestamp_cols = ['timestamp', 'time', 'datetime', 'date']
                for col in timestamp_cols:
                    if col in row and row[col]:
                        timestamp = self._parse_timestamp(row[col])
                        break
                
                if not timestamp:
                    timestamp = datetime.utcnow()
                
                # Try to find level column
                level_cols = ['level', 'severity', 'priority']
                for col in level_cols:
                    if col in row and row[col]:
                        level = row[col].upper()
                        break
                
                # Try to find message column
                message_cols = ['message', 'msg', 'text', 'content']
                for col in message_cols:
                    if col in row and row[col]:
                        message = row[col]
                        break
                
                if not message:
                    # Combine all fields as message
                    message = ' | '.join([f"{k}: {v}" for k, v in row.items() if v])
                
                # Try to find source column
                source_cols = ['source', 'host', 'hostname', 'server']
                for col in source_cols:
                    if col in row and row[col]:
                        source = row[col]
                        break
                
                logs.append({
                    'timestamp': timestamp,
                    'source': source,
                    'level': level,
                    'message': message,
                    'raw_log': str(row)
                })
                
        except Exception as e:
            logger.error(f"Error parsing CSV: {e}")
        
        return logs
    
    def _parse_syslog(self, content, source_name):
        """Parse syslog format"""
        logs = []
        
        for line in content.strip().split('\n'):
            line = line.strip()
            if line:
                log_entry = self._parse_syslog_line(line, source_name)
                if log_entry:
                    logs.append(log_entry)
        
        return logs
    
    def _parse_syslog_line(self, line, source_name):
        """Parse a single syslog line"""
        try:
            # Try each syslog pattern
            for pattern in self.syslog_patterns:
                match = re.match(pattern, line)
                if match:
                    groups = match.groups()
                    
                    if len(groups) >= 3:
                        # Extract based on pattern
                        if pattern.startswith('^<(\d+)>'):  # RFC formats
                            priority = int(groups[0])
                            level = self.priority_to_level.get(priority % 8, 'INFO')
                            
                            if len(groups) == 5:  # RFC3164
                                timestamp_str = groups[1]
                                hostname = groups[2]
                                tag = groups[3]
                                message = groups[4]
                                source = hostname or source_name
                            elif len(groups) >= 8:  # RFC5424
                                timestamp_str = groups[2]
                                hostname = groups[3]
                                app_name = groups[4]
                                message = groups[7] if len(groups) > 7 else ''
                                source = hostname or source_name
                            else:
                                timestamp_str = groups[1]
                                message = groups[-1]
                                source = source_name
                                level = 'INFO'
                        else:
                            # Simple timestamp formats
                            timestamp_str = groups[0]
                            if len(groups) >= 3:
                                level = groups[1].upper() if groups[1] in ['INFO', 'WARN', 'ERROR', 'DEBUG'] else 'INFO'
                                message = groups[2]
                            else:
                                level = 'INFO'
                                message = groups[1]
                            source = source_name
                        
                        # Parse timestamp
                        timestamp = self._parse_timestamp(timestamp_str)
                        if not timestamp:
                            timestamp = datetime.utcnow()
                        
                        return {
                            'timestamp': timestamp,
                            'source': source,
                            'level': level,
                            'message': message,
                            'raw_log': line
                        }
            
            # If no pattern matches, treat as plain text
            return {
                'timestamp': datetime.utcnow(),
                'source': source_name,
                'level': 'INFO',
                'message': line,
                'raw_log': line
            }
            
        except Exception as e:
            logger.error(f"Error parsing syslog line: {e}")
            return None
    
    def _parse_timestamp(self, timestamp_str):
        """Parse timestamp from various formats"""
        formats = [
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%b %d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',
            '%m/%d/%Y %H:%M:%S',
            '%d/%m/%Y %H:%M:%S'
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(timestamp_str.strip(), fmt)
                # If year is not specified, use current year
                if dt.year == 1900:
                    dt = dt.replace(year=datetime.now().year)
                return dt
            except ValueError:
                continue
        
        # Try parsing ISO format with timezone
        try:
            from dateutil import parser
            return parser.parse(timestamp_str)
        except:
            pass
        
        logger.warning(f"Could not parse timestamp: {timestamp_str}")
        return None
