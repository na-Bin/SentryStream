import csv
import json
import re
from datetime import datetime
import logging
import pandas as pd
from db_models import LogEntry, db
from utils.feature_extractor import FeatureExtractor
from utils.text_analyzer import TextAnalyzer


class LogProcessor:
    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        self.text_analyzer = TextAnalyzer()
        self.supported_formats = ['json', 'csv', 'syslog', 'txt']

    def process_file(self, file_path, file_format, source_name, user_id):
        """Process uploaded log file and extract entries"""
        try:
            if file_format.lower() == 'json':
                return self._process_json(file_path, source_name, user_id)
            elif file_format.lower() == 'csv':
                return self._process_csv(file_path, source_name, user_id)
            elif file_format.lower() in ['syslog', 'txt']:
                return self._process_text(file_path, source_name, user_id)
            else:
                raise ValueError(f"Unsupported file format: {file_format}")

        except Exception as e:
            logging.error(
                f"Error processing {file_format} file {file_path}: {e}")
            raise

    def _process_json(self, file_path, source_name, user_id):
        """Process JSON log file"""
        entries = []

        with open(file_path, 'r', encoding='utf-8') as file:
            try:
                # Try to load as JSON array
                data = json.load(file)
                if isinstance(data, list):
                    for item in data:
                        entry = self._parse_json_entry(
                            item, source_name, user_id)
                        if entry:
                            entries.append(entry)
                else:
                    # Single JSON object
                    entry = self._parse_json_entry(data, source_name, user_id)
                    if entry:
                        entries.append(entry)

            except json.JSONDecodeError:
                # Try processing as JSON Lines format
                file.seek(0)
                for line_num, line in enumerate(file, 1):
                    line = line.strip()
                    if line:
                        try:
                            item = json.loads(line)
                            entry = self._parse_json_entry(
                                item, source_name, user_id)
                            if entry:
                                entries.append(entry)
                        except json.JSONDecodeError as e:
                            logging.warning(
                                f"Invalid JSON on line {line_num}: {e}")
                            continue

        return entries

    def _parse_json_entry(self, item, source_name, user_id):
        """Parse a single JSON log entry"""
        try:
            # Extract timestamp
            timestamp = self._extract_timestamp(item)

            # Extract message
            message = item.get('message', item.get('msg', str(item)))

            # Extract level
            level = item.get('level', item.get('severity', 'INFO')).upper()

            # Extract or use provided source
            source = item.get('source', item.get('host', source_name))

            # Create log entry
            entry = LogEntry(
                timestamp=timestamp,
                source=source,
                level=level,
                message=message,
                raw_data=json.dumps(item),
                uploaded_by=user_id
            )

            # Extract features
            features = self.feature_extractor.extract(entry, item)
            entry.features = features

            return entry

        except Exception as e:
            logging.error(f"Error parsing JSON entry: {e}")
            return None

    def _process_csv(self, file_path, source_name, user_id):
        """Process CSV log file"""
        entries = []

        try:
            df = pd.read_csv(file_path)

            # Common CSV column mappings
            timestamp_cols = ['timestamp', 'time', 'datetime', 'date']
            message_cols = ['message', 'msg', 'description', 'event']
            level_cols = ['level', 'severity', 'priority']
            source_cols = ['source', 'host', 'hostname', 'system']

            # Find appropriate columns
            timestamp_col = self._find_column(df.columns, timestamp_cols)
            message_col = self._find_column(df.columns, message_cols)
            level_col = self._find_column(df.columns, level_cols)
            source_col = self._find_column(df.columns, source_cols)

            if not timestamp_col or not message_col:
                raise ValueError(
                    "CSV must contain timestamp and message columns")

            for _, row in df.iterrows():
                try:
                    # Extract timestamp
                    timestamp = self._parse_timestamp(str(row[timestamp_col]))

                    # Extract message
                    message = str(row[message_col])

                    # Extract level
                    level = str(row[level_col]).upper(
                    ) if level_col else 'INFO'

                    # Extract source
                    source = str(row[source_col]
                                 ) if source_col else source_name

                    # Create log entry
                    entry = LogEntry(
                        timestamp=timestamp,
                        source=source,
                        level=level,
                        message=message,
                        raw_data=row.to_json(),
                        uploaded_by=user_id
                    )

                    # Extract features
                    features = self.feature_extractor.extract(
                        entry, row.to_dict())
                    entry.features = features

                    entries.append(entry)

                except Exception as e:
                    logging.warning(f"Error processing CSV row: {e}")
                    continue

        except Exception as e:
            logging.error(f"Error processing CSV file: {e}")
            raise

        return entries

    def _process_text(self, file_path, source_name, user_id):
        """Process text/syslog file"""
        entries = []

        with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
            for line_num, line in enumerate(file, 1):
                line = line.strip()
                if not line:
                    continue

                try:
                    entry = self._parse_syslog_line(line, source_name, user_id)
                    if entry:
                        entries.append(entry)
                except Exception as e:
                    logging.warning(f"Error parsing line {line_num}: {e}")
                    continue

        return entries

    def _parse_syslog_line(self, line, source_name, user_id):
        """Parse a single syslog line"""
        try:
            # Common syslog patterns
            patterns = [
                # Standard syslog format: Jan 1 12:00:00 host program[pid]: message
                r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?\:\s*(.*)$',
                # ISO timestamp format: 2023-01-01T12:00:00Z host program: message
                r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(\S+)\s+(\S+?)\:\s*(.*)$',
                # Simple timestamp format: 2023-01-01 12:00:00 level message
                r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$'
            ]

            for pattern in patterns:
                match = re.match(pattern, line)
                if match:
                    groups = match.groups()

                    if len(groups) >= 5:  # Full syslog format
                        timestamp_str, host, program, pid, message = groups
                        source = host
                        level = self._extract_level_from_message(message)
                    elif len(groups) == 4:  # ISO format
                        timestamp_str, host, program, message = groups
                        source = host
                        level = self._extract_level_from_message(message)
                    else:  # Simple format
                        timestamp_str, level, message = groups
                        source = source_name

                    timestamp = self._parse_timestamp(timestamp_str)

                    entry = LogEntry(
                        timestamp=timestamp,
                        source=source,
                        level=level.upper(),
                        message=message,
                        raw_data=line,
                        uploaded_by=user_id
                    )

                    # Extract features
                    features = self.feature_extractor.extract(
                        entry, {'raw_line': line})
                    entry.features = features

                    return entry

            # If no pattern matches, treat entire line as message
            entry = LogEntry(
                timestamp=datetime.utcnow(),
                source=source_name,
                level='INFO',
                message=line,
                raw_data=line,
                uploaded_by=user_id
            )

            features = self.feature_extractor.extract(
                entry, {'raw_line': line})
            entry.features = features

            return entry

        except Exception as e:
            logging.error(f"Error parsing syslog line: {e}")
            return None

    def _extract_timestamp(self, item):
        """Extract timestamp from JSON item"""
        timestamp_fields = ['timestamp',
                            '@timestamp', 'time', 'datetime', 'date']

        for field in timestamp_fields:
            if field in item:
                return self._parse_timestamp(item[field])

        # Fallback to current time
        return datetime.utcnow()

    def _parse_timestamp(self, timestamp_str):
        """Parse timestamp string to datetime object"""
        if isinstance(timestamp_str, (int, float)):
            # Unix timestamp
            return datetime.fromtimestamp(timestamp_str)

        timestamp_str = str(timestamp_str).strip()

        # Common timestamp formats
        formats = [
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',
            '%d/%b/%Y:%H:%M:%S',
            '%b %d %H:%M:%S',
            '%Y-%m-%d',
            '%m/%d/%Y %H:%M:%S'
        ]

        for fmt in formats:
            try:
                if fmt == '%b %d %H:%M:%S':
                    # Add current year for syslog format
                    timestamp_str = f"{datetime.now().year} {timestamp_str}"
                    fmt = '%Y %b %d %H:%M:%S'

                return datetime.strptime(timestamp_str, fmt)
            except ValueError:
                continue

        # If all formats fail, return current time
        logging.warning(f"Could not parse timestamp: {timestamp_str}")
        return datetime.utcnow()

    def _extract_level_from_message(self, message):
        """Extract log level from message content"""
        message_lower = message.lower()

        if any(word in message_lower for word in ['error', 'err', 'fail', 'exception']):
            return 'ERROR'
        elif any(word in message_lower for word in ['warn', 'warning']):
            return 'WARNING'
        elif any(word in message_lower for word in ['debug']):
            return 'DEBUG'
        elif any(word in message_lower for word in ['info', 'information']):
            return 'INFO'

        return 'INFO'

    def _find_column(self, columns, candidates):
        """Find matching column name from candidates"""
        columns_lower = [col.lower() for col in columns]

        for candidate in candidates:
            if candidate.lower() in columns_lower:
                return columns[columns_lower.index(candidate.lower())]

        return None
