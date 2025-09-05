# SIEM System

## Overview

This is a Security Information and Event Management (SIEM) system built with Flask. The application provides comprehensive security monitoring capabilities including log analysis, anomaly detection using machine learning, real-time syslog monitoring, and alert management. The system is designed to help security analysts collect, process, and analyze security logs from various sources to detect potential security threats and anomalies.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Web Framework Architecture
- **Flask Application**: Core web framework with modular Blueprint structure for organizing routes (dashboard, logs, users, realtime)
- **Database Layer**: SQLAlchemy ORM with SQLite as the primary database (configurable for PostgreSQL via environment variables)
- **Authentication System**: Flask-Login integration with session management and role-based access control (admin, analyst, viewer roles)
- **Template Engine**: Jinja2 templates with Bootstrap 5 for responsive dark-themed UI

### Machine Learning Pipeline
- **Multi-Algorithm Anomaly Detection**: Implements three different algorithms - Isolation Forest, Local Outlier Factor (LOF), and One-Class SVM for robust anomaly detection
- **Feature Engineering**: Automated extraction of security-relevant features from log messages including IP addresses, URLs, timestamps, and attack patterns
- **Text Vectorization**: TF-IDF vectorization for converting log messages into numerical features suitable for ML algorithms
- **Model Persistence**: Trained models are serialized using pickle and stored in a dedicated models directory for reuse across application restarts
- **Automated Analysis**: Background processing system for analyzing new logs and generating anomaly scores

### Log Processing System
- **Multi-Format Parser**: Supports JSON, CSV, Syslog, and plain text log formats with automatic format detection
- **Real-Time Ingestion**: Syslog server integration for receiving logs in real-time via UDP/TCP protocols
- **Batch Processing**: File upload system for processing historical log files with progress tracking
- **Data Normalization**: Standardizes log entries across different formats into a consistent database schema

### Security and Access Control
- **Role-Based Permissions**: Three-tier access control system with granular permissions for different user roles
- **Audit Logging**: Comprehensive logging of user actions and system events for compliance and security monitoring
- **Password Security**: Werkzeug password hashing with secure session management
- **Input Validation**: File upload restrictions and content validation to prevent malicious uploads

### Database Design
- **Relational Schema**: Well-normalized database structure with foreign key relationships between users, logs, anomalies, and alerts
- **Indexing Strategy**: Strategic indexing on frequently queried fields like timestamps, sources, and log levels for optimal performance
- **Connection Pooling**: SQLAlchemy connection pooling with health checks and automatic reconnection

### Frontend Architecture
- **Responsive Design**: Bootstrap 5-based interface optimized for both desktop and mobile viewing
- **Real-Time Updates**: JavaScript-based auto-refresh functionality and WebSocket-style event streaming
- **Interactive Visualizations**: Chart.js integration for displaying security metrics, log volumes, and anomaly distributions
- **Data Tables**: Advanced table functionality with sorting, filtering, and pagination for large log datasets

### Service Layer
- **Log Parser Service**: Centralized parsing logic with extensible format support and error handling
- **Anomaly Detector Service**: Encapsulated ML pipeline with model loading, training, and prediction capabilities
- **Syslog Client Service**: Real-time log collection service with multi-server support and connection management

## External Dependencies

### Core Framework Dependencies
- **Flask**: Web application framework with SQLAlchemy extension for database operations
- **Flask-Login**: User session and authentication management
- **Werkzeug**: Security utilities for password hashing and request handling

### Machine Learning Stack
- **scikit-learn**: Machine learning library providing anomaly detection algorithms and preprocessing tools
- **numpy**: Numerical computing foundation for ML operations
- **pandas**: Data manipulation and analysis library for log processing

### Database and Data Processing
- **SQLAlchemy**: Object-relational mapping and database abstraction layer
- **SQLite**: Default database engine (configurable for PostgreSQL)

### Frontend Libraries (CDN-based)
- **Bootstrap 5**: CSS framework for responsive design and UI components
- **Font Awesome**: Icon library for user interface elements
- **Chart.js**: JavaScript charting library for data visualization
- **DataTables**: Advanced table functionality for log display and management

### Development and Deployment
- **Python Standard Library**: Extensive use of built-in modules for file handling, threading, and networking
- **Environment Variable Configuration**: Flexible configuration system supporting development and production environments