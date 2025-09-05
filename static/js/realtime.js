// Real-time Monitoring JavaScript for SIEM System

let connectionStatus = 'disconnected';
let logStreamContainer = null;
let eventSource = null;
let logBuffer = [];
let maxLogDisplay = 100;

// Initialize real-time monitoring
document.addEventListener('DOMContentLoaded', function() {
    logStreamContainer = document.getElementById('logStream');
    
    // Start real-time connection
    startRealTimeConnection();
    
    // Set up periodic status updates
    setInterval(updateServerStatus, 30000); // Every 30 seconds
    
    // Set up log stream auto-scroll
    setupLogStreamAutoScroll();
});

// Start real-time connection to server
function startRealTimeConnection() {
    if (eventSource) {
        eventSource.close();
    }
    
    eventSource = new EventSource('/realtime/stream');
    
    eventSource.onopen = function(event) {
        updateConnectionStatus('connected');
        console.log('Real-time connection established');
    };
    
    eventSource.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            handleRealtimeMessage(data);
        } catch (e) {
            // Handle heartbeat or malformed messages
            console.debug('Received heartbeat or malformed message');
        }
    };
    
    eventSource.onerror = function(event) {
        updateConnectionStatus('error');
        console.error('Real-time connection error:', event);
        
        // Attempt to reconnect after 5 seconds
        setTimeout(() => {
            startRealTimeConnection();
        }, 5000);
    };
}

// Handle incoming real-time messages
function handleRealtimeMessage(data) {
    switch (data.type) {
        case 'new_log':
            displayNewLog(data.data, data.server);
            updateLogMetrics();
            break;
        case 'anomaly_detected':
            displayAnomalyAlert(data);
            updateAnomalyMetrics();
            break;
        case 'server_status':
            updateServerConnectionStatus(data.server_id, data.status);
            break;
        default:
            console.debug('Unknown message type:', data.type);
    }
}

// Display new log in the stream
function displayNewLog(logData, serverName) {
    if (!logStreamContainer) return;
    
    const logEntry = document.createElement('div');
    logEntry.className = 'log-entry';
    
    const timestamp = new Date(logData.timestamp).toLocaleTimeString();
    const level = logData.level || 'INFO';
    const source = logData.source || serverName;
    const message = logData.message || '';
    
    logEntry.innerHTML = `
        <span class="log-timestamp text-muted">[${timestamp}]</span>
        <span class="log-level badge bg-${getLevelColor(level)} me-1">${level}</span>
        <span class="log-source badge bg-secondary me-1">${source}</span>
        <span class="log-message">${escapeHtml(message.substring(0, 150))}${message.length > 150 ? '...' : ''}</span>
    `;
    
    // Add to buffer and container
    logBuffer.push(logEntry);
    logStreamContainer.appendChild(logEntry);
    
    // Limit displayed logs
    if (logBuffer.length > maxLogDisplay) {
        const oldLog = logBuffer.shift();
        if (oldLog.parentNode) {
            oldLog.parentNode.removeChild(oldLog);
        }
    }
    
    // Auto-scroll to bottom
    logStreamContainer.scrollTop = logStreamContainer.scrollHeight;
}

// Display anomaly alert
function displayAnomalyAlert(data) {
    // Mark the corresponding log entry as anomaly
    const logEntries = logStreamContainer.querySelectorAll('.log-entry');
    const lastEntry = logEntries[logEntries.length - 1];
    if (lastEntry) {
        lastEntry.classList.add('anomaly');
        lastEntry.insertAdjacentHTML('beforeend', 
            `<span class="badge bg-danger ms-2">ANOMALY</span>`
        );
    }
    
    // Show toast notification
    showAnomalyToast(data);
    
    // Update anomaly counter
    updateAnomalyCounter();
}

// Show toast notification for anomalies
function showAnomalyToast(data) {
    const toastContainer = getOrCreateToastContainer();
    
    const toast = document.createElement('div');
    toast.className = `toast align-items-center text-white bg-${data.severity === 'critical' ? 'danger' : 'warning'} border-0`;
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'assertive');
    toast.setAttribute('aria-atomic', 'true');
    
    toast.innerHTML = `
        <div class="d-flex">
            <div class="toast-body">
                <i class="fas fa-exclamation-triangle me-2"></i>
                <strong>Real-time Anomaly Detected!</strong><br>
                <small>Log ID: ${data.log_id} | Severity: ${data.severity.toUpperCase()} | ${data.anomalies} anomaly(ies)</small>
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    
    toastContainer.appendChild(toast);
    
    const bsToast = new bootstrap.Toast(toast, { delay: 10000 });
    bsToast.show();
    
    toast.addEventListener('hidden.bs.toast', () => {
        toast.remove();
    });
}

// Update connection status indicator
function updateConnectionStatus(status) {
    connectionStatus = status;
    
    const statusIndicator = document.getElementById('connectionStatus');
    const statusText = document.getElementById('connectionStatusText');
    
    if (statusIndicator && statusText) {
        statusIndicator.className = `status-indicator status-${status}`;
        
        switch (status) {
            case 'connected':
                statusText.textContent = 'Connected';
                statusText.className = 'connection-status connected';
                break;
            case 'error':
                statusText.textContent = 'Connection Error';
                statusText.className = 'connection-status error';
                break;
            default:
                statusText.textContent = 'Disconnected';
                statusText.className = 'connection-status disconnected';
        }
    }
}

// Update server connection status
function updateServerConnectionStatus(serverId, status) {
    const serverElement = document.querySelector(`[data-server-id="${serverId}"]`);
    if (serverElement) {
        const statusIndicator = serverElement.querySelector('.server-status-indicator');
        const statusText = serverElement.querySelector('.server-status-text');
        
        if (statusIndicator) {
            statusIndicator.className = `status-indicator status-${status}`;
        }
        
        if (statusText) {
            statusText.textContent = status.charAt(0).toUpperCase() + status.slice(1);
            statusText.className = `connection-status ${status}`;
        }
    }
}

// Update log metrics in real-time
function updateLogMetrics() {
    const logCounter = document.getElementById('realtimeLogCounter');
    if (logCounter) {
        const currentCount = parseInt(logCounter.textContent) || 0;
        logCounter.textContent = currentCount + 1;
    }
}

// Update anomaly metrics in real-time
function updateAnomalyMetrics() {
    const anomalyCounter = document.getElementById('realtimeAnomalyCounter');
    if (anomalyCounter) {
        const currentCount = parseInt(anomalyCounter.textContent) || 0;
        anomalyCounter.textContent = currentCount + 1;
    }
}

// Update anomaly counter
function updateAnomalyCounter() {
    const counter = document.getElementById('anomalyCounter');
    if (counter) {
        const currentCount = parseInt(counter.textContent) || 0;
        counter.textContent = currentCount + 1;
    }
}

// Update server status periodically
function updateServerStatus() {
    fetch('/realtime/api/server_status')
        .then(response => response.json())
        .then(data => {
            data.servers.forEach(server => {
                updateServerConnectionStatus(server.id, server.status);
            });
        })
        .catch(error => {
            console.error('Error updating server status:', error);
        });
}

// Setup auto-scroll for log stream
function setupLogStreamAutoScroll() {
    if (!logStreamContainer) return;
    
    let autoScroll = true;
    
    logStreamContainer.addEventListener('scroll', () => {
        const { scrollTop, scrollHeight, clientHeight } = logStreamContainer;
        autoScroll = scrollTop + clientHeight >= scrollHeight - 50;
    });
    
    // Override the displayNewLog function to respect auto-scroll setting
    const originalScrollBehavior = () => {
        if (autoScroll) {
            logStreamContainer.scrollTop = logStreamContainer.scrollHeight;
        }
    };
    
    // Add scroll control buttons
    const scrollControls = document.createElement('div');
    scrollControls.className = 'scroll-controls position-absolute';
    scrollControls.style.cssText = 'top: 10px; right: 10px; z-index: 10;';
    scrollControls.innerHTML = `
        <button class="btn btn-sm btn-outline-primary me-1" onclick="scrollToTop()" title="Scroll to Top">
            <i class="fas fa-chevron-up"></i>
        </button>
        <button class="btn btn-sm btn-outline-primary" onclick="scrollToBottom()" title="Scroll to Bottom">
            <i class="fas fa-chevron-down"></i>
        </button>
    `;
    
    if (logStreamContainer.parentNode) {
        logStreamContainer.parentNode.style.position = 'relative';
        logStreamContainer.parentNode.appendChild(scrollControls);
    }
}

// Scroll controls
function scrollToTop() {
    if (logStreamContainer) {
        logStreamContainer.scrollTop = 0;
    }
}

function scrollToBottom() {
    if (logStreamContainer) {
        logStreamContainer.scrollTop = logStreamContainer.scrollHeight;
    }
}

// Clear log stream
function clearLogStream() {
    if (confirm('Clear the current log stream display?')) {
        if (logStreamContainer) {
            logStreamContainer.innerHTML = '';
            logBuffer = [];
        }
    }
}

// Test syslog connection
function testConnection(host, port, protocol) {
    if (!host) {
        alert('Please enter a hostname or IP address');
        return;
    }
    
    const button = event.target;
    const originalText = button.innerHTML;
    button.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Testing...';
    button.disabled = true;
    
    const formData = new FormData();
    formData.append('host', host);
    formData.append('port', port || 514);
    formData.append('protocol', protocol || 'UDP');
    
    fetch('/realtime/test_connection', {
        method: 'POST',
        body: formData
    })
    .then(response => response.text())
    .then(html => {
        // The response will contain flash messages
        // Reload the page to show them
        location.reload();
    })
    .catch(error => {
        alert('Connection test failed: ' + error.message);
    })
    .finally(() => {
        button.innerHTML = originalText;
        button.disabled = false;
    });
}

// Utility functions
function getLevelColor(level) {
    const colors = {
        'EMERGENCY': 'danger',
        'ALERT': 'danger',
        'CRITICAL': 'danger',
        'ERROR': 'danger',
        'WARNING': 'warning',
        'NOTICE': 'info',
        'INFO': 'primary',
        'DEBUG': 'secondary'
    };
    return colors[level] || 'secondary';
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function getOrCreateToastContainer() {
    let container = document.querySelector('.toast-container');
    if (!container) {
        container = document.createElement('div');
        container.className = 'toast-container position-fixed top-0 end-0 p-3';
        container.style.zIndex = '1060';
        document.body.appendChild(container);
    }
    return container;
}

// Export functions for global access
window.testConnection = testConnection;
window.clearLogStream = clearLogStream;
window.scrollToTop = scrollToTop;
window.scrollToBottom = scrollToBottom;
