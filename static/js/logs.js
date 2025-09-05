// Logs JavaScript for SIEM System

// Initialize DataTables for logs
document.addEventListener('DOMContentLoaded', function() {
    const logsTable = document.getElementById('logsTable');
    if (logsTable) {
        // Initialize DataTable with custom configuration
        $('#logsTable').DataTable({
            paging: false, // We use server-side pagination
            searching: false, // We use server-side search
            ordering: false, // We use server-side ordering
            info: false,
            columnDefs: [
                { targets: [0, 1, 2, 4, 5], orderable: false }
            ]
        });
    }
});

// View log details function
function viewLogDetails(logId) {
    const modal = new bootstrap.Modal(document.getElementById('logDetailsModal'));
    const content = document.getElementById('logDetailsContent');
    
    // Show loading spinner
    content.innerHTML = `
        <div class="text-center">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Loading...</span>
            </div>
        </div>
    `;
    
    modal.show();
    
    // Fetch log details
    fetch(`/logs/api/log/${logId}`)
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                content.innerHTML = `<div class="alert alert-danger">${data.error}</div>`;
                return;
            }
            
            let anomaliesHtml = '';
            if (data.anomalies && data.anomalies.length > 0) {
                anomaliesHtml = `
                    <h6 class="mt-3 mb-2">Anomalies Detected:</h6>
                    <div class="mb-3">
                        ${data.anomalies.map(anomaly => `
                            <div class="alert alert-warning mb-2">
                                <div class="d-flex justify-content-between align-items-start">
                                    <div>
                                        <strong>${anomaly.algorithm.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())}</strong>
                                        <span class="badge bg-${anomaly.severity === 'critical' ? 'danger' : anomaly.severity === 'high' ? 'warning' : 'info'} ms-2">
                                            ${anomaly.severity.toUpperCase()}
                                        </span>
                                    </div>
                                    <small class="text-muted">Score: ${anomaly.score.toFixed(3)}</small>
                                </div>
                                <small class="text-muted mt-1">${anomaly.description}</small>
                            </div>
                        `).join('')}
                    </div>
                `;
            }
            
            content.innerHTML = `
                <div class="row mb-3">
                    <div class="col-md-6">
                        <strong>Timestamp:</strong><br>
                        <span class="text-primary">${new Date(data.timestamp).toLocaleString()}</span>
                    </div>
                    <div class="col-md-3">
                        <strong>Source:</strong><br>
                        <span class="badge bg-secondary">${data.source}</span>
                    </div>
                    <div class="col-md-3">
                        <strong>Level:</strong><br>
                        <span class="badge bg-${data.level === 'ERROR' ? 'danger' : data.level === 'WARNING' ? 'warning' : 'info'}">${data.level}</span>
                    </div>
                </div>
                
                <div class="mb-3">
                    <strong>Message:</strong>
                    <div class="border rounded p-3 bg-light" style="max-height: 200px; overflow-y: auto;">
                        <pre style="white-space: pre-wrap; margin: 0; font-size: 0.9em;">${data.message}</pre>
                    </div>
                </div>
                
                ${data.raw_log ? `
                <div class="mb-3">
                    <strong>Raw Log:</strong>
                    <div class="border rounded p-3 bg-dark text-light" style="max-height: 150px; overflow-y: auto;">
                        <pre style="white-space: pre-wrap; margin: 0; font-size: 0.8em; font-family: 'Courier New', monospace;">${data.raw_log}</pre>
                    </div>
                </div>
                ` : ''}
                
                ${anomaliesHtml}
            `;
        })
        .catch(error => {
            content.innerHTML = `
                <div class="alert alert-danger">
                    <i class="fas fa-exclamation-triangle me-2"></i>
                    Error loading log details: ${error.message}
                </div>
            `;
        });
}

// Real-time log updates
function startRealTimeLogUpdates() {
    // Only start on logs page
    if (!document.getElementById('logsTable')) return;

    const eventSource = new EventSource('/realtime/stream');
    let newLogsCount = 0;
    
    eventSource.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            
            if (data.type === 'new_log') {
                newLogsCount++;
                showNewLogNotification(newLogsCount);
            } else if (data.type === 'anomaly_detected') {
                showAnomalyToast(data);
            }
        } catch (e) {
            // Ignore parsing errors for heartbeat messages
        }
    };

    eventSource.onerror = function(event) {
        console.error('Real-time connection error:', event);
        // Reconnect after 5 seconds
        setTimeout(() => {
            eventSource.close();
            startRealTimeLogUpdates();
        }, 5000);
    };
}

// Show notification for new logs
function showNewLogNotification(count) {
    let notification = document.getElementById('newLogNotification');
    
    if (!notification) {
        notification = document.createElement('div');
        notification.id = 'newLogNotification';
        notification.className = 'alert alert-info alert-dismissible fade show position-fixed';
        notification.style.cssText = 'top: 80px; right: 20px; z-index: 1060; min-width: 300px;';
        notification.innerHTML = `
            <i class="fas fa-info-circle me-2"></i>
            <span id="newLogCount">${count}</span> new log(s) available
            <button type="button" class="btn btn-sm btn-primary ms-2" onclick="location.reload()">
                <i class="fas fa-sync-alt me-1"></i>Refresh
            </button>
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        `;
        document.body.appendChild(notification);
    } else {
        document.getElementById('newLogCount').textContent = count;
    }
}

// Show anomaly toast notification
function showAnomalyToast(data) {
    const toastContainer = document.querySelector('.toast-container') || createToastContainer();
    
    const toast = document.createElement('div');
    toast.className = `toast align-items-center text-white bg-${data.severity === 'critical' ? 'danger' : 'warning'} border-0`;
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'assertive');
    toast.setAttribute('aria-atomic', 'true');
    
    toast.innerHTML = `
        <div class="d-flex">
            <div class="toast-body">
                <i class="fas fa-exclamation-triangle me-2"></i>
                <strong>Anomaly Detected in Log ${data.log_id}</strong><br>
                <small>Severity: ${data.severity.toUpperCase()} | ${data.anomalies} anomaly(ies)</small>
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    
    toastContainer.appendChild(toast);
    
    const bsToast = new bootstrap.Toast(toast, { delay: 8000 });
    bsToast.show();
    
    toast.addEventListener('hidden.bs.toast', () => {
        toast.remove();
    });
}

// Create toast container if it doesn't exist
function createToastContainer() {
    const container = document.createElement('div');
    container.className = 'toast-container position-fixed top-0 end-0 p-3';
    container.style.zIndex = '1060';
    document.body.appendChild(container);
    return container;
}

// Analysis functions
function analyzeUnprocessed() {
    if (confirm('This will analyze unprocessed logs for anomalies. Continue?')) {
        showProcessingIndicator('Analyzing logs...');
        
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = '/logs/analyze';
        document.body.appendChild(form);
        form.submit();
    }
}

function retrainModels() {
    if (confirm('This will retrain all anomaly detection models. This may take a while. Continue?')) {
        showProcessingIndicator('Retraining models...');
        
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = '/logs/retrain_models';
        document.body.appendChild(form);
        form.submit();
    }
}

// Show processing indicator
function showProcessingIndicator(message) {
    const indicator = document.createElement('div');
    indicator.id = 'processingIndicator';
    indicator.className = 'alert alert-info position-fixed';
    indicator.style.cssText = 'top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 1070; min-width: 300px; text-align: center;';
    indicator.innerHTML = `
        <div class="spinner-border text-primary me-2" role="status">
            <span class="visually-hidden">Loading...</span>
        </div>
        ${message}
    `;
    
    document.body.appendChild(indicator);
}

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    startRealTimeLogUpdates();
});
