// Log Management JavaScript functionality for SIEM System

// Global variables
let logTable = null;

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    initializeLogTable();
    setupFileUploadHandlers();
    setupAutoRefresh();
});

function initializeLogTable() {
    // Initialize DataTables if present
    const tableElement = document.getElementById('logsTable');
    if (tableElement && $.fn.DataTable) {
        logTable = $(tableElement).DataTable({
            pageLength: 25,
            responsive: true,
            order: [[0, 'desc']], // Order by timestamp descending
            columnDefs: [
                {
                    targets: [4, 5], // Anomalies and Actions columns
                    orderable: false,
                    searchable: false
                }
            ],
            language: {
                search: "Search logs:",
                lengthMenu: "Show _MENU_ entries per page",
                info: "Showing _START_ to _END_ of _TOTAL_ log entries",
                emptyTable: "No log entries found",
                zeroRecords: "No matching log entries found"
            },
            drawCallback: function() {
                // Re-initialize tooltips after table redraw
                initializeTooltips();
            }
        });
    }
}

function setupFileUploadHandlers() {
    const fileInput = document.getElementById('file');
    if (!fileInput) return;
    
    // File input change handler
    fileInput.addEventListener('change', function(e) {
        handleFileSelection(e.target.files[0]);
    });
    
    // Drag and drop handlers
    const uploadArea = fileInput.closest('.card-body');
    if (uploadArea) {
        uploadArea.addEventListener('dragover', handleDragOver);
        uploadArea.addEventListener('dragleave', handleDragLeave);
        uploadArea.addEventListener('drop', handleFileDrop);
    }
}

function handleFileSelection(file) {
    if (!file) return;
    
    const sourceInput = document.getElementById('source_name');
    const formatSelect = document.getElementById('file_format');
    
    // Auto-populate source name if empty
    if (sourceInput && !sourceInput.value) {
        let sourceName = file.name
            .replace(/\.[^/.]+$/, "") // Remove extension
            .replace(/[_-]/g, ' ')    // Replace underscores/hyphens with spaces
            .replace(/\d{8}_\d{6}_/, '') // Remove timestamp prefixes
            .trim();
        
        if (sourceName) {
            sourceInput.value = sourceName;
        }
    }
    
    // Auto-detect file format
    if (formatSelect && formatSelect.value === 'auto') {
        const extension = file.name.split('.').pop().toLowerCase();
        switch (extension) {
            case 'json':
                formatSelect.value = 'json';
                break;
            case 'csv':
                formatSelect.value = 'csv';
                break;
            case 'log':
            case 'txt':
            case 'syslog':
                formatSelect.value = 'syslog';
                break;
        }
    }
    
    // Validate file size (16MB limit)
    const maxSize = 16 * 1024 * 1024;
    if (file.size > maxSize) {
        showAlert('File size exceeds 16MB limit. Please select a smaller file.', 'error');
        fileInput.value = '';
        return;
    }
    
    // Show file info
    showFileInfo(file);
}

function handleDragOver(e) {
    e.preventDefault();
    e.currentTarget.classList.add('dragover');
}

function handleDragLeave(e) {
    e.preventDefault();
    e.currentTarget.classList.remove('dragover');
}

function handleFileDrop(e) {
    e.preventDefault();
    e.currentTarget.classList.remove('dragover');
    
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        const fileInput = document.getElementById('file');
        if (fileInput) {
            fileInput.files = files;
            handleFileSelection(files[0]);
        }
    }
}

function showFileInfo(file) {
    const formatBytes = (bytes) => {
        if (bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    };
    
    const infoHtml = `
        <div class="alert alert-info mt-2" id="fileInfo">
            <strong>Selected file:</strong> ${file.name}<br>
            <strong>Size:</strong> ${formatBytes(file.size)}<br>
            <strong>Type:</strong> ${file.type || 'Unknown'}
        </div>
    `;
    
    // Remove existing file info
    const existingInfo = document.getElementById('fileInfo');
    if (existingInfo) {
        existingInfo.remove();
    }
    
    // Add new file info
    const fileInput = document.getElementById('file');
    if (fileInput) {
        fileInput.insertAdjacentHTML('afterend', infoHtml);
    }
}

function setupAutoRefresh() {
    // Auto-refresh log count every 60 seconds
    setInterval(() => {
        if (document.visibilityState === 'visible') {
            updateLogCounts();
        }
    }, 60000);
}

async function updateLogCounts() {
    try {
        // This would typically fetch updated log counts
        // For now, we'll just update the display timestamp
        const timestamp = new Date().toLocaleTimeString();
        console.log(`Log counts refreshed at ${timestamp}`);
    } catch (error) {
        console.error('Error updating log counts:', error);
    }
}

function viewLogDetails(logId) {
    const modal = new bootstrap.Modal(document.getElementById('logDetailsModal'));
    const content = document.getElementById('logDetailsContent');
    
    // Show loading spinner
    content.innerHTML = `
        <div class="text-center">
            <div class="spinner-border" role="status">
                <span class="visually-hidden">Loading...</span>
            </div>
        </div>
    `;
    
    modal.show();
    
    // Fetch log details
    fetch(`/logs/api/log/${logId}`)
        .then(response => {
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            return response.json();
        })
        .then(data => {
            if (data.error) {
                throw new Error(data.error);
            }
            displayLogDetails(data);
        })
        .catch(error => {
            console.error('Error loading log details:', error);
            content.innerHTML = `
                <div class="alert alert-danger">
                    <i class="fas fa-exclamation-triangle me-2"></i>
                    Error loading log details: ${error.message}
                </div>
            `;
        });
}

function displayLogDetails(data) {
    const content = document.getElementById('logDetailsContent');
    
    let anomaliesHtml = '';
    if (data.anomalies && data.anomalies.length > 0) {
        anomaliesHtml = `
            <div class="mb-3">
                <h6><i class="fas fa-exclamation-triangle me-2 text-warning"></i>Anomalies Detected:</h6>
                ${data.anomalies.map(anomaly => `
                    <div class="alert alert-warning mb-2">
                        <div class="d-flex justify-content-between align-items-start">
                            <div>
                                <strong>${anomaly.algorithm.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())}</strong>
                                <span class="badge bg-${getSeverityBadgeClass(anomaly.severity)} ms-2">${anomaly.severity}</span>
                            </div>
                            <div class="text-end">
                                <small class="text-muted">Score: ${anomaly.score.toFixed(3)}</small>
                            </div>
                        </div>
                        <div class="mt-2">
                            <small>${anomaly.description}</small>
                        </div>
                        <div class="mt-1">
                            <small class="text-muted">Detected: ${formatDateTime(anomaly.created_at)}</small>
                        </div>
                    </div>
                `).join('')}
            </div>
        `;
    }
    
    let featuresHtml = '';
    if (data.features && Object.keys(data.features).length > 0) {
        featuresHtml = `
            <div class="mb-3">
                <h6><i class="fas fa-cogs me-2"></i>Extracted Features:</h6>
                <div class="row">
                    ${Object.entries(data.features).map(([key, value]) => `
                        <div class="col-md-6 mb-2">
                            <small><strong>${key.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())}:</strong> ${value}</small>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;
    }
    
    content.innerHTML = `
        <div class="mb-3">
            <div class="row">
                <div class="col-md-6">
                    <strong><i class="fas fa-clock me-1"></i>Timestamp:</strong><br>
                    <span class="text-muted">${formatDateTime(data.timestamp)}</span>
                </div>
                <div class="col-md-3">
                    <strong><i class="fas fa-server me-1"></i>Source:</strong><br>
                    <span class="badge bg-secondary">${data.source}</span>
                </div>
                <div class="col-md-3">
                    <strong><i class="fas fa-tag me-1"></i>Level:</strong><br>
                    <span class="badge bg-${getLevelBadgeClass(data.level)}">${data.level}</span>
                </div>
            </div>
        </div>
        
        <div class="mb-3">
            <strong><i class="fas fa-comment me-1"></i>Message:</strong>
            <div class="bg-dark p-3 rounded mt-2">
                <code class="text-light">${escapeHtml(data.message)}</code>
            </div>
        </div>
        
        ${anomaliesHtml}
        
        ${featuresHtml}
        
        <div class="mb-3">
            <details>
                <summary class="btn btn-outline-secondary btn-sm">
                    <i class="fas fa-code me-1"></i>View Raw Data
                </summary>
                <div class="mt-2">
                    <pre class="bg-dark p-3 rounded"><code class="text-light">${escapeHtml(data.raw_data)}</code></pre>
                </div>
            </details>
        </div>
    `;
}

function getSeverityBadgeClass(severity) {
    switch (severity.toLowerCase()) {
        case 'critical': return 'danger';
        case 'high': return 'warning';
        case 'medium': return 'info';
        case 'low': return 'success';
        default: return 'secondary';
    }
}

function getLevelBadgeClass(level) {
    switch (level.toUpperCase()) {
        case 'ERROR': case 'CRITICAL': return 'danger';
        case 'WARNING': case 'WARN': return 'warning';
        case 'INFO': case 'INFORMATION': return 'info';
        case 'DEBUG': return 'secondary';
        default: return 'secondary';
    }
}

function formatDateTime(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString() + ' ' + date.toLocaleTimeString();
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function showAlert(message, type = 'info') {
    // Create alert element
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show`;
    alertDiv.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    
    // Insert at top of container
    const container = document.querySelector('.container-fluid');
    if (container) {
        container.insertBefore(alertDiv, container.firstChild);
    }
    
    // Auto-dismiss after 5 seconds
    setTimeout(() => {
        if (alertDiv.parentNode) {
            alertDiv.remove();
        }
    }, 5000);
}

function initializeTooltips() {
    // Initialize tooltips for dynamically loaded content
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
}

// Export functions for global use
window.logUtils = {
    viewLogDetails,
    showAlert,
    formatDateTime,
    getSeverityBadgeClass,
    getLevelBadgeClass
};
