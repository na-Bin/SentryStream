// Dashboard JavaScript for SIEM System

// Chart instances
let logVolumeChart = null;
let algorithmChart = null;
let severityChart = null;

// Initialize log volume chart
function initLogVolumeChart(hours, logCounts) {
    const ctx = document.getElementById('logVolumeChart');
    if (!ctx) return;

    // Destroy existing chart if it exists
    if (logVolumeChart) {
        logVolumeChart.destroy();
    }

    logVolumeChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: hours,
            datasets: [{
                label: 'Logs per Hour',
                data: logCounts,
                borderColor: '#3b82f6',
                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    grid: {
                        color: 'rgba(59, 130, 246, 0.1)'
                    },
                    ticks: {
                        color: '#64748b'
                    }
                },
                x: {
                    grid: {
                        color: 'rgba(59, 130, 246, 0.1)'
                    },
                    ticks: {
                        color: '#64748b'
                    }
                }
            },
            interaction: {
                intersect: false,
                mode: 'index'
            }
        }
    });
}

// Initialize algorithm distribution chart
function initAlgorithmChart(algorithms, counts) {
    const ctx = document.getElementById('algorithmChart');
    if (!ctx) return;

    // Destroy existing chart if it exists
    if (algorithmChart) {
        algorithmChart.destroy();
    }

    const colors = [
        '#1e3a8a',
        '#3b82f6',
        '#60a5fa',
        '#93c5fd',
        '#dbeafe'
    ];

    algorithmChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: algorithms.map(alg => alg.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())),
            datasets: [{
                data: counts,
                backgroundColor: colors.slice(0, algorithms.length),
                borderColor: '#ffffff',
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#64748b',
                        usePointStyle: true,
                        padding: 15
                    }
                }
            }
        }
    });
}

// Initialize severity distribution chart
function initSeverityChart(severities, counts) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;

    // Destroy existing chart if it exists
    if (severityChart) {
        severityChart.destroy();
    }

    const severityColors = {
        'critical': '#dc2626',
        'high': '#ea580c',
        'medium': '#3b82f6',
        'low': '#60a5fa'
    };

    const backgroundColors = severities.map(severity => 
        severityColors[severity] || '#64748b'
    );

    severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: severities.map(s => s.charAt(0).toUpperCase() + s.slice(1)),
            datasets: [{
                label: 'Alerts',
                data: counts,
                backgroundColor: backgroundColors,
                borderColor: backgroundColors,
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    grid: {
                        color: 'rgba(59, 130, 246, 0.1)'
                    },
                    ticks: {
                        color: '#64748b',
                        stepSize: 1
                    }
                },
                x: {
                    grid: {
                        display: false
                    },
                    ticks: {
                        color: '#64748b'
                    }
                }
            }
        }
    });
}

// Real-time dashboard updates
function startRealTimeUpdates() {
    // Check if we're on the dashboard page
    if (!document.getElementById('logVolumeChart')) return;

    // Connect to real-time stream
    const eventSource = new EventSource('/realtime/stream');
    
    eventSource.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            
            if (data.type === 'new_log') {
                updateLogMetrics();
            } else if (data.type === 'anomaly_detected') {
                showAnomalyAlert(data);
                updateAnomalyMetrics();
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
            startRealTimeUpdates();
        }, 5000);
    };

    // Auto-refresh dashboard every 5 minutes
    setInterval(() => {
        location.reload();
    }, 5 * 60 * 1000);
}

// Update log metrics in real-time
function updateLogMetrics() {
    // Update total logs counter
    const totalLogsElement = document.querySelector('.card.bg-primary h4');
    if (totalLogsElement) {
        const currentCount = parseInt(totalLogsElement.textContent) || 0;
        totalLogsElement.textContent = currentCount + 1;
    }

    // Update 24h logs counter
    const logs24hElement = document.querySelector('.card.bg-primary small');
    if (logs24hElement) {
        const text = logs24hElement.textContent;
        const match = text.match(/(\d+) in last 24h/);
        if (match) {
            const currentCount = parseInt(match[1]) || 0;
            logs24hElement.textContent = `${currentCount + 1} in last 24h`;
        }
    }
}

// Update anomaly metrics in real-time
function updateAnomalyMetrics() {
    // Update total anomalies counter
    const totalAnomaliesElement = document.querySelector('.card.bg-warning h4');
    if (totalAnomaliesElement) {
        const currentCount = parseInt(totalAnomaliesElement.textContent) || 0;
        totalAnomaliesElement.textContent = currentCount + 1;
    }

    // Update 24h anomalies counter
    const anomalies24hElement = document.querySelector('.card.bg-warning small');
    if (anomalies24hElement) {
        const text = anomalies24hElement.textContent;
        const match = text.match(/(\d+) in last 24h/);
        if (match) {
            const currentCount = parseInt(match[1]) || 0;
            anomalies24hElement.textContent = `${currentCount + 1} in last 24h`;
        }
    }

    // Update open alerts if critical
    const openAlertsElement = document.querySelector('.card.bg-info h4');
    if (openAlertsElement) {
        const currentCount = parseInt(openAlertsElement.textContent) || 0;
        openAlertsElement.textContent = currentCount + 1;
    }
}

// Show real-time anomaly alert
function showAnomalyAlert(data) {
    // Create toast notification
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
                <strong>Anomaly Detected!</strong><br>
                Severity: ${data.severity.toUpperCase()} | ${data.anomalies} anomaly(ies) found
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    
    toastContainer.appendChild(toast);
    
    // Show toast
    const bsToast = new bootstrap.Toast(toast, { delay: 10000 });
    bsToast.show();
    
    // Remove toast after it's hidden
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

// Initialize dashboard when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    // Start real-time updates
    startRealTimeUpdates();
    
    // Set up auto-refresh for charts
    setInterval(() => {
        // Only refresh if no user interaction in last 30 seconds
        if (Date.now() - (window.lastUserInteraction || 0) > 30000) {
            // Refresh chart data via AJAX to avoid full page reload
            refreshChartData();
        }
    }, 30000);
});

// Track user interactions
document.addEventListener('click', () => {
    window.lastUserInteraction = Date.now();
});

document.addEventListener('keypress', () => {
    window.lastUserInteraction = Date.now();
});

// Refresh chart data without page reload
function refreshChartData() {
    // This would typically make an AJAX call to get updated data
    // For now, we'll keep the existing implementation that reloads the page
    console.log('Chart data refresh would happen here');
}

// Global refresh function for manual refresh button
function refreshDashboard() {
    location.reload();
}
