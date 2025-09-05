// Dashboard JavaScript functionality for SIEM System

// Global chart instances
let logVolumeChart = null;
let algorithmChart = null;
let severityChart = null;

// Initialize dashboard when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    initializeDashboard();
    setupAutoRefresh();
});

function initializeDashboard() {
    // Initialize tooltips
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
    
    // Add fade-in animation to cards
    const cards = document.querySelectorAll('.card');
    cards.forEach((card, index) => {
        setTimeout(() => {
            card.classList.add('fade-in');
        }, index * 100);
    });
}

function initLogVolumeChart(hours, data) {
    const ctx = document.getElementById('logVolumeChart');
    if (!ctx) return;
    
    // Destroy existing chart if it exists
    if (logVolumeChart) {
        logVolumeChart.destroy();
    }
    
    logVolumeChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: hours.map(hour => `${hour}:00`),
            datasets: [{
                label: 'Log Entries',
                data: data,
                borderColor: 'rgb(13, 110, 253)',
                backgroundColor: 'rgba(13, 110, 253, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.4,
                pointBackgroundColor: 'rgb(13, 110, 253)',
                pointBorderColor: '#fff',
                pointBorderWidth: 2,
                pointRadius: 4,
                pointHoverRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    mode: 'index',
                    intersect: false,
                    backgroundColor: 'rgba(0, 0, 0, 0.8)',
                    titleColor: '#fff',
                    bodyColor: '#fff',
                    borderColor: 'rgb(13, 110, 253)',
                    borderWidth: 1
                }
            },
            interaction: {
                mode: 'nearest',
                axis: 'x',
                intersect: false
            },
            scales: {
                x: {
                    display: true,
                    title: {
                        display: true,
                        text: 'Hour of Day',
                        color: '#6c757d'
                    },
                    grid: {
                        display: true,
                        color: 'rgba(255, 255, 255, 0.1)'
                    },
                    ticks: {
                        color: '#6c757d'
                    }
                },
                y: {
                    display: true,
                    title: {
                        display: true,
                        text: 'Number of Logs',
                        color: '#6c757d'
                    },
                    beginAtZero: true,
                    grid: {
                        display: true,
                        color: 'rgba(255, 255, 255, 0.1)'
                    },
                    ticks: {
                        color: '#6c757d',
                        stepSize: 1
                    }
                }
            }
        }
    });
}

function initAlgorithmChart(algorithms, data) {
    const ctx = document.getElementById('algorithmChart');
    if (!ctx) return;
    
    // Destroy existing chart if it exists
    if (algorithmChart) {
        algorithmChart.destroy();
    }
    
    const colors = [
        'rgb(220, 53, 69)',   // Red
        'rgb(253, 126, 20)',  // Orange
        'rgb(13, 110, 253)',  // Blue
        'rgb(25, 135, 84)',   // Green
        'rgb(102, 16, 242)'   // Purple
    ];
    
    algorithmChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: algorithms.map(alg => alg.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())),
            datasets: [{
                data: data,
                backgroundColor: colors.slice(0, algorithms.length),
                borderColor: colors.slice(0, algorithms.length).map(color => color.replace('rgb', 'rgba').replace(')', ', 0.8)')),
                borderWidth: 2,
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#6c757d',
                        padding: 15,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                },
                tooltip: {
                    backgroundColor: 'rgba(0, 0, 0, 0.8)',
                    titleColor: '#fff',
                    bodyColor: '#fff',
                    borderColor: 'rgba(255, 255, 255, 0.3)',
                    borderWidth: 1,
                    callbacks: {
                        label: function(context) {
                            const label = context.label;
                            const value = context.parsed;
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const percentage = ((value / total) * 100).toFixed(1);
                            return `${label}: ${value} (${percentage}%)`;
                        }
                    }
                }
            }
        }
    });
}

function initSeverityChart(severities, data) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;
    
    // Destroy existing chart if it exists
    if (severityChart) {
        severityChart.destroy();
    }
    
    const severityColors = {
        'critical': 'rgb(220, 53, 69)',
        'high': 'rgb(253, 126, 20)',
        'medium': 'rgb(255, 193, 7)',
        'low': 'rgb(25, 135, 84)'
    };
    
    const colors = severities.map(severity => severityColors[severity.toLowerCase()] || 'rgb(108, 117, 125)');
    
    severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: severities.map(s => s.charAt(0).toUpperCase() + s.slice(1)),
            datasets: [{
                label: 'Count',
                data: data,
                backgroundColor: colors.map(color => color.replace('rgb', 'rgba').replace(')', ', 0.8)')),
                borderColor: colors,
                borderWidth: 1,
                borderRadius: 4,
                borderSkipped: false
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    backgroundColor: 'rgba(0, 0, 0, 0.8)',
                    titleColor: '#fff',
                    bodyColor: '#fff',
                    borderColor: 'rgba(255, 255, 255, 0.3)',
                    borderWidth: 1
                }
            },
            scales: {
                x: {
                    grid: {
                        display: false
                    },
                    ticks: {
                        color: '#6c757d'
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    },
                    ticks: {
                        color: '#6c757d',
                        stepSize: 1
                    }
                }
            }
        }
    });
}

function setupAutoRefresh() {
    // Auto-refresh dashboard stats every 30 seconds
    setInterval(async () => {
        if (document.visibilityState === 'visible') {
            try {
                await refreshDashboardStats();
            } catch (error) {
                console.error('Error refreshing dashboard stats:', error);
            }
        }
    }, 30000);
}

async function refreshDashboardStats() {
    try {
        const response = await fetch('/dashboard/api/stats');
        if (!response.ok) throw new Error('Failed to fetch stats');
        
        const stats = await response.json();
        updateStatsCards(stats);
    } catch (error) {
        console.error('Error refreshing stats:', error);
    }
}

function updateStatsCards(stats) {
    // Update total logs
    const totalLogsElement = document.querySelector('[data-stat="total-logs"]');
    if (totalLogsElement) {
        totalLogsElement.textContent = stats.total_logs || 0;
    }
    
    const logs24hElement = document.querySelector('[data-stat="logs-24h"]');
    if (logs24hElement) {
        logs24hElement.textContent = `${stats.logs_24h || 0} in last 24h`;
    }
    
    // Update anomalies
    const totalAnomaliesElement = document.querySelector('[data-stat="total-anomalies"]');
    if (totalAnomaliesElement) {
        totalAnomaliesElement.textContent = stats.total_anomalies || 0;
    }
    
    const anomalies24hElement = document.querySelector('[data-stat="anomalies-24h"]');
    if (anomalies24hElement) {
        anomalies24hElement.textContent = `${stats.anomalies_24h || 0} in last 24h`;
    }
    
    // Update alerts
    const openAlertsElement = document.querySelector('[data-stat="open-alerts"]');
    if (openAlertsElement) {
        openAlertsElement.textContent = stats.open_alerts || 0;
    }
    
    const criticalAlertsElement = document.querySelector('[data-stat="critical-alerts"]');
    if (criticalAlertsElement) {
        criticalAlertsElement.textContent = `${stats.critical_alerts || 0} critical`;
    }
}

// Utility functions
function formatNumber(num) {
    if (num >= 1000000) {
        return (num / 1000000).toFixed(1) + 'M';
    } else if (num >= 1000) {
        return (num / 1000).toFixed(1) + 'K';
    }
    return num.toString();
}

function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString() + ' ' + date.toLocaleTimeString();
}

function showNotification(message, type = 'info') {
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `alert alert-${type} alert-dismissible fade show position-fixed`;
    notification.style.cssText = 'top: 20px; right: 20px; z-index: 9999; min-width: 300px;';
    
    notification.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    
    document.body.appendChild(notification);
    
    // Auto-dismiss after 5 seconds
    setTimeout(() => {
        if (notification.parentNode) {
            notification.remove();
        }
    }, 5000);
}

// Export functions for global use
window.dashboardUtils = {
    initLogVolumeChart,
    initAlgorithmChart,
    initSeverityChart,
    refreshDashboardStats,
    formatNumber,
    formatDate,
    showNotification
};
