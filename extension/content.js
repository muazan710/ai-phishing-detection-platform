// Content script for browser extension
// Injected into pages to detect URLs and provide warnings
// Adds colored dots next to links (like Gmail's safety indicators)

let currentUrl = window.location.href;

// Monitor URL changes (for SPA navigation)
const observer = new MutationObserver(() => {
    if (window.location.href !== currentUrl) {
        currentUrl = window.location.href;
        scanLinks();
    }
});

observer.observe(document.body, { childList: true, subtree: true });

// API base URL
const API_BASE = 'http://localhost:8000';

// Scan all links on the page and add safety indicators
async function scanLinks() {
    const links = document.querySelectorAll('a[href]');
    
    for (const link of links) {
        const href = link.getAttribute('href');
        if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) {
            continue;
        }
        
        // Skip if already has indicator
        if (link.querySelector('.phishing-indicator')) {
            continue;
        }
        
        // Add loading indicator
        const indicator = createIndicator('loading');
        link.appendChild(indicator);
        
        try {
            const response = await fetch(`${API_BASE}/predict/`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: href, model: 'ensemble' })
            });
            
            if (response.ok) {
                const data = await response.json();
                const riskLevel = data.risk_level;
                
                // Update indicator based on risk level
                updateIndicator(indicator, riskLevel);
            } else {
                updateIndicator(indicator, 'unknown');
            }
        } catch (error) {
            updateIndicator(indicator, 'unknown');
        }
    }
}

// Create safety indicator dot
function createIndicator(status) {
    const dot = document.createElement('span');
    dot.className = 'phishing-indicator';
    dot.style.cssText = `
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        margin-left: 4px;
        vertical-align: middle;
        cursor: pointer;
    `;
    
    // Set color based on status
    switch (status) {
        case 'loading':
            dot.style.background = '#6b7280'; // gray
            dot.style.animation = 'pulse 1s infinite';
            break;
        case 'safe':
            dot.style.background = '#10b981'; // green
            dot.title = 'Safe URL';
            break;
        case 'suspicious':
        case 'low_risk':
            dot.style.background = '#f59e0b'; // yellow
            dot.title = 'Suspicious URL';
            break;
        case 'high_risk':
            dot.style.background = '#ef4444'; // red
            dot.title = 'Phishing URL';
            break;
        default:
            dot.style.background = '#6b7280'; // gray
            dot.title = 'Unknown status';
    }
    
    return dot;
}

// Update indicator status
function updateIndicator(indicator, riskLevel) {
    indicator.style.animation = 'none';
    
    switch (riskLevel) {
        case 'safe':
            indicator.style.background = '#10b981'; // green
            indicator.title = '✅ Safe URL';
            break;
        case 'suspicious':
        case 'low_risk':
            indicator.style.background = '#f59e0b'; // yellow
            indicator.title = '⚠️ Suspicious URL';
            break;
        case 'high_risk':
            indicator.style.background = '#ef4444'; // red
            indicator.title = '🚨 Phishing URL';
            break;
        default:
            indicator.style.background = '#6b7280'; // gray
            indicator.title = '❓ Unknown status';
    }
}

// Add pulse animation for loading state
const style = document.createElement('style');
style.textContent = `
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    .phishing-indicator:hover {
        transform: scale(1.5);
        transition: transform 0.2s;
    }
`;
document.head.appendChild(style);

// Initial scan when page loads
setTimeout(scanLinks, 1000);

// Add visual indicator for phishing sites if needed
function addWarningBanner(message) {
    const banner = document.createElement('div');
    banner.style.cssText = `
        position: fixed;
        top: 0;
        left: 0;
        right: 0;
        background: #ef4444;
        color: white;
        padding: 10px;
        text-align: center;
        font-weight: bold;
        z-index: 999999;
    `;
    banner.textContent = message;
    document.body.insertBefore(banner, document.body.firstChild);
}
