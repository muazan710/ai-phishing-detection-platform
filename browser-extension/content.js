/**
 * Content Script
 * Monitors URL changes and triggers analysis
 */

let currentUrl = window.location.href;
let analysisInProgress = false;

/**
 * Check if URL has changed
 */
function checkUrlChange() {
  const newUrl = window.location.href;
  
  if (newUrl !== currentUrl) {
    currentUrl = newUrl;
    analyzeCurrentUrl();
  }
}

/**
 * Analyze current URL
 */
function analyzeCurrentUrl() {
  if (analysisInProgress) {
    return;
  }
  
  analysisInProgress = true;
  
  // Send message to background script to analyze URL
  chrome.runtime.sendMessage({
    action: 'analyzeUrl',
    url: currentUrl
  }, (response) => {
    analysisInProgress = false;
    
    if (response && response.success) {
      console.log('URL analysis complete:', response.data);
      
      // Update page indicator based on risk level
      updatePageIndicator(response.data);
      
      // Send notification if high risk
      if (response.data.risk_level === 'high_risk') {
        showSecurityWarning(response.data);
      }
    } else {
      console.error('URL analysis failed:', response?.error);
    }
  });
}

/**
 * Update page indicator based on risk level
 */
function updatePageIndicator(analysisData) {
  // Remove existing indicator
  const existingIndicator = document.getElementById('security-indicator');
  if (existingIndicator) {
    existingIndicator.remove();
  }
  
  // Handle degraded mode
  if (analysisData.degraded) {
    const indicator = document.createElement('div');
    indicator.id = 'security-indicator';
    indicator.style.cssText = `
      position: fixed;
      top: 10px;
      right: 10px;
      padding: 8px 12px;
      border-radius: 4px;
      font-size: 12px;
      font-weight: bold;
      z-index: 999999;
      cursor: pointer;
      box-shadow: 0 2px 4px rgba(0,0,0,0.2);
      background: #9E9E9E;
      color: white;
    `;
    
    indicator.textContent = '⚠️ SERVICE UNAVAILABLE';
    indicator.addEventListener('click', () => {
      chrome.runtime.sendMessage({ action: 'openPopup' });
    });
    
    document.body.appendChild(indicator);
    return;
  }
  
  // Create prominent in-site indicator
  const indicator = document.createElement('div');
  indicator.id = 'security-indicator';
  indicator.style.cssText = `
    position: fixed;
    top: 10px;
    right: 10px;
    padding: 10px 16px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: bold;
    z-index: 999999;
    cursor: pointer;
    box-shadow: 0 4px 12px rgba(0,0,0,0.3);
    backdrop-filter: blur(10px);
    transition: all 0.3s ease;
  `;
  
  // Set color based on risk level
  const riskColors = {
    'safe': 'rgba(76, 175, 80, 0.95)',
    'low_risk': 'rgba(255, 193, 7, 0.95)',
    'suspicious': 'rgba(255, 152, 0, 0.95)',
    'high_risk': 'rgba(244, 67, 54, 0.95)',
    'unknown': 'rgba(158, 158, 158, 0.95)'
  };
  
  const riskLabels = {
    'safe': '🛡️ SAFE',
    'low_risk': '⚠️ LOW RISK',
    'suspicious': '⚠️ SUSPICIOUS',
    'high_risk': '🚨 HIGH RISK',
    'unknown': '❓ UNKNOWN'
  };
  
  indicator.style.background = riskColors[analysisData.risk_level] || '#9E9E9E';
  indicator.style.color = 'white';
  indicator.textContent = `${riskLabels[analysisData.risk_level]} (${(analysisData.confidence * 100).toFixed(0)}%)`;
  
  // Hover effect
  indicator.addEventListener('mouseenter', () => {
    indicator.style.transform = 'scale(1.05)';
    indicator.style.boxShadow = '0 6px 16px rgba(0,0,0,0.4)';
  });
  
  indicator.addEventListener('mouseleave', () => {
    indicator.style.transform = 'scale(1)';
    indicator.style.boxShadow = '0 4px 12px rgba(0,0,0,0.3)';
  });
  
  // Click to open popup
  indicator.addEventListener('click', () => {
    chrome.runtime.sendMessage({ action: 'openPopup' });
  });
  
  document.body.appendChild(indicator);
  
  // Auto-hide after 8 seconds if safe
  if (analysisData.risk_level === 'safe') {
    setTimeout(() => {
      if (indicator.parentNode) {
        indicator.style.opacity = '0';
        indicator.style.transform = 'scale(0.9)';
        setTimeout(() => {
          if (indicator.parentNode) {
            indicator.remove();
          }
        }, 300);
      }
    }, 8000);
  }
}

/**
 * Show security warning for high-risk URLs
 */
function showSecurityWarning(analysisData) {
  // Remove existing warning
  const existingWarning = document.getElementById('security-warning');
  if (existingWarning) {
    existingWarning.remove();
  }
  
  // Create warning banner
  const warning = document.createElement('div');
  warning.id = 'security-warning';
  warning.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    background: linear-gradient(135deg, #F44336, #D32F2F);
    color: white;
    padding: 16px;
    text-align: center;
    font-size: 14px;
    font-weight: bold;
    z-index: 9999999;
    box-shadow: 0 4px 6px rgba(0,0,0,0.3);
  `;
  
  warning.innerHTML = `
    <div style="display: flex; align-items: center; justify-content: center; gap: 12px;">
      <span style="font-size: 24px;">⚠️</span>
      <div>
        <div>SECURITY WARNING: This URL has been flagged as HIGH RISK</div>
        <div style="font-size: 12px; font-weight: normal; margin-top: 4px;">
          Confidence: ${(analysisData.confidence * 100).toFixed(1)}% | 
          Click extension icon for detailed analysis
        </div>
      </div>
      <button id="dismiss-warning" style="
        background: rgba(255,255,255,0.2);
        border: 1px solid rgba(255,255,255,0.4);
        color: white;
        padding: 6px 12px;
        border-radius: 4px;
        cursor: pointer;
        font-size: 12px;
      ">Dismiss</button>
    </div>
  `;
  
  document.body.insertBefore(warning, document.body.firstChild);
  
  // Dismiss button
  document.getElementById('dismiss-warning').addEventListener('click', () => {
    warning.remove();
  });
  
  // Auto-hide after 10 seconds
  setTimeout(() => {
    if (warning.parentNode) {
      warning.remove();
    }
  }, 10000);
}

/**
 * Monitor URL changes using MutationObserver
 */
const observer = new MutationObserver(() => {
  checkUrlChange();
});

// Start observing
observer.observe(document.body, {
  childList: true,
  subtree: true
});

// Also check on hash changes (SPA navigation)
window.addEventListener('hashchange', checkUrlChange);
window.addEventListener('popstate', checkUrlChange);

// Initial analysis
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', analyzeCurrentUrl);
} else {
  analyzeCurrentUrl();
}

// Periodic check (every 5 seconds) for dynamic content
setInterval(checkUrlChange, 5000);
