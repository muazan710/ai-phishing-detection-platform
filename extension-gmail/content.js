// Gmail Phishing Extension - Simple Content Script

const scannedUrls = new Set();
const scanResults = new Map(); // Cache scan results: url -> { risk_level, ... }
const linkBadges = new Map(); // Track badge elements per link: linkElement -> badgeElement
let isScanning = false;

// Gmail link patterns to skip
const SKIP_PATTERNS = [
  'mail.google.com',
  'accounts.google.com',
  'google.com',
  'support.google.com',
  'unsubscribe',
  'preferences'
];

// Simple scan function
function scanLinks() {
  // Prevent concurrent scans
  if (isScanning) return;
  isScanning = true;
  
  const links = document.querySelectorAll('a[href]');
  
  links.forEach(link => {
    const href = link.getAttribute('href');
    
    // Skip if already marked as done (has final result)
    if (link.dataset.phishguardStatus === 'done') return;
    
    // Skip invalid links
    if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) return;
    
    // Skip Gmail links
    for (const pattern of SKIP_PATTERNS) {
      if (href.includes(pattern)) return;
    }
    
    // Check if this URL was already scanned and has cached result
    if (scanResults.has(href)) {
      const result = scanResults.get(href);
      const risk = result.risk_level;
      
      updateBadge(link, risk);
      link.dataset.phishguardStatus = 'done';
      return;
    }
    
    // Skip if this URL is currently being scanned
    if (scannedUrls.has(href)) return;
    
    // Mark this URL as being scanned
    scannedUrls.add(href);
    
    // Add or update badge to scanning state
    updateBadge(link, 'scanning');
    scanLink(link, href);
  });
  
  // Release scan lock after a short delay
  setTimeout(() => { isScanning = false; }, 1000);
}

// Update badge on link (creates new or updates existing in place)
function updateBadge(link, status, data = null) {
  let badge = linkBadges.get(link);
  
  // If no badge exists, create one
  if (!badge) {
    badge = document.createElement('span');
    badge.className = 'phishing-badge';
    link.parentNode.insertBefore(badge, link.nextSibling);
    linkBadges.set(link, badge);
  }
  
  // Update badge content and styling
  badge.className = 'phishing-badge';
  badge.setAttribute('data-status', status);
  badge.style.cursor = '';
  badge.style.color = '';
  badge.style.backgroundColor = '';
  
  // Remove any existing click handlers
  const newBadge = badge.cloneNode(false);
  badge.parentNode.replaceChild(newBadge, badge);
  badge = newBadge;
  linkBadges.set(link, badge);
  
  switch (status) {
    case 'scanning':
      badge.innerHTML = '<div class="spinner"></div>';
      badge.title = 'Scanning...';
      break;
    case 'safe':
      badge.innerHTML = '✅';
      badge.title = 'Safe';
      break;
    case 'suspicious':
    case 'low_risk':
      badge.innerHTML = '⚠️';
      badge.title = 'Suspicious';
      break;
    case 'high_risk':
      badge.innerHTML = '🚫';
      badge.title = 'Danger';
      link.style.textDecoration = 'line-through';
      link.style.opacity = '0.6';
      break;
    case 'failed':
    case 'timeout':
      badge.innerHTML = '❓';
      badge.title = 'Scan timed out - click to retry';
      badge.style.cursor = 'pointer';
      badge.style.color = '#999';
      badge.style.backgroundColor = '#f0f0f0';
      // Add click-to-retry functionality
      badge.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        // Remove the done marker to allow retry
        link.dataset.phishguardStatus = '';
        // Remove from scanned set to allow retry
        scannedUrls.delete(link.getAttribute('href'));
        // Remove from results cache to force fresh scan
        scanResults.delete(link.getAttribute('href'));
        // Re-scan this link
        updateBadge(link, 'scanning');
        scanLink(link, link.getAttribute('href'));
      });
      break;
  }
}

// Scan single link
async function scanLink(link, url) {
  try {
    const response = await chrome.runtime.sendMessage({ action: 'scanUrl', url });
    
    if (response.success) {
      // Cache the result
      scanResults.set(url, response.data);
      
      const risk = response.data.risk_level;
      
      updateBadge(link, risk);
      link.dataset.phishguardStatus = 'done';
    } else {
      // Check if error is due to timeout
      if (response.error && response.error.includes('aborted')) {
        updateBadge(link, 'timeout');
        link.dataset.phishguardStatus = 'done';
      } else {
        updateBadge(link, 'failed');
        link.dataset.phishguardStatus = 'done';
      }
    }
  } catch (error) {
    // Check if error is due to timeout
    if (error.message && error.message.includes('aborted')) {
      updateBadge(link, 'timeout');
      link.dataset.phishguardStatus = 'done';
    } else {
      updateBadge(link, 'failed');
      link.dataset.phishguardStatus = 'done';
    }
  } finally {
    // Remove from scanning set - this ensures even timed-out requests free up their slot
    scannedUrls.delete(url);
  }
}

// Initial scan
setTimeout(scanLinks, 2000);

// Watch for new emails
setInterval(scanLinks, 5000);
