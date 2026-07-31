// Gmail Phishing Extension - Simple Content Script

const scannedUrls = new Set();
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
    // Skip if this link element was already processed
    if (link.hasAttribute('data-phishing-processed')) return;
    
    // Check for existing badge - if it's a result badge (not scanning), skip permanently
    const existingBadge = link.querySelector('.phishing-badge');
    if (existingBadge) {
      const status = existingBadge.getAttribute('data-status');
      // If it's a result badge (not scanning), mark as processed and skip
      if (status && status !== 'scanning') {
        link.setAttribute('data-phishing-processed', 'true');
        return;
      }
    }
    
    // Skip if link already has our badge as sibling with result status
    const siblingBadge = link.nextElementSibling;
    if (siblingBadge?.classList?.contains('phishing-badge')) {
      const status = siblingBadge.getAttribute('data-status');
      if (status && status !== 'scanning') {
        link.setAttribute('data-phishing-processed', 'true');
        return;
      }
    }
    
    const href = link.getAttribute('href');
    
    // Skip invalid links
    if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) {
      link.setAttribute('data-phishing-processed', 'true');
      return;
    }
    
    // Skip Gmail links
    for (const pattern of SKIP_PATTERNS) {
      if (href.includes(pattern)) {
        link.setAttribute('data-phishing-processed', 'true');
        return;
      }
    }
    
    // Mark this link as processed permanently
    link.setAttribute('data-phishing-processed', 'true');
    
    // Add badge and scan
    addBadge(link, 'scanning');
    scanLink(link, href);
  });
  
  // Release scan lock after a short delay
  setTimeout(() => { isScanning = false; }, 1000);
}

// Add badge to link
function addBadge(link, status, data = null) {
  const existingBadge = link.querySelector('.phishing-badge');
  if (existingBadge) {
    // Don't remove existing badges - this prevents re-triggering
    return;
  }

  const badge = document.createElement('span');
  badge.className = 'phishing-badge';
  badge.setAttribute('data-status', status);
  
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
      badge.innerHTML = '?';
      badge.title = 'Failed';
      break;
  }

  link.parentNode.insertBefore(badge, link.nextSibling);
}

// Scan single link
async function scanLink(link, url) {
  try {
    const response = await chrome.runtime.sendMessage({ action: 'scanUrl', url });
    
    if (response.success) {
      scannedUrls.add(url);
      const risk = response.data.risk_level;
      
      if (risk === 'safe') addBadge(link, 'safe');
      else if (risk === 'high_risk') addBadge(link, 'high_risk');
      else addBadge(link, 'suspicious');
    } else {
      addBadge(link, 'failed');
    }
  } catch (error) {
    addBadge(link, 'failed');
  }
}

// Initial scan
setTimeout(scanLinks, 2000);

// Watch for new emails
setInterval(scanLinks, 5000);
