// Gmail Phishing Extension - Simple Content Script

const scannedUrls = new Set();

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
  const links = document.querySelectorAll('a[href]');
  
  links.forEach(link => {
    const href = link.getAttribute('href');
    
    // Skip if already has badge
    if (link.querySelector('.phishing-badge')) return;
    
    // Skip invalid links
    if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) return;
    
    // Skip Gmail links
    for (const pattern of SKIP_PATTERNS) {
      if (href.includes(pattern)) return;
    }
    
    // Add badge and scan
    addBadge(link, 'scanning');
    scanLink(link, href);
  });
}

// Add badge to link
function addBadge(link, status, data = null) {
  const existingBadge = link.querySelector('.phishing-badge');
  if (existingBadge) existingBadge.remove();

  const badge = document.createElement('span');
  badge.className = 'phishing-badge';
  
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
  if (scannedUrls.has(url)) return;
  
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
