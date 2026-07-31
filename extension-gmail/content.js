// Content script for Gmail extension
// Automatically scans links in emails and injects safety badges

// Track scanned URLs to avoid duplicates
const scannedUrls = new Set();
const failedUrls = new Map(); // Track failed URLs with retry count
const MAX_RETRIES = 2;

// Gmail selectors (using resilient role/aria attributes where possible)
const EMAIL_BODY_SELECTORS = [
  '[role="main"] .ii.gt', // Email body container
  '[data-message-id] .a3s', // Alternative email body selector
  '.adn', // Another Gmail email body class
  'div[role="article"]' // Article role for email content
];

// Exclude Gmail's own links
const GMAIL_EXCLUDE_PATTERNS = [
  'mail.google.com',
  'accounts.google.com',
  'google.com',
  'support.google.com',
  'unsubscribe',
  'preferences',
  'click.',
  'open.'
];

// Initialize MutationObserver for dynamic content
let observer = null;

function initObserver() {
  // Find email body container
  const emailBody = findEmailBody();
  if (!emailBody) {
    // If not found, try again after delay
    setTimeout(initObserver, 1000);
    return;
  }

  // Disconnect existing observer if any
  if (observer) {
    observer.disconnect();
  }

  // Create new observer
  observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      if (mutation.addedNodes.length > 0) {
        // Scan for new links in added nodes
        scanLinksInContainer(emailBody);
      }
    });
  });

  // Start observing
  observer.observe(emailBody, {
    childList: true,
    subtree: true
  });

  // Initial scan
  scanLinksInContainer(emailBody);
}

// Find the email body container
function findEmailBody() {
  for (const selector of EMAIL_BODY_SELECTORS) {
    const element = document.querySelector(selector);
    if (element) {
      return element;
    }
  }
  return null;
}

// Scan all links in a container
function scanLinksInContainer(container) {
  if (!container) return;

  const links = container.querySelectorAll('a[href]');
  
  links.forEach((link) => {
    const href = link.getAttribute('href');
    
    // Skip if already has badge
    if (link.querySelector('.phishing-badge')) {
      return;
    }

    // Skip if not a valid link
    if (!href || shouldSkipLink(href, link)) {
      return;
    }

    // Add scanning badge
    addBadge(link, 'scanning');
    
    // Scan the URL
    scanLink(link, href);
  });
}

// Check if a link should be skipped
function shouldSkipLink(href, link) {
  // Skip internal links
  if (href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) {
    return true;
  }

  // Skip Gmail's own links
  for (const pattern of GMAIL_EXCLUDE_PATTERNS) {
    if (href.includes(pattern)) {
      return true;
    }
  }

  // Skip links that are part of Gmail UI (check parent classes)
  const parent = link.closest('.aoD, .ajl, .ajr, .ajA, .ajB, .ajC');
  if (parent) {
    return true;
  }

  return false;
}

// Add badge to a link
function addBadge(link, status, data = null) {
  // Remove existing badge if any
  const existingBadge = link.querySelector('.phishing-badge');
  if (existingBadge) {
    existingBadge.remove();
  }

  const badge = document.createElement('span');
  badge.className = 'phishing-badge';
  badge.setAttribute('data-status', status);

  // Set badge content based on status
  switch (status) {
    case 'scanning':
      badge.innerHTML = '⋯';
      badge.title = 'Scanning...';
      break;
    case 'safe':
      badge.innerHTML = '✅';
      badge.title = 'Safe URL';
      break;
    case 'suspicious':
    case 'low_risk':
      badge.innerHTML = '⚠️';
      badge.title = 'Suspicious URL';
      break;
    case 'high_risk':
      badge.innerHTML = '🚫';
      badge.title = 'Phishing URL';
      // Add warning wrapper for high-risk links
      link.style.textDecoration = 'line-through';
      link.style.opacity = '0.6';
      break;
    case 'failed':
      badge.innerHTML = '?';
      badge.title = 'Scan failed';
      break;
  }

  // Add tooltip with details if data is available
  if (data && data.ai_explanation) {
    badge.setAttribute('data-tooltip', data.ai_explanation);
    badge.setAttribute('data-confidence', data.confidence);
    badge.setAttribute('data-risk', data.risk_level);
  }

  // Insert badge after the link
  link.parentNode.insertBefore(badge, link.nextSibling);
}

// Scan a single link
async function scanLink(link, url) {
  // Check if already scanned
  if (scannedUrls.has(url)) {
    // Get cached result from background
    const response = await chrome.runtime.sendMessage({ action: 'getCachedResult', url });
    if (response && response.data) {
      updateBadge(link, response.data);
    }
    return;
  }

  try {
    const response = await chrome.runtime.sendMessage({ action: 'scanUrl', url });
    
    if (response.success) {
      const data = response.data;
      scannedUrls.add(url);
      updateBadge(link, data);
    } else {
      handleScanFailure(link, url, response.error);
    }
  } catch (error) {
    handleScanFailure(link, url, error.message);
  }
}

// Update badge with scan results
function updateBadge(link, data) {
  const riskLevel = data.risk_level;
  
  switch (riskLevel) {
    case 'safe':
      addBadge(link, 'safe', data);
      break;
    case 'suspicious':
    case 'low_risk':
      addBadge(link, 'suspicious', data);
      break;
    case 'high_risk':
      addBadge(link, 'high_risk', data);
      break;
    default:
      addBadge(link, 'failed', data);
  }
}

// Handle scan failure with retry logic
function handleScanFailure(link, url, error) {
  const retryCount = failedUrls.get(url) || 0;
  
  if (retryCount < MAX_RETRIES) {
    failedUrls.set(url, retryCount + 1);
    // Retry after delay
    setTimeout(() => scanLink(link, url), 2000 * (retryCount + 1));
  } else {
    // Max retries reached, show failed badge
    addBadge(link, 'failed');
    failedUrls.delete(url);
  }
}

// Initialize when DOM is ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initObserver);
} else {
  initObserver();
}

// Also initialize on Gmail navigation (SPA)
const originalPushState = history.pushState;
const originalReplaceState = history.replaceState;

history.pushState = function(...args) {
  originalPushState.apply(history, args);
  setTimeout(initObserver, 500);
};

history.replaceState = function(...args) {
  originalReplaceState.apply(history, args);
  setTimeout(initObserver, 500);
};

window.addEventListener('popstate', () => {
  setTimeout(initObserver, 500);
});
