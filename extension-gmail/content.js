// Content script for Gmail extension
// Automatically scans links in emails and injects safety badges

console.log('🛡️ Gmail Extension loaded');

const scannedUrls = new Set();
const MAX_RETRIES = 2;

// Gmail selectors
const EMAIL_BODY_SELECTORS = [
  '[role="main"] .ii.gt',
  '[data-message-id] .a3s',
  '.adn',
  'div[role="article"]'
];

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

let observer = null;
let scanTimeout = null;
let isScanning = false; // Flag to prevent recursive scanning

function initObserver() {
  // Disconnect existing observer
  if (observer) {
    observer.disconnect();
  }

  // Try to find email body
  let emailBody = findEmailBody();
  
  if (!emailBody) {
    // If not found, scan entire document
    emailBody = document.body;
  }

  // Create observer with debouncing
  observer = new MutationObserver((mutations) => {
    // Skip if mutations are from our own badge insertions
    const hasOurChanges = mutations.some(mutation => {
      return Array.from(mutation.addedNodes).some(node => {
        return node.nodeType === 1 && (
          node.classList?.contains('phishing-badge') ||
          node.querySelector?.('.phishing-badge')
        );
      });
    });
    
    if (hasOurChanges) return; // Ignore our own changes
    
    // Clear existing timeout
    if (scanTimeout) {
      clearTimeout(scanTimeout);
    }
    // Debounce scan by 500ms
    scanTimeout = setTimeout(() => {
      if (!isScanning) {
        isScanning = true;
        scanLinksInContainer(emailBody);
        setTimeout(() => { isScanning = false; }, 100);
      }
    }, 500);
  });

  // Observe with limited scope
  observer.observe(emailBody, {
    childList: true,
    subtree: true
  });

  // Initial scan after a delay
  setTimeout(() => {
    if (!isScanning) {
      isScanning = true;
      scanLinksInContainer(emailBody);
      setTimeout(() => { isScanning = false; }, 100);
    }
  }, 1000);
}

function findEmailBody() {
  for (const selector of EMAIL_BODY_SELECTORS) {
    const element = document.querySelector(selector);
    if (element) return element;
  }
  return null;
}

function scanLinksInContainer(container) {
  if (!container) return;

  const links = container.querySelectorAll('a[href]');
  
  links.forEach((link) => {
    const href = link.getAttribute('href');
    
    if (link.querySelector('.phishing-badge')) return;
    if (!href || shouldSkipLink(href, link)) return;

    addBadge(link, 'scanning');
    scanLink(link, href);
  });
}

function shouldSkipLink(href, link) {
  if (href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) return true;
  for (const pattern of GMAIL_EXCLUDE_PATTERNS) {
    if (href.includes(pattern)) return true;
  }
  if (link.closest('.aoD, .ajl, .ajr, .ajA, .ajB, .ajC')) return true;
  return false;
}

function addBadge(link, status, data = null) {
  const existingBadge = link.querySelector('.phishing-badge');
  if (existingBadge) existingBadge.remove();

  const badge = document.createElement('span');
  badge.className = 'phishing-badge';
  badge.setAttribute('data-status', status);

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
      link.style.textDecoration = 'line-through';
      link.style.opacity = '0.6';
      break;
    case 'failed':
      badge.innerHTML = '?';
      badge.title = 'Scan failed';
      break;
  }

  if (data && data.ai_explanation) {
    badge.setAttribute('data-tooltip', data.ai_explanation);
    badge.setAttribute('data-confidence', data.confidence);
    badge.setAttribute('data-risk', data.risk_level);
  }

  link.parentNode.insertBefore(badge, link.nextSibling);
}

async function scanLink(link, url) {
  try {
    const response = await chrome.runtime.sendMessage({ action: 'scanUrl', url });
    
    if (response.success) {
      scannedUrls.add(url);
      updateBadge(link, response.data);
    } else {
      addBadge(link, 'failed');
    }
  } catch (error) {
    addBadge(link, 'failed');
  }
}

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

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initObserver);
} else {
  initObserver();
}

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
