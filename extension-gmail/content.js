// Content script for Gmail extension
// Automatically scans links in emails and injects safety badges

console.log('🛡️ Gmail Phishing Extension: Content script loaded');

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

function initObserver() {
  console.log('🔍 Gmail Extension: Initializing observer');
  const emailBody = findEmailBody();
  if (!emailBody) {
    console.log('⚠️ Gmail Extension: Email body not found, retrying in 1s');
    setTimeout(initObserver, 1000);
    return;
  }

  console.log('✅ Gmail Extension: Email body found');

  if (observer) {
    observer.disconnect();
  }

  observer = new MutationObserver(() => {
    scanLinksInContainer(emailBody);
  });

  observer.observe(emailBody, {
    childList: true,
    subtree: true
  });

  console.log('👀 Gmail Extension: Observer started');
  scanLinksInContainer(emailBody);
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
  console.log('🔗 Gmail Extension: Found', links.length, 'links');
  
  links.forEach((link) => {
    const href = link.getAttribute('href');
    
    if (link.querySelector('.phishing-badge')) return;
    if (!href || shouldSkipLink(href, link)) return;

    console.log('🎯 Gmail Extension: Scanning:', href);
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
  console.log('📡 Gmail Extension: Scanning:', url);
  
  try {
    const response = await chrome.runtime.sendMessage({ action: 'scanUrl', url });
    console.log('📥 Gmail Extension: Response:', response);
    
    if (response.success) {
      scannedUrls.add(url);
      updateBadge(link, response.data);
    } else {
      console.error('❌ Gmail Extension: Failed:', response.error);
      addBadge(link, 'failed');
    }
  } catch (error) {
    console.error('❌ Gmail Extension: Error:', error);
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
