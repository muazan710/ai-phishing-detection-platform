// Background service worker for Gmail extension
// Handles API calls to backend to avoid Gmail's CSP restrictions

// Cache for scan results with 10-minute TTL
const scanCache = new Map();
const CACHE_TTL = 10 * 60 * 1000; // 10 minutes

// Rate limiting: max 5 concurrent requests, 100ms delay between batches
const MAX_CONCURRENT = 5;
const BATCH_DELAY = 100;
let activeRequests = 0;
let requestQueue = [];

// Get API configuration from storage
async function getApiConfig() {
  const result = await chrome.storage.local.get(['apiUrl', 'apiKey']);
  return {
    apiUrl: result.apiUrl || 'http://localhost:8000',
    apiKey: result.apiKey || null
  };
}

// Normalize URL for caching (remove fragments, lowercase)
function normalizeUrl(url) {
  try {
    const urlObj = new URL(url);
    urlObj.hash = '';
    return urlObj.toString().toLowerCase();
  } catch (e) {
    return url.toLowerCase();
  }
}

// Get cached result if available and not expired
function getCachedResult(url) {
  const normalized = normalizeUrl(url);
  const cached = scanCache.get(normalized);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL) {
    return cached.result;
  }
  return null;
}

// Cache a scan result
function cacheResult(url, result) {
  const normalized = normalizeUrl(url);
  scanCache.set(normalized, {
    result: result,
    timestamp: Date.now()
  });
}

// Process queued requests with rate limiting
function processQueue() {
  if (activeRequests >= MAX_CONCURRENT || requestQueue.length === 0) {
    return;
  }

  const { url, resolve, reject } = requestQueue.shift();
  activeRequests++;

  scanUrlInternal(url)
    .then(resolve)
    .catch(reject)
    .finally(() => {
      activeRequests--;
      setTimeout(processQueue, BATCH_DELAY);
    });
}

// Internal scan function
async function scanUrlInternal(url) {
  const config = await getApiConfig();
  
  const headers = {
    'Content-Type': 'application/json'
  };
  
  if (config.apiKey) {
    headers['X-API-Key'] = config.apiKey;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 5000); // 5 second timeout

  try {
    const response = await fetch(`${config.apiUrl}/predict/`, {
      method: 'POST',
      headers: headers,
      body: JSON.stringify({ url: url, model: 'ensemble' }),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const data = await response.json();
    cacheResult(url, data);
    return data;
  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}

// Main scan function with caching and rate limiting
async function scanUrl(url) {
  // Check cache first
  const cached = getCachedResult(url);
  if (cached) {
    return cached;
  }

  // Queue the request
  return new Promise((resolve, reject) => {
    requestQueue.push({ url, resolve, reject });
    processQueue();
  });
}

// Listen for messages from content script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'scanUrl') {
    scanUrl(request.url)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true; // Keep message channel open for async response
  }
  
  if (request.action === 'getApiConfig') {
    getApiConfig().then(config => sendResponse(config));
    return true;
  }
});

// Clean up expired cache entries periodically
setInterval(() => {
  const now = Date.now();
  for (const [key, value] of scanCache.entries()) {
    if (now - value.timestamp >= CACHE_TTL) {
      scanCache.delete(key);
    }
  }
}, 60 * 1000); // Clean every minute
