// Background service worker for Gmail extension
// Handles API calls to backend

const scanCache = new Map();
const CACHE_TTL = 10 * 60 * 1000;

async function getApiConfig() {
  const result = await chrome.storage.local.get(['apiUrl', 'apiKey']);
  return {
    apiUrl: result.apiUrl || 'http://localhost:8000',
    apiKey: result.apiKey || null
  };
}

function normalizeUrl(url) {
  try {
    const urlObj = new URL(url);
    urlObj.hash = '';
    return urlObj.toString().toLowerCase();
  } catch (e) {
    return url.toLowerCase();
  }
}

function getCachedResult(url) {
  const normalized = normalizeUrl(url);
  const cached = scanCache.get(normalized);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL) {
    return cached.result;
  }
  return null;
}

function cacheResult(url, result) {
  const normalized = normalizeUrl(url);
  scanCache.set(normalized, {
    result: result,
    timestamp: Date.now()
  });
}

async function scanUrl(url) {
  const cached = getCachedResult(url);
  if (cached) return cached;

  const config = await getApiConfig();
  const headers = { 'Content-Type': 'application/json' };
  if (config.apiKey) headers['X-API-Key'] = config.apiKey;

  // Add 60-second timeout as safety net for genuinely broken backend
  // Backend runs steps sequentially: feature extraction, SHAP, WHOIS (4s), DNS, VirusTotal, AI explanation
  // These can add up to 15-20s total, so 60s only fires in truly broken scenarios
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 60000);

  try {
    const response = await fetch(`${config.apiUrl}/predict/`, {
      method: 'POST',
      headers: headers,
      body: JSON.stringify({ url: url, model: 'ensemble' }),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    const data = await response.json();
    cacheResult(url, data);
    return data;
  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'scanUrl') {
    scanUrl(request.url)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true;
  }
  
  if (request.action === 'getApiConfig') {
    getApiConfig().then(config => sendResponse(config));
    return true;
  }
  
  if (request.action === 'getCachedResult') {
    const cached = getCachedResult(request.url);
    sendResponse({ data: cached });
    return true;
  }
});
