/**
 * Background Service Worker
 * Handles API calls to the phishing detection service
 */

const API_BASE_URL = 'http://localhost:8000';
const API_KEY_STORAGE_KEY = 'api_key';
const LATENCY_BUDGET_MS = 2000; // 2 second latency budget for user experience
const RETRY_ATTEMPTS = 2;
const RETRY_DELAY_MS = 500;

// Store analysis results for current tab
const analysisResults = new Map();

/**
 * Get API key from storage
 */
async function getApiKey() {
  const result = await chrome.storage.local.get(API_KEY_STORAGE_KEY);
  return result[API_KEY_STORAGE_KEY] || '';
}

/**
 * Set API key in storage
 */
async function setApiKey(apiKey) {
  await chrome.storage.local.set({ [API_KEY_STORAGE_KEY]: apiKey });
}

/**
 * Analyze URL using the API with latency budget and retry logic
 */
async function analyzeUrl(url) {
  const apiKey = await getApiKey();
  const startTime = Date.now();
  
  const headers = {
    'Content-Type': 'application/json'
  };
  
  if (apiKey) {
    headers['Authorization'] = `Bearer ${apiKey}`;
  }
  
  let lastError = null;
  
  // Retry logic with latency budget
  for (let attempt = 0; attempt <= RETRY_ATTEMPTS; attempt++) {
    try {
      // Check latency budget
      const elapsed = Date.now() - startTime;
      if (elapsed > LATENCY_BUDGET_MS) {
        throw new Error(`Latency budget exceeded: ${elapsed}ms > ${LATENCY_BUDGET_MS}ms`);
      }
      
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), LATENCY_BUDGET_MS - elapsed);
      
      const response = await fetch(`${API_BASE_URL}/predict/`, {
        method: 'POST',
        headers: headers,
        body: JSON.stringify({ url: url }),
        signal: controller.signal
      });
      
      clearTimeout(timeoutId);
      
      if (!response.ok) {
        throw new Error(`API request failed: ${response.status}`);
      }
      
      const data = await response.json();
      
      // Log latency
      const totalTime = Date.now() - startTime;
      console.log(`URL analysis completed in ${totalTime}ms`);
      
      return data;
      
    } catch (error) {
      lastError = error;
      console.warn(`Attempt ${attempt + 1} failed:`, error.message);
      
      // Don't retry on abort (latency budget exceeded)
      if (error.name === 'AbortError') {
        break;
      }
      
      // Wait before retry (except on last attempt)
      if (attempt < RETRY_ATTEMPTS) {
        await new Promise(resolve => setTimeout(resolve, RETRY_DELAY_MS));
      }
    }
  }
  
  // All attempts failed
  console.error('All analysis attempts failed:', lastError);
  throw lastError;
}

/**
 * Handle messages from content script and popup
 */
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'analyzeUrl') {
    analyzeUrl(request.url)
      .then(result => {
        // Store result for the tab
        if (sender.tab && sender.tab.id) {
          analysisResults.set(sender.tab.id, result);
        }
        sendResponse({ success: true, data: result });
      })
      .catch(error => {
        // Return graceful degradation response
        const degradedResponse = {
          prediction: 'unknown',
          confidence: 0.0,
          risk_level: 'unknown',
          ai_explanation: 'Analysis service unavailable. Please try again later.',
          error: error.message,
          degraded: true
        };
        
        // Store degraded result for the tab
        if (sender.tab && sender.tab.id) {
          analysisResults.set(sender.tab.id, degradedResponse);
        }
        
        sendResponse({ success: false, error: error.message, data: degradedResponse });
      });
    return true; // Keep message channel open for async response
  }
  
  if (request.action === 'getAnalysisResult') {
    const result = analysisResults.get(request.tabId) || null;
    sendResponse({ success: true, data: result });
    return true;
  }
  
  if (request.action === 'setApiKey') {
    setApiKey(request.apiKey)
      .then(() => sendResponse({ success: true }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true;
  }
  
  if (request.action === 'getApiKey') {
    getApiKey()
      .then(key => sendResponse({ success: true, apiKey: key }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true;
  }
  
  if (request.action === 'checkApiHealth') {
    checkApiHealth()
      .then(healthy => sendResponse({ success: true, healthy }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true;
  }
});

/**
 * Check API health
 */
async function checkApiHealth() {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000); // 5 second timeout
    
    const response = await fetch(`${API_BASE_URL}/health`, {
      method: 'GET',
      signal: controller.signal
    });
    
    clearTimeout(timeoutId);
    
    return response.ok;
  } catch (error) {
    console.error('API health check failed:', error);
    return false;
  }
}

/**
 * Clean up analysis results when tab is closed
 */
chrome.tabs.onRemoved.addListener((tabId) => {
  analysisResults.delete(tabId);
});

/**
 * Initialize extension
 */
chrome.runtime.onInstalled.addListener(() => {
  console.log('AI Security Intelligence Extension installed');
  
  // Check API health on installation
  checkApiHealth().then(healthy => {
    if (healthy) {
      console.log('API is healthy and reachable');
    } else {
      console.warn('API is not reachable - extension will operate in degraded mode');
    }
  });
});
