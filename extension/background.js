// Background service worker for browser extension
// Handles background tasks and message passing

const API_BASE_URL = 'http://localhost:8000';
const API_TIMEOUT = 5000;

chrome.runtime.onInstalled.addListener(() => {
    console.log('AI Phishing Detection extension installed');
});

// Listen for messages from content script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'scanUrl') {
        scanUrl(request.url)
            .then(result => sendResponse(result))
            .catch(error => sendResponse({ error: error.message }));
        return true; // Keep message channel open for async response
    }
});

async function scanUrl(url) {
    // Get API key from storage
    const apiKey = await new Promise((resolve) => {
        chrome.storage.local.get(['apiKey'], (result) => {
            resolve(result.apiKey || '');
        });
    });
    
    // Create AbortController for timeout
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), API_TIMEOUT);
    
    try {
        const headers = {
            'Content-Type': 'application/json',
        };
        
        // Add API key if available
        if (apiKey) {
            headers['X-API-Key'] = apiKey;
        }
        
        const response = await fetch(`${API_BASE_URL}/predict/`, {
            method: 'POST',
            headers: headers,
            body: JSON.stringify({ url: url, model: 'ensemble' }),
            signal: controller.signal
        });
        
        clearTimeout(timeoutId);
        
        if (!response.ok) {
            if (response.status === 429) {
                throw new Error('Rate limit exceeded');
            } else if (response.status === 503) {
                throw new Error('Service temporarily unavailable');
            } else {
                throw new Error('API request failed');
            }
        }
        
        const data = await response.json();
        return data;
        
    } catch (error) {
        clearTimeout(timeoutId);
        console.error('Scan error:', error);
        throw error;
    }
}
