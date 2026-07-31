# Digital Softs - Gmail Phishing Protection Extension

## Overview

This Chrome extension automatically scans all links in Gmail emails for phishing threats using your AI-powered phishing detection API. It provides real-time safety indicators next to each link without requiring any user interaction.

## Architecture

### Request Flow

```
Gmail Email (Content Script) 
    ↓ (detects new links via MutationObserver)
Content Script 
    ↓ (chrome.runtime.sendMessage with URL)
Background Service Worker 
    ↓ (fetch to /predict/ endpoint)
Backend API (FastAPI)
    ↓ (returns prediction, confidence, risk_level, ai_explanation)
Background Service Worker 
    ↓ (caches result with 10-min TTL)
Content Script 
    ↓ (injects badge with status)
Gmail Email (shows colored badge next to link)
```

### Why This Architecture?

**Background Service Worker Relay Pattern:**

1. **CSP Compliance**: Gmail has strict Content Security Policy (CSP) that blocks direct `fetch()` calls from content scripts to external APIs. The background service worker bypasses this restriction.

2. **CORS Handling**: Extension requests from background workers don't inherit the page's origin, avoiding Gmail's CORS restrictions.

3. **Rate Limiting**: Centralized request queue in the background worker allows for efficient throttling (max 5 concurrent requests, 100ms delay between batches).

4. **Caching**: Background worker maintains an in-memory cache with 10-minute TTL, preventing duplicate API calls for the same URL.

5. **Privacy**: Only URLs (href attributes) are sent to the backend - no email content, sender info, or subject lines.

## Extension Structure

```
extension-gmail/
├── manifest.json       # Extension configuration (Manifest V3)
├── background.js       # Service worker for API calls, caching, rate limiting
├── content.js          # Gmail content script with MutationObserver
├── styles.css          # Badge styling and tooltip CSS
├── popup.html          # Extension popup UI
├── popup.js            # Popup logic
├── options.html        # Settings page for API URL and key
├── options.js          # Options page logic
└── icon.svg            # Extension icon
```

## Key Features

### 1. Automatic Link Detection
- Uses `MutationObserver` to detect dynamically loaded links in Gmail's SPA
- Resilient selectors based on Gmail's role/aria attributes (not brittle class names)
- Monitors email navigation (pushState, replaceState, popstate)

### 2. Badge States
- **⋯ (Gray)**: Scanning in progress
- **✅ (Green)**: Safe URL
- **⚠️ (Yellow)**: Suspicious URL
- **🚫 (Red)**: Phishing URL (link struck through)
- **? (Gray)**: Scan failed (graceful degradation)

### 3. Rate Limiting & Caching
- Max 5 concurrent API requests
- 100ms delay between batches
- 10-minute cache TTL for scanned URLs
- Retry logic (max 2 retries on failure)

### 4. Privacy-First Design
- Only sends URLs to backend (no email content)
- Configurable backend URL and API key
- Guest mode available (no API key required)

## Installation

1. Open Chrome and navigate to `chrome://extensions/`
2. Enable "Developer mode" (top right toggle)
3. Click "Load unpacked"
4. Select the `extension-gmail` folder
5. Click the extension icon → "Configure Settings"
6. Enter your backend API URL (default: `http://localhost:8000`)
7. Optionally enter your API key for authenticated scanning

## Gmail DOM Selectors Used

The extension uses resilient selectors to find email content:

```javascript
const EMAIL_BODY_SELECTORS = [
  '[role="main"] .ii.gt',           // Primary email body container
  '[data-message-id] .a3s',         // Alternative selector
  '.adn',                           // Another Gmail class
  'div[role="article"]'             // Article role for content
];
```

**Note**: Gmail's class names are obfuscated and may change. The extension uses multiple fallback selectors and role-based attributes for resilience.

## CORS Configuration

Your backend CORS is already configured to accept extension requests:

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins including extension
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS", "PUT", "DELETE"],
    allow_headers=["*"],
)
```

**No additional CORS changes needed** - the current configuration allows extension requests from any origin.

## API Request/Response Schema

### Request
```json
{
  "url": "https://example.com",
  "model": "ensemble"
}
```

### Response
```json
{
  "url": "https://example.com/",
  "prediction": "0",
  "confidence": 0.85,
  "risk_level": "safe",
  "risk_override_reason": null,
  "shap_explanation": [...],
  "domain_intelligence": {...},
  "virus_total": {...},
  "ai_explanation": "✅ SAFE — no significant risk signals detected."
}
```

## Troubleshooting

### Badges not appearing
1. Check that the backend server is running
2. Verify API URL in extension settings
3. Check browser console for errors (F12)
4. Ensure extension is enabled for `mail.google.com`

### All badges showing "?"
1. Backend may be unreachable
2. Check API URL configuration
3. Verify network connectivity to backend
4. Check backend logs for errors

### Links not being scanned
1. Gmail DOM structure may have changed
2. Check console for selector errors
3. Try refreshing the Gmail page
4. Extension may need update for new Gmail layout

## Development

### Testing Locally
1. Start your backend: `cd backend && uvicorn main:app --host 0.0.0.0 --port 8000`
2. Load extension in Chrome
3. Open Gmail
4. Open an email with links
5. Badges should appear automatically

### Debugging
- **Content Script**: Open Gmail → F12 → Console tab
- **Background Worker**: `chrome://extensions/` → Service worker link → Inspect
- **Storage**: `chrome://extensions/` → Extension details → Storage

## Security Considerations

1. **API Key Storage**: Stored in `chrome.storage.local` (encrypted by Chrome)
2. **HTTPS**: Production backend should use HTTPS
3. **Input Validation**: Backend validates all URLs before processing
4. **Rate Limiting**: Both client-side and server-side rate limiting
5. **No Data Leakage**: Only URLs are transmitted, never email content

## License

Part of Digital Softs AI Security Platform
