# AI Security Intelligence - Browser Extension

A Manifest V3 Chrome extension that provides real-time phishing detection with AI-powered analysis and RAG-grounded threat intelligence.

## Features

- **Real-time URL Analysis**: Automatically analyzes URLs as you browse
- **AI-Powered Detection**: Uses machine learning models for accurate phishing detection
- **RAG-Grounded Explanations**: Provides threat intelligence citations from OpenPhish, MITRE ATT&CK, and incident writeups
- **Visual Risk Indicators**: Color-coded badges showing risk levels (Safe, Low Risk, Suspicious, High Risk)
- **Security Warnings**: Prominent alerts for high-risk URLs
- **API Authentication**: Optional API key support for authenticated access
- **Feature Importance**: SHAP values showing which URL features contributed to the decision

## Installation

### Development Installation

1. **Clone the repository** and navigate to the browser-extension directory:
   ```bash
   cd browser-extension
   ```

2. **Generate PNG icons** from the SVG source:
   ```bash
   # Using ImageMagick
   convert icons/icon.svg -resize 16x16 icons/icon16.png
   convert icons/icon.svg -resize 48x48 icons/icon48.png
   convert icons/icon.svg -resize 128x128 icons/icon128.png
   ```

   Or use an online SVG to PNG converter tool.

3. **Load the extension in Chrome**:
   - Open Chrome and navigate to `chrome://extensions/`
   - Enable "Developer mode" (toggle in the top right)
   - Click "Load unpacked"
   - Select the `browser-extension` directory

4. **Start the backend API**:
   ```bash
   cd backend
   python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
   ```

5. **Configure API key** (optional):
   - Click the extension icon
   - Enter your API key in the settings
   - Click "Save API Key"

## Usage

### Automatic Analysis

The extension automatically analyzes URLs as you browse:
- **Safe URLs**: Green indicator appears briefly
- **Suspicious URLs**: Orange/yellow indicator stays visible
- **High-Risk URLs**: Red warning banner with prominent alert

### Manual Analysis

1. Click the extension icon in your browser toolbar
2. View the current URL analysis
3. Click "Analyze URL" to refresh the analysis
4. Review the detailed results including:
   - Risk level badge
   - Confidence score
   - AI explanation
   - Threat intelligence citations
   - Feature importance (SHAP values)

### API Configuration

For authenticated access to the API:
1. Obtain an API key from your backend administrator
2. Click the extension icon
3. Enter the API key in the settings field
4. Click "Save API Key"

The API key is stored locally in Chrome's storage and used for all subsequent requests.

## Architecture

### Components

- **manifest.json**: Extension configuration (Manifest V3)
- **background.js**: Service worker handling API calls and state management
- **content.js**: Content script monitoring URL changes and displaying indicators
- **popup.html**: Popup UI for detailed analysis results
- **popup.js**: Popup logic and API communication

### Data Flow

```
User navigates to URL
    ↓
content.js detects URL change
    ↓
background.js calls API
    ↓
API returns analysis with RAG citations
    ↓
content.js displays risk indicator
    ↓
User clicks extension icon
    ↓
popup.js displays detailed results
```

### API Integration

The extension communicates with the backend API:
- **Endpoint**: `http://localhost:8000/predict/`
- **Method**: POST
- **Headers**: 
  - `Content-Type: application/json`
  - `Authorization: Bearer <api_key>` (if configured)
- **Body**: `{ "url": "<current_url>" }`

### Response Format

```json
{
  "prediction": "phishing",
  "confidence": 0.89,
  "risk_level": "high_risk",
  "ai_explanation": "LangGraph Agent Decision: BLOCK...",
  "langgraph_analysis": {
    "enabled": true,
    "decision": "BLOCK",
    "reasoning": "...",
    "tool_results": {
      "search_similar_phishing": ["url1.com", "url2.com"],
      "get_attack_techniques": ["T1566.002"],
      "search_incident_writeups": ["Incident A"]
    }
  },
  "shap_explanation": [
    {"feature": "entropy_url", "value": 0.234},
    {"feature": "domain_length", "value": 0.156}
  ]
}
```

## Security Features

### SSRF Prevention
- Validates URL schemes (http/https only)
- Blocks private IP addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
- Blocks loopback addresses (127.0.0.0/8)
- Blocks cloud metadata endpoints (169.254.169.254)
- Limits URL length to 2048 characters

### API Security
- Optional API key authentication
- API keys stored locally in Chrome storage
- No sensitive data transmitted without encryption
- CORS configuration on backend required

### Privacy
- No data sent to third-party services
- All analysis performed by your backend API
- API keys stored locally
- No tracking or analytics

## Development

### File Structure

```
browser-extension/
├── manifest.json          # Extension configuration
├── background.js          # Service worker
├── content.js            # Content script
├── popup.html            # Popup UI
├── popup.js              # Popup logic
├── icons/
│   ├── icon.svg          # Source icon
│   ├── icon16.png        # 16x16 icon
│   ├── icon48.png        # 48x48 icon
│   └── icon128.png       # 128x128 icon
└── README.md             # This file
```

### Testing

To test the extension:

1. **Load the extension** in developer mode
2. **Start the backend API** locally
3. **Navigate to test URLs**:
   - Safe: `https://www.google.com`
   - Phishing: `http://secure-login-paypal.com/verify`
   - Typosquatting: `http://apple-id-verify.com/login`

4. **Verify functionality**:
   - Automatic URL analysis
   - Risk indicator display
   - Popup results
   - Threat intelligence citations
   - API key authentication

### Debugging

**Extension Console**:
- Right-click the extension icon
- Select "Inspect popup"
- View console logs for popup.js

**Content Script Console**:
- Right-click on the page
- Select "Inspect"
- View console logs for content.js

**Background Service Worker**:
- Go to `chrome://extensions/`
- Find the extension
- Click "Service worker" to view logs

## Troubleshooting

### Extension not loading
- Ensure all files are in the correct directory
- Check that PNG icons exist (convert from SVG if needed)
- Verify manifest.json syntax
- Check Chrome console for errors

### API connection failed
- Ensure backend API is running on `http://localhost:8000`
- Check CORS configuration on backend
- Verify API key if authentication is required
- Check browser console for network errors

### No analysis results
- Verify API is responding correctly
- Check that URL is valid (http/https)
- Ensure content script is injected
- Check browser console for errors

### Icons not displaying
- Convert SVG to PNG at required sizes (16x16, 48x48, 128x128)
- Ensure icon files are in the `icons/` directory
- Verify icon paths in manifest.json

## Future Enhancements

- **Whitelist Management**: Allow users to whitelist trusted domains
- **Custom Thresholds**: User-configurable risk thresholds
- **History Tracking**: View analysis history for visited URLs
- **Export Reports**: Generate PDF reports for security teams
- **Team Integration**: Share analysis results with security teams
- **Real-time Alerts**: Push notifications for high-risk URLs
- **Multi-language Support**: Localization for international users

## License

This extension is part of the AI Security Intelligence Platform project.

## Support

For issues or questions:
1. Check the troubleshooting section
2. Review browser console logs
3. Verify backend API status
4. Check GitHub issues for the main project

## Credits

Built as part of the AI Security Intelligence Platform, integrating:
- Machine Learning phishing detection
- RAG-grounded threat intelligence
- LangGraph agent analysis
- Real-time security monitoring
