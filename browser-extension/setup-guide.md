# Browser Extension Setup Guide

## Quick Start

### Prerequisites
- Chrome browser (Manifest V3 supported)
- Backend API running on `http://localhost:8000`
- Python 3.13+ for backend

### Step 1: Generate Icons

The extension requires PNG icons at three sizes. Use one of these methods:

#### Option A: Using ImageMagick (Recommended)
```bash
# Install ImageMagick
# Windows: choco install imagemagick
# Mac: brew install imagemagick
# Linux: sudo apt-get install imagemagick

# Navigate to icons directory
cd browser-extension/icons

# Convert SVG to PNG
convert icon.svg -resize 16x16 icon16.png
convert icon.svg -resize 48x48 icon48.png
convert icon.svg -resize 128x128 icon128.png
```

#### Option B: Online Converter
1. Go to https://cloudconvert.com/svg-to-png
2. Upload `icons/icon.svg`
3. Convert to 16x16, 48x48, and 128x128 PNG files
4. Download and save to `icons/` directory

#### Option C: Using Figma/Photoshop
1. Open `icons/icon.svg` in Figma or Photoshop
2. Export as PNG at 16x16, 48x48, and 128x128
3. Save to `icons/` directory

### Step 2: Load Extension in Chrome

1. Open Chrome and navigate to `chrome://extensions/`
2. Enable "Developer mode" (toggle in top right corner)
3. Click "Load unpacked"
4. Navigate to and select the `browser-extension` directory
5. Extension should appear in your extensions list

### Step 3: Start Backend API

```bash
# Navigate to backend directory
cd backend

# Install dependencies (if not already done)
pip install -r requirements.txt

# Start the API server
python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

The API should now be running at `http://localhost:8000`

### Step 4: Test the Extension

1. Open a new tab
2. Navigate to a test URL:
   - Safe: `https://www.google.com`
   - Phishing: `http://secure-login-paypal.com/verify`
3. Click the extension icon in your browser toolbar
4. Click "Analyze URL"
5. View the analysis results

## Verification

### Check Extension is Loaded
- Go to `chrome://extensions/`
- Verify "AI Security Intelligence" appears in the list
- Check that it shows "Enabled" status

### Check API Connection
- Open browser console (F12)
- Click extension icon
- Click "Analyze URL"
- Check for network errors in console
- Should see successful API response

### Check Content Script
- Navigate to any website
- Right-click and select "Inspect"
- Go to Console tab
- Look for "URL analysis complete" message
- Should see risk indicator appear on page

## Troubleshooting

### Extension won't load
**Error**: "Manifest is not valid JSON"
- **Solution**: Check manifest.json syntax using a JSON validator

**Error**: "Icon files not found"
- **Solution**: Ensure PNG icons exist in icons/ directory

**Error**: "Service worker registration failed"
- **Solution**: Check background.js for syntax errors

### API connection failed
**Error**: "Failed to fetch"
- **Solution**: Ensure backend API is running on localhost:8000
- **Solution**: Check CORS configuration in backend

**Error**: "401 Unauthorized"
- **Solution**: Configure API key in extension settings
- **Solution**: Verify API key is correct

### No analysis results
**Error**: "No data available"
- **Solution**: Check API is returning valid JSON
- **Solution**: Verify URL format (http/https required)

**Error**: "Content script not injected"
- **Solution**: Refresh the page after loading extension
- **Solution**: Check content script permissions in manifest.json

## Development Workflow

### Making Changes

1. **Edit files** in browser-extension directory
2. **Reload extension** in chrome://extensions/
   - Click refresh icon on extension card
3. **Test changes** by reloading affected pages
4. **Debug** using browser console

### Debugging

**Popup Script**:
- Right-click extension icon
- Select "Inspect popup"
- View console logs

**Content Script**:
- Right-click on page
- Select "Inspect"
- View console logs

**Background Worker**:
- Go to chrome://extensions/
- Click "Service worker" link
- View console logs

### Testing Different Scenarios

**Safe URL**:
```
https://www.google.com
https://github.com
https://stackoverflow.com
```

**Phishing URL**:
```
http://secure-login-paypal.com/verify
http://apple-id-verify.com/login
http://microsoft-account-security.net/signin
```

**Typosquatting**:
```
http://goggle.com
http://faceb00k.com
http://amazon-security.com
```

## Production Deployment

### Packaging for Distribution

1. **Create ZIP file**:
   ```bash
   cd browser-extension
   zip -r ../security-intelligence-extension.zip .
   ```

2. **Upload to Chrome Web Store**:
   - Go to Chrome Web Store Developer Dashboard
   - Create new extension
   - Upload ZIP file
   - Fill in store listing details
   - Submit for review

### Configuration Changes

**Update API URL**:
- Edit `background.js`
- Change `API_BASE_URL` from localhost to production URL

**Update Permissions**:
- Edit `manifest.json`
- Add required host permissions for production domains

**Update Icon**:
- Replace `icons/icon.svg` with new design
- Regenerate PNG icons

## Security Considerations

### API Key Storage
- API keys stored in Chrome local storage
- Encrypted at rest (Chrome handles encryption)
- Never transmitted in plain text (use HTTPS in production)

### Content Security Policy
- Extension follows Chrome CSP guidelines
- No inline scripts in HTML
- No eval() usage
- Secure communication with API

### Privacy
- No data sent to third parties
- All analysis performed by your backend
- No tracking or analytics
- User can clear extension data anytime

## Performance Optimization

### Reduce API Calls
- Results cached per tab
- Automatic analysis only on URL changes
- Manual refresh available via popup

### Minimize Storage
- Only store current tab analysis
- Clear old data when tabs close
- No persistent history by default

### Optimize Network
- Single API call per URL
- Results cached in background worker
- Minimal payload size

## Advanced Features

### Custom API Configuration

To use a different API endpoint:

1. Edit `background.js`:
```javascript
const API_BASE_URL = 'https://your-api-domain.com';
```

2. Reload extension in chrome://extensions/

### Batch Analysis

To analyze multiple URLs programmatically:

```javascript
// In background.js
async function analyzeBatch(urls) {
  const results = [];
  for (const url of urls) {
    const result = await analyzeUrl(url);
    results.push(result);
  }
  return results;
}
```

### Custom Risk Thresholds

To customize risk level thresholds:

1. Edit `content.js`:
```javascript
const riskThresholds = {
  safe: 0.3,
  low_risk: 0.5,
  suspicious: 0.7,
  high_risk: 0.9
};
```

2. Reload extension

## Support

For issues:
1. Check this setup guide
2. Review browser console logs
3. Verify backend API status
4. Check main project README
5. Open GitHub issue

## Next Steps

After successful setup:
1. Test with various URL types
2. Configure API key for authenticated access
3. Customize risk thresholds if needed
4. Review threat intelligence citations
5. Integrate with your security workflow
