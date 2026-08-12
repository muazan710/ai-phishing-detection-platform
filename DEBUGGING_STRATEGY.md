# Debugging Strategy - Dashboard & Extension Issues

## Problem Analysis

### Issue 1: Dashboard (CRITICAL)
**Symptoms**: Results not showing, just loading/error
**Severity**: Critical - backend likely down
**Priority**: Fix first

### Issue 2: Extension (MEDIUM)
**Symptoms**: Badge shows but wrong color/result
**Severity**: Medium - connectivity fine, logic issue
**Priority**: Fix after dashboard

---

## Dashboard Debugging Strategy

### Step 1: Verify Backend Status
**Command**: Check if backend is running
```bash
# Check if backend process is running
# Windows: Check Task Manager or use:
netstat -ano | findstr :8000

# Or test HTTP endpoint
curl http://localhost:8000/health
```

**Expected**: Backend should respond with health status
**If failing**: Backend is not running - need to start it

### Step 2: Start Backend (if not running)
```bash
cd backend
python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

**Common Issues**:
- Missing dependencies: `pip install -r requirements.txt`
- Port already in use: Change port or kill existing process
- Model files missing: Check model/ directory exists

### Step 3: Test API Endpoint
```bash
# Test health endpoint
curl http://localhost:8000/health

# Test predict endpoint
curl -X POST http://localhost:8000/predict/ -H "Content-Type: application/json" -d '{"url":"https://google.com"}'
```

**Expected**: JSON response with prediction data
**If failing**: Check backend logs for errors

### Step 4: Check Dashboard API Configuration
**File**: `frontend/dashboard.html`
**Line**: 709 - `const API_BASE = 'http://localhost:8000';`

**Verification**:
- API_BASE matches backend URL
- No CORS errors in browser console
- Network tab shows successful requests

### Step 5: Browser Console Debugging
**Open**: F12 → Console tab
**Look for**:
- Network errors (failed requests)
- CORS errors
- JavaScript errors
- API response data

**Common Console Errors**:
- `Failed to fetch` - Backend down or CORS issue
- `404 Not Found` - Wrong endpoint
- `500 Internal Server Error` - Backend error

### Step 6: Network Tab Analysis
**Open**: F12 → Network tab
**Check**:
- Request to `/predict/` shows
- Response status code (should be 200)
- Response payload contains data
- Request timing (not timing out)

---

## Extension Debugging Strategy

### Step 1: Verify Extension Loading
**Check**: `chrome://extensions/`
**Verify**:
- Extension is enabled
- No errors shown
- Permissions granted

### Step 2: Check Background Service Worker
**Open**: `chrome://extensions/` → Click "Service worker"
**Look for**:
- Console errors
- API call logs
- Latency budget messages

### Step 3: Test API Connection
**Background script logs should show**:
- `URL analysis completed in XXXms`
- API response data
- Any error messages

### Step 4: Check Content Script Injection
**Open**: F12 on any webpage → Console tab
**Look for**:
- `URL analysis complete` message
- Risk indicator in DOM
- No JavaScript errors

### Step 5: Verify Risk Level Mapping
**File**: `browser-extension/content.js`
**Lines**: 110-125 - Risk color/label mapping

**Current mapping**:
```javascript
const riskColors = {
    'safe': 'rgba(76, 175, 80, 0.95)',
    'low_risk': 'rgba(255, 193, 7, 0.95)',
    'suspicious': 'rgba(255, 152, 0, 0.95)',
    'high_risk': 'rgba(244, 67, 54, 0.95)',
    'unknown': 'rgba(158, 158, 158, 0.95)'
};
```

**Potential issues**:
- Backend returning different risk_level values
- Case sensitivity mismatch
- Missing risk levels

### Step 6: Check API Response Format
**Expected response structure**:
```json
{
  "prediction": "phishing",
  "confidence": 0.89,
  "risk_level": "high_risk",
  "ai_explanation": "...",
  "shap_explanation": [...]
}
```

**Verify**: Backend returns correct field names

---

## Priority Fix Order

### Phase 1: Dashboard (Critical)
1. Start backend server
2. Verify health endpoint
3. Test predict endpoint
4. Check dashboard API configuration
5. Test dashboard with sample URL

### Phase 2: Extension (Medium)
1. Verify extension is loaded
2. Check background worker logs
3. Test API connection from extension
4. Verify risk level mapping
5. Fix any logic issues

---

## Quick Diagnosis Commands

### Backend Status
```bash
# Check if port 8000 is in use
netstat -ano | findstr :8000

# Test health endpoint
curl http://localhost:8000/health

# Test predict endpoint
curl -X POST http://localhost:8000/predict/ -H "Content-Type: application/json" -d "{\"url\":\"https://google.com\"}"
```

### Browser Console
```javascript
// Test API from browser console
fetch('http://localhost:8000/health')
  .then(r => r.json())
  .then(console.log)
  .catch(console.error)

// Test predict endpoint
fetch('http://localhost:8000/predict/', {
  method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({url: 'https://google.com'})
})
  .then(r => r.json())
  .then(console.log)
  .catch(console.error)
```

---

## Common Issues & Solutions

### Backend Not Running
**Symptom**: Connection refused, failed to fetch
**Solution**: Start backend with `python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000`

### CORS Issues
**Symptom**: CORS error in console
**Solution**: Check `main.py` CORS configuration, ensure origin is allowed

### Wrong API URL
**Symptom**: 404 errors
**Solution**: Update `API_BASE` in dashboard.html to match backend URL

### Extension Not Injecting
**Symptom**: No security indicator on pages
**Solution**: Reload extension, check permissions, refresh page

### Risk Level Mismatch
**Symptom**: Wrong badge color
**Solution**: Check backend returns expected risk_level values, update mapping in content.js

---

## Next Steps

1. **First**: Start backend server and verify it's running
2. **Second**: Test API endpoints directly
3. **Third**: Test dashboard with backend confirmed working
4. **Fourth**: Debug extension with backend confirmed working
