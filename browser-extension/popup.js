/**
 * Popup Script
 * Handles UI interactions and API communication
 */

let currentTabId = null;

/**
 * Initialize popup
 */
document.addEventListener('DOMContentLoaded', async () => {
  // Get current tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab.id;
  
  // Display current URL
  document.getElementById('currentUrl').textContent = tab.url;
  
  // Load saved API key
  loadApiKey();
  
  // Check if we have cached analysis
  checkCachedAnalysis();
  
  // Event listeners
  document.getElementById('saveApiKey').addEventListener('click', saveApiKey);
  document.getElementById('analyzeButton').addEventListener('click', analyzeUrl);
});

/**
 * Load API key from storage
 */
async function loadApiKey() {
  const response = await chrome.runtime.sendMessage({ action: 'getApiKey' });
  if (response.success) {
    document.getElementById('apiKey').value = response.apiKey;
  }
}

/**
 * Save API key to storage
 */
async function saveApiKey() {
  const apiKey = document.getElementById('apiKey').value.trim();
  const response = await chrome.runtime.sendMessage({ 
    action: 'setApiKey', 
    apiKey: apiKey 
  });
  
  if (response.success) {
    // Show success feedback
    const button = document.getElementById('saveApiKey');
    const originalText = button.textContent;
    button.textContent = 'Saved!';
    button.style.background = '#4CAF50';
    
    setTimeout(() => {
      button.textContent = originalText;
      button.style.background = '';
    }, 2000);
  }
}

/**
 * Check for cached analysis
 */
async function checkCachedAnalysis() {
  const response = await chrome.runtime.sendMessage({ 
    action: 'getAnalysisResult',
    tabId: currentTabId
  });
  
  if (response.success && response.data) {
    displayResults(response.data);
  }
}

/**
 * Analyze current URL
 */
async function analyzeUrl() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  
  // Show loading state
  document.getElementById('loading').style.display = 'block';
  document.getElementById('error').style.display = 'none';
  document.getElementById('resultSection').classList.remove('active');
  document.getElementById('analyzeButton').disabled = true;
  
  try {
    const response = await chrome.runtime.sendMessage({ 
      action: 'analyzeUrl',
      url: tab.url
    });
    
    if (response.success) {
      displayResults(response.data);
    } else {
      showError(response.error || 'Analysis failed');
    }
  } catch (error) {
    showError(error.message);
  } finally {
    document.getElementById('loading').style.display = 'none';
    document.getElementById('analyzeButton').disabled = false;
  }
}

/**
 * Display analysis results
 */
function displayResults(data) {
  // Show result section
  document.getElementById('resultSection').classList.add('active');
  
  // Update risk badge
  const riskBadge = document.getElementById('riskBadge');
  riskBadge.className = 'risk-badge ' + data.risk_level;
  riskBadge.textContent = data.risk_level.replace('_', ' ').toUpperCase();
  
  // Update confidence
  const confidence = (data.confidence * 100).toFixed(1);
  document.getElementById('confidenceFill').style.width = confidence + '%';
  document.getElementById('confidencePercentage').textContent = confidence + '%';
  
  // Update explanation
  document.getElementById('explanation').textContent = data.ai_explanation || 'No explanation available';
  
  // Update threat intelligence if available
  if (data.langgraph_analysis && data.langgraph_analysis.enabled && data.langgraph_analysis.tool_results) {
    displayThreatIntel(data.langgraph_analysis.tool_results);
  } else {
    document.getElementById('threatIntelSection').style.display = 'none';
  }
  
  // Update SHAP features
  displayShapFeatures(data.shap_explanation);
}

/**
 * Display threat intelligence
 */
function displayThreatIntel(toolResults) {
  const section = document.getElementById('threatIntelSection');
  const content = document.getElementById('threatIntelContent');
  
  content.innerHTML = '';
  
  let hasIntel = false;
  
  // Similar phishing URLs
  if (toolResults.search_similar_phishing && toolResults.search_similar_phishing.length > 0) {
    hasIntel = true;
    const item = document.createElement('div');
    item.className = 'threat-intel-item';
    item.innerHTML = `
      <div class="label">Similar Phishing URLs</div>
      <div class="value">${toolResults.search_similar_phishing.slice(0, 3).join(', ')}</div>
    `;
    content.appendChild(item);
  }
  
  // MITRE ATT&CK techniques
  if (toolResults.get_attack_techniques && toolResults.get_attack_techniques.length > 0) {
    hasIntel = true;
    const item = document.createElement('div');
    item.className = 'threat-intel-item';
    item.innerHTML = `
      <div class="label">MITRE ATT&CK Techniques</div>
      <div class="value">${toolResults.get_attack_techniques.slice(0, 3).join(', ')}</div>
    `;
    content.appendChild(item);
  }
  
  // Incident writeups
  if (toolResults.search_incident_writeups && toolResults.search_incident_writeups.length > 0) {
    hasIntel = true;
    const item = document.createElement('div');
    item.className = 'threat-intel-item';
    item.innerHTML = `
      <div class="label">Related Incidents</div>
      <div class="value">${toolResults.search_incident_writeups.slice(0, 2).join(', ')}</div>
    `;
    content.appendChild(item);
  }
  
  section.style.display = hasIntel ? 'block' : 'none';
}

/**
 * Display SHAP features
 */
function displayShapFeatures(shapData) {
  const content = document.getElementById('shapContent');
  content.innerHTML = '';
  
  if (!shapData || shapData.length === 0) {
    content.innerHTML = '<div style="color: #666; font-size: 11px;">No feature data available</div>';
    return;
  }
  
  // Display top 5 features
  const topFeatures = shapData.slice(0, 5);
  
  topFeatures.forEach(feature => {
    const item = document.createElement('div');
    item.className = 'shap-item';
    item.innerHTML = `
      <span class="feature">${feature.feature}</span>
      <span class="value">${feature.value.toFixed(4)}</span>
    `;
    content.appendChild(item);
  });
}

/**
 * Show error message
 */
function showError(message) {
  const errorDiv = document.getElementById('error');
  errorDiv.textContent = message;
  errorDiv.style.display = 'block';
  document.getElementById('resultSection').classList.remove('active');
}
