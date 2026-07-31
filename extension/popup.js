// Popup script for browser extension
const API_BASE_URL = 'http://localhost:8000';
const API_TIMEOUT = 5000; // 5 second latency budget

document.addEventListener('DOMContentLoaded', async () => {
    const scanBtn = document.getElementById('scan-btn');
    const statusDiv = document.getElementById('status');
    const urlDisplay = document.getElementById('url-display');
    const confidenceDiv = document.getElementById('confidence');
    const confidenceValue = document.getElementById('confidence-value');
    const explanationDiv = document.getElementById('explanation');
    const ragContextDiv = document.getElementById('rag-context');
    const apiKeyInput = document.getElementById('api-key-input');
    const saveApiKeyBtn = document.getElementById('save-api-key');
    
    // Load saved API key
    chrome.storage.local.get(['apiKey'], (result) => {
        if (result.apiKey) {
            apiKeyInput.value = result.apiKey;
        }
    });
    
    // Save API key
    saveApiKeyBtn.addEventListener('click', () => {
        const apiKey = apiKeyInput.value.trim();
        chrome.storage.local.set({ apiKey }, () => {
            saveApiKeyBtn.textContent = 'Saved!';
            setTimeout(() => {
                saveApiKeyBtn.textContent = 'Save API Key';
            }, 2000);
        });
    });
    
    // Get current tab URL
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const currentUrl = tab.url;
    
    urlDisplay.textContent = currentUrl;
    
    scanBtn.addEventListener('click', async () => {
        scanBtn.disabled = true;
        statusDiv.className = 'status loading';
        statusDiv.textContent = 'Scanning...';
        confidenceDiv.style.display = 'none';
        explanationDiv.style.display = 'none';
        ragContextDiv.style.display = 'none';
        
        // Get API key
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
                body: JSON.stringify({ url: currentUrl, model: 'ensemble' }),
                signal: controller.signal
            });
            
            clearTimeout(timeoutId);
            
            if (!response.ok) {
                if (response.status === 429) {
                    throw new Error('Rate limit exceeded. Please wait before scanning again.');
                } else if (response.status === 503) {
                    throw new Error('Service temporarily unavailable. Please try again later.');
                } else {
                    throw new Error('API request failed');
                }
            }
            
            const data = await response.json();
            
            // Update UI with results
            const prediction = data.prediction === 1 ? 'phishing' : 'safe';
            const riskLevel = data.risk_level || prediction;
            
            statusDiv.className = `status ${riskLevel}`;
            statusDiv.textContent = riskLevel.toUpperCase().replace('_', ' ');
            
            confidenceDiv.style.display = 'block';
            confidenceValue.textContent = `${(data.confidence * 100).toFixed(1)}%`;
            
            // Display AI explanation with verdict
            if (data.ai_explanation) {
                explanationDiv.style.display = 'block';
                
                // Split verdict from explanation
                const lines = data.ai_explanation.split('\n');
                const verdictLine = lines[0] || '';
                const explanationText = lines.slice(1).join('\n').trim();
                
                // Color code verdict
                let verdictColor = '#64748b';
                if (verdictLine.includes('✅ SAFE')) {
                    verdictColor = '#10b981';
                } else if (verdictLine.includes('⚠️')) {
                    verdictColor = '#f59e0b';
                } else if (verdictLine.includes('🚫 NOT SAFE')) {
                    verdictColor = '#ef4444';
                }
                
                explanationDiv.innerHTML = `
                    <div style="font-weight: 700; color: ${verdictColor}; margin-bottom: 0.5rem;">${verdictLine}</div>
                    <div style="color: #64748b; line-height: 1.6;">${explanationText || data.ai_explanation}</div>
                `;
            }
            
            // Display RAG context if available
            if (data.rag_context && data.rag_context.length > 0) {
                ragContextDiv.style.display = 'block';
                ragContextDiv.innerHTML = `
                    <div style="font-weight: 600; margin-bottom: 0.5rem;">📚 Threat Intelligence Context:</div>
                    ${data.rag_context.map(ctx => `
                        <div style="background: #f1f5f9; padding: 0.5rem; margin-bottom: 0.5rem; border-radius: 0.25rem; font-size: 0.875rem;">
                            <strong>${ctx.source}:</strong> ${ctx.text}
                        </div>
                    `).join('')}
                `;
            }
            
            // Show escalation if applicable
            if (data.escalated) {
                const escalationDiv = document.createElement('div');
                escalationDiv.style.cssText = 'background: #fef3c7; padding: 0.75rem; margin-top: 1rem; border-radius: 0.375rem; border-left: 4px solid #f59e0b;';
                escalationDiv.innerHTML = '⚠️ <strong>Escalated for manual review</strong> - This case requires human analysis.';
                explanationDiv.appendChild(escalationDiv);
            }
            
        } catch (error) {
            clearTimeout(timeoutId);
            
            if (error.name === 'AbortError') {
                statusDiv.className = 'status suspicious';
                statusDiv.textContent = 'Timeout: Scan took too long';
            } else {
                statusDiv.className = 'status suspicious';
                statusDiv.textContent = `Error: ${error.message}`;
            }
            
            console.error('Scan error:', error);
            
            // Graceful degradation - show basic safety tips
            explanationDiv.style.display = 'block';
            explanationDiv.innerHTML = `
                <div style="color: #64748b;">
                    <strong>While we couldn't scan this URL:</strong>
                    <ul style="margin-top: 0.5rem; padding-left: 1.25rem;">
                        <li>Check the URL for misspellings or unusual domains</li>
                        <li>Look for HTTPS encryption in the address bar</li>
                        <li>Be cautious if asked for sensitive information</li>
                        <li>Verify the sender's identity before clicking links</li>
                    </ul>
                </div>
            `;
        } finally {
            scanBtn.disabled = false;
        }
    });
    
    // Auto-scan on load (optional - can be disabled for performance)
    // scanBtn.click();
});
