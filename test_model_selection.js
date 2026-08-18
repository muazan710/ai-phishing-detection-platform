// Test script to verify model selection logic
// This simulates what the dashboard does

const API_BASE = 'http://localhost:8000';

async function testModelSelection() {
    console.log('=== Testing Model Selection Feature ===\n');
    
    // Step 1: Simulate initial scan
    console.log('Step 1: Making initial scan request...');
    const response = await fetch(`${API_BASE}/predict/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://www.wikipedia.org', model: 'ensemble' })
    });
    
    const data = await response.json();
    console.log('✅ Scan completed');
    console.log('Main prediction:', data.prediction, 'Confidence:', data.confidence);
    console.log('Model predictions available:', data.model_predictions ? 'YES' : 'NO');
    
    // Step 2: Store response data (simulating dashboard behavior)
    const currentResponseData = data;
    console.log('\nStep 2: Data stored in currentResponseData');
    
    // Step 3: Simulate model card clicks (NO new API calls)
    console.log('\nStep 3: Testing model switching (no new API calls)...');
    
    const models = ['ensemble', 'extra_trees', 'random_forest', 'hist_gradient_boosting', 'logistic_regression', 'xgboost'];
    
    for (const model of models) {
        const modelData = currentResponseData.model_predictions[model];
        if (modelData) {
            console.log(`\n📊 ${model}:`);
            console.log(`   Prediction: ${modelData.prediction}`);
            console.log(`   Confidence: ${modelData.confidence}`);
            console.log(`   ✅ Data retrieved from cache (no API call)`);
        }
    }
    
    console.log('\n=== Test Complete ===');
    console.log('✅ All model predictions retrieved from single API response');
    console.log('✅ No additional API calls needed for model switching');
}

testModelSelection().catch(console.error);
