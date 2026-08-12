# 5-Minute System Walkthrough Script

## Overview
This script guides you through recording a 5-minute demonstration of the AI Security Intelligence Platform, covering all major components from ML pipeline to browser extension.

## Prerequisites
- Backend API running on `http://localhost:8000`
- Browser extension loaded in Chrome
- Grafana dashboard accessible
- Test URLs ready (safe, phishing, typosquatting)

## Walkthrough Script

### Section 1: Introduction (30 seconds)
**Visual**: Show the project directory structure
**Audio**: "Welcome to the AI Security Intelligence Platform. This is a production-grade phishing detection system that combines machine learning, agentic AI, and retrieval-augmented generation to provide real-time security intelligence."

**Key Points to Cover:**
- ML pipeline with XGBoost
- LangGraph agent with tool use
- RAG system with threat intelligence
- Browser extension for real-time protection
- Comprehensive monitoring with Prometheus/Grafana

### Section 2: ML Pipeline & Feature Engineering (45 seconds)
**Visual**: Show `backend/services/feature_extractor.py` and model files
**Audio**: "The system starts with our ML pipeline. We extract 20 features from each URL including domain age, entropy, TLD analysis, and adversarial pattern detection. Our XGBoost model achieves 94%+ accuracy with SHAP values for explainability."

**Demonstration:**
- Show feature extraction code
- Display model artifacts
- Mention SHAP explainability

### Section 3: LangGraph Agent & RAG System (45 seconds)
**Visual**: Show `backend/services/langgraph_agent.py` and `threat_intel_rag.py`
**Audio**: "What makes this system unique is our LangGraph agent. It uses tools like WHOIS lookup, VirusTotal checks, and RAG queries to make informed decisions. The RAG system retrieves threat intelligence from OpenPhish, MITRE ATT&CK, and real-world incident writeups."

**Demonstration:**
- Show agent tool definitions
- Display RAG system architecture
- Mention ChromaDB vector database

### Section 4: API Layer & Authentication (30 seconds)
**Visual**: Show `backend/main.py` and API endpoints
**Audio**: "The FastAPI API provides secure access with JWT authentication, rate limiting, and CORS configuration. We support both authenticated and guest access with different rate limits."

**Key Points:**
- JWT authentication
- Rate limiting with Redis
- CORS configuration for production
- Health and metrics endpoints

### Section 5: Browser Extension - Real-Time Analysis (60 seconds)
**Visual**: Open browser extension popup
**Audio**: "Let's see the browser extension in action. It automatically analyzes URLs as you browse and provides real-time risk indicators. Click the extension icon to see detailed analysis with RAG-grounded explanations."

**Demonstration:**
1. Navigate to safe URL (google.com)
2. Show green "SAFE" indicator
3. Click extension icon
4. Show popup with analysis results
5. Display threat intelligence citations
6. Show SHAP feature importance

### Section 6: Browser Extension - Phishing Detection (45 seconds)
**Visual**: Navigate to phishing URL
**Audio**: "Now let's test with a known phishing URL. The extension immediately shows a high-risk warning. Click to see the detailed analysis with threat intelligence from similar phishing campaigns and MITRE ATT&CK techniques."

**Demonstration:**
1. Navigate to `http://secure-login-paypal.com/verify`
2. Show red "HIGH RISK" indicator
3. Show security warning banner
4. Click extension icon
5. Display RAG citations (similar phishing URLs, MITRE techniques)
6. Show confidence score and feature importance

### Section 7: Production Features - Latency & Degradation (30 seconds)
**Visual**: Show `browser-extension/background.js` latency budget code
**Audio**: "The extension includes production-ready features like a 2-second latency budget, retry logic, and graceful degradation when the backend is unreachable. This ensures a smooth user experience even during service issues."

**Key Points:**
- 2-second latency budget
- 2 retry attempts with 500ms delay
- Graceful degradation mode
- API health monitoring

### Section 8: Monitoring & Observability (45 seconds)
**Visual**: Show Grafana dashboard
**Audio**: "Comprehensive monitoring is built in with Prometheus metrics and Grafana dashboards. We track prediction latency, class distribution, drift detection, and agent tool usage in real-time."

**Demonstration:**
1. Show Grafana dashboard panels
2. Display prediction latency metrics
3. Show class distribution over time
4. Display drift gauges (class drift, confidence drift)
5. Show agent tool calls and threat intel queries

### Section 9: Drift Detection (30 seconds)
**Visual**: Show `backend/services/drift_detection.py` and drift report
**Audio": "Phishing patterns change monthly, so we use Evidently for drift detection. The system compares incoming feature distributions to training data and alerts when patterns shift, enabling proactive model retraining."

**Key Points:**
- Evidently integration
- Buffer-based analysis (1000 samples)
- Feature-level drift detection
- Automated alerting

### Section 10: CI/CD Pipeline (20 seconds)
**Visual**: Show `.github/workflows/ci-cd.yml`
**Audio**: "Our CI/CD pipeline with GitHub Actions runs tests, adversarial suites, and drift detection on every push. Deployment only happens when all checks pass, ensuring code quality."

**Key Points:**
- Automated testing with pytest
- Adversarial suite execution
- Security scanning with Bandit
- Conditional deployment on main branch

### Section 11: Conclusion (20 seconds)
**Visual**: Show system architecture diagram
**Audio**: "The AI Security Intelligence Platform represents a comprehensive, production-grade phishing detection system combining ML, agentic AI, and RAG. It provides real-time protection through browser extension integration with comprehensive monitoring and drift detection. Thank you for watching."

## Key Demonstration URLs

### Safe URLs
- `https://www.google.com`
- `https://github.com`
- `https://stackoverflow.com`

### Phishing URLs
- `http://secure-login-paypal.com/verify`
- `http://apple-id-verify.com/login`
- `http://microsoft-account-security.net/signin`

### Typosquatting URLs
- `http://goggle.com`
- `http://faceb00k.com`
- `http://amazon-security.com`

## Screen Recording Tips

### Technical Setup
1. **Screen Resolution**: 1920x1080 recommended
2. **Recording Tool**: OBS Studio, Loom, or built-in screen recorder
3. **Audio Quality**: Use external microphone for clear audio
4. **Lighting**: Ensure good lighting for face visibility (if on camera)

### Recording Best Practices
- Speak clearly and at moderate pace
- Use mouse movements to guide attention
- Zoom in on code sections when discussing
- Use consistent terminology throughout
- Practice the walkthrough once before recording

### Post-Processing
- Add intro/outro screens
- Include text overlays for key terms
- Add captions if possible
- Keep total time under 5 minutes

## Alternative Short Version (3 minutes)

If time is constrained, focus on:
1. Introduction (15 seconds)
2. ML Pipeline (30 seconds)
3. LangGraph Agent & RAG (30 seconds)
4. Browser Extension Demo (60 seconds)
5. Monitoring Dashboard (30 seconds)
6. Conclusion (15 seconds)

## Key Talking Points

### What Makes This System Unique
- **Agentic AI**: LangGraph agent with tool use, not just ML
- **RAG Integration**: Real threat intelligence citations
- **Real-Time Protection**: Browser extension with latency budget
- **Production Features**: CORS, graceful degradation, monitoring
- **Drift Detection**: Proactive model performance monitoring

### Technical Highlights
- **20 Features**: Comprehensive URL analysis
- **94% Accuracy**: High-performance ML model
- **SHAP Explainability**: Per-prediction feature importance
- **MITRE ATT&CK**: Industry-standard technique mapping
- **Evidently**: Statistical drift detection

### Production Readiness
- **Authentication**: JWT and API key support
- **Rate Limiting**: Redis-based distributed limiting
- **CORS**: Configurable origin restrictions
- **Monitoring**: Prometheus + Grafana stack
- **CI/CD**: Automated testing and deployment

## Common Questions to Address

### Q: How does this compare to traditional phishing detection?
**A**: Traditional systems use static rules or basic ML. Our system uses agentic AI with tool use and RAG-grounded threat intelligence, providing context-aware decisions with citations.

### Q: What happens when the backend is down?
**A**: The extension gracefully degrades with a "service unavailable" indicator and allows users to retry. It includes retry logic and latency budget enforcement.

### Q: How do you handle phishing pattern evolution?
**A**: We use Evidently for drift detection, comparing incoming feature distributions to training data. When drift exceeds thresholds, we alert for model retraining.

### Q: Can this scale to enterprise use?
**A**: Yes, the architecture supports horizontal scaling with stateless API design, distributed rate limiting, and vector database scaling. CORS is configurable for production deployment.

## Recording Checklist

- [ ] Backend API running on localhost:8000
- [ ] Browser extension loaded in Chrome
- [ ] Grafana dashboard accessible
- [ ] Test URLs prepared
- [ ] Screen recording software ready
- [ ] Audio quality tested
- [ ] Script practiced once
- [ ] 5-minute timer set
- [ ] Quiet recording environment
- [ ] Backup plan if something fails

## Final Notes

This walkthrough demonstrates the complete system from ML pipeline to browser extension, highlighting the integration of modern AI technologies (agentic AI, RAG) with production-grade features (CORS, latency budgets, graceful degradation, monitoring). The system represents a comprehensive approach to phishing detection that goes beyond traditional ML to provide actionable, evidence-based security intelligence.
