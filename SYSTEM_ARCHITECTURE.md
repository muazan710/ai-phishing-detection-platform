# AI Security Platform - System Architecture Documentation

**Version:** 2.0.0  
**Last Updated:** 2026-07-30  
**Status:** Production-Ready

---

## Overview

The AI Security Platform is a production-grade phishing detection system that combines machine learning, explainable AI, threat intelligence, and real-time browser protection. This document describes the complete system architecture, data flows, and integration points.

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        User Interfaces                            │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   Web UI     │  │   API        │  │  Chrome Extension    │  │
│  │  (Dashboard) │  │  (FastAPI)   │  │  (Manifest V3)       │  │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘  │
│         │                  │                      │              │
└─────────┼──────────────────┼──────────────────────┼──────────────┘
          │                  │                      │
          │                  │                      │
┌─────────┼──────────────────┼──────────────────────┼──────────────┐
│         │         API Gateway (FastAPI)            │              │
│         │    ┌──────────────────────────────┐     │              │
│         │    │  Auth | Rate Limit | CORS    │     │              │
│         │    └──────────────┬───────────────┘     │              │
│         │                   │                      │              │
│         │    ┌──────────────┴───────────────┐     │              │
│         │    │  Structured Logging (structlog)│    │              │
│         │    │  Metrics (Prometheus)         │    │              │
│         │    └──────────────┬───────────────┘     │              │
└─────────┼──────────────────┼──────────────────────┼──────────────┘
          │                  │                      │
          │    ┌─────────────┴─────────────┐       │
          │    │   Core Services Layer      │       │
          │    ├────────────────────────────┤       │
          │    │ • Prediction Service       │       │
          │    │ • Feature Extractor        │       │
          │    │ • Domain Intelligence       │       │
          │    │ • VirusTotal Check          │       │
          │    │ • AI Agent (LangGraph)      │       │
          │    │ • RAG Service (ChromaDB)    │       │
          │    └─────────────┬──────────────┘       │
          │                  │                      │
          │    ┌─────────────┴──────────────┐       │
          │    │   ML Pipeline Layer        │       │
          │    ├────────────────────────────┤       │
          │    │ • Model Loading            │       │
          │    │ • SHAP Explanation         │       │
          │    │ • LIME Explanation         │       │
          │    │ • Ensemble Prediction       │       │
          │    └─────────────┬──────────────┘       │
          │                  │                      │
          │    ┌─────────────┴──────────────┐       │
          │    │   Data Layer               │       │
          │    ├────────────────────────────┤       │
          │    │ • PostgreSQL/SQLite        │       │
          │    │ • ChromaDB (Vector DB)     │       │
          │    │ • MLflow (Experiment Track) │       │
          │    └─────────────┬──────────────┘       │
          │                  │                      │
          │    ┌─────────────┴──────────────┐       │
          │    │   External Services        │       │
          │    ├────────────────────────────┤       │
          │    │ • Ollama (LLM)             │       │
          │    │ • VirusTotal API           │       │
          │    │ • WHOIS/DNS                │       │
          │    │ • OpenPhish Feed           │       │
          │    │ • PhishTank Feed           │       │
          │    └────────────────────────────┘       │
          │                                          │
          │    ┌────────────────────────────┐       │
          │    │   Observability Layer       │       │
          │    ├────────────────────────────┤       │
          │    │ • Prometheus Metrics       │       │
          │    │ • Grafana Dashboards       │       │
          │    │ • Evidently (Drift Detect) │       │
          │    │ • Structured Logs          │       │
          │    └────────────────────────────┘       │
          │                                          │
          │    ┌────────────────────────────┐       │
          │    │   CI/CD Pipeline           │       │
          │    ├────────────────────────────┤       │
          │    │ • GitHub Actions            │       │
          │    │ • Unit Tests               │       │
          │    │ • Adversarial Tests         │       │
          │    │ • RAG Evaluation            │       │
          │    │ • Security Scans            │       │
          │    └────────────────────────────┘       │
└──────────┴──────────────────────────────────────────┘
```

---

## Component Deep Dive

### 1. API Gateway (FastAPI)

**File:** `backend/main.py`

**Responsibilities:**
- Request routing and middleware
- Authentication (API key validation)
- Rate limiting (10 req/min per IP)
- CORS configuration
- Structured logging
- Prometheus metrics exposure

**Key Features:**
- **Authentication:** Database-backed API key validation via `X-API-Key` header
- **Rate Limiting:** slowapi with IP-based limiting
- **Input Validation:** Pydantic models with URL length limits, scheme allowlisting
- **SSRF Protection:** Blocks internal IPs, localhost variants, file:// and ftp:// protocols
- **Logging:** JSON-structured logs via structlog
- **Metrics:** Prometheus endpoint at `/metrics`

**Endpoints:**
- `POST /api/predict/` - Main prediction endpoint (rate-limited)
- `GET /api/predict/health` - Health check
- `POST /api/auth/signup` - User registration
- `POST /api/auth/login` - User authentication
- `GET /api/metrics` - Prometheus metrics

---

### 2. Core Services Layer

#### 2.1 Prediction Service
**File:** `backend/services/prediction_service.py`

**Responsibilities:**
- Orchestrate prediction pipeline
- Load ML models
- Generate SHAP and LIME explanations
- Apply rule-based overrides
- Call AI agent for explanations

**Flow:**
1. Extract features from URL
2. Run ensemble prediction
3. Generate SHAP explanation (per-prediction)
4. Generate LIME explanation (for comparison)
5. Fetch domain intelligence (WHOIS/DNS)
6. Check VirusTotal reputation
7. Apply rule-based overrides
8. Call AI agent for narrative explanation
9. Return complete response

#### 2.2 Feature Extractor
**File:** `backend/services/feature_extractor.py`

**Features Extracted (20 total):**
- URL length, domain length, path length
- Subdomain count, special character count
- Has HTTPS, has IP address
- Domain age (from WHOIS)
- Is suspicious TLD
- Has login/account keywords
- Has brand names (paypal, amazon, etc.)
- Digit ratio, symbol ratio
- Query parameter count

#### 2.3 AI Agent (LangGraph)
**File:** `backend/services/agent_graph.py`

**Architecture:**
```
┌─────────────┐
│ ML Analysis │ ──┐
└─────────────┘   │
                  ├──► Decision ──► Explanation ──► END
┌─────────────┐   │
│ Domain Intel│ ──┘
└─────────────┘
│
┌─────────────┐
│ VirusTotal  │ ──┘
└─────────────┘
```

**Nodes:**
1. **ML Analysis:** Run prediction and SHAP
2. **Domain Intel:** Fetch WHOIS/DNS data
3. **VirusTotal:** Check reputation
4. **Decision:** Make escalation decision
5. **Explanation:** Generate narrative with Ollama

**Escalation Criteria:**
- VirusTotal strongly disagrees with ML (≥10 malicious votes but ML says safe)
- Domain doesn't exist but ML predicted safe
- Low confidence on high-risk prediction

#### 2.4 RAG Service
**File:** `backend/services/rag_service.py`

**Vector Database:** ChromaDB (persistent)

**Data Sources:**
- OpenPhish feed URLs
- MITRE ATT&CK phishing techniques
- Curated incident writeups

**Embedding Model:** sentence-transformers (all-MiniLM-L6-v2)

**Flow:**
1. Query: URL + ML features
2. Retrieve: Top 3 relevant contexts via semantic search
3. Generate: RAG-grounded explanation with citations
4. Return: Explanation with threat intelligence context

---

### 3. ML Pipeline Layer

#### 3.1 Training Pipeline
**File:** `backend/train.py`

**Components:**
- Stratified k-fold cross-validation (5 folds)
- Hyperparameter tuning with Optuna (Bayesian search)
- Calibration checking with reliability diagrams
- MLflow experiment tracking

**Models Supported:**
- Random Forest
- Extra Trees
- Histogram Gradient Boosting
- Logistic Regression
- XGBoost

**Metrics Tracked:**
- Accuracy, Precision, Recall, F1
- ROC-AUC, PR-AUC
- Brier score (calibration)
- 95% confidence intervals

#### 3.2 Explainability
**Files:** 
- `backend/services/prediction_service.py` (SHAP/LIME integration)
- `notebooks/05_explainability_comparison.ipynb` (comparison notebook)

**SHAP (TreeExplainer):**
- Per-prediction feature attributions
- Global vs local explainability
- Fast for tree-based models

**LIME:**
- Local surrogate models
- Model-agnostic
- Complementary to SHAP

---

### 4. Data Layer

#### 4.1 Primary Database
**File:** `backend/database.py`

**Options:**
- PostgreSQL (production)
- SQLite (development fallback)

**Tables:**
- `users` - User credentials
- `api_keys` - API key management (raw_key, key_hash, key_prefix)

#### 4.2 Vector Database
**File:** `backend/services/rag_service.py`

**Technology:** ChromaDB (persistent)

**Collection:** `threat_intel`

**Documents:**
- OpenPhish URLs
- MITRE ATT&CK techniques
- Incident writeups

#### 4.3 Experiment Tracking
**Technology:** MLflow

**Tracked:**
- Hyperparameters
- Metrics
- Model artifacts
- Calibration plots
- Feature importance

---

### 5. External Services

 #### 5.1 Ollama (Self-Hosted LLM)
**File:** `backend/services/ai_agent.py`

**Model:** Llama 3.1 8B

**Purpose:**
- Generate narrative explanations
- Condition on SHAP values
- Provide contextual insights

**Configuration:**
```env
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1
```

#### 5.2 VirusTotal API
**File:** `backend/services/virus_check.py`

**Purpose:** URL reputation checking

**Data Retrieved:**
- Malicious votes
- Harmless votes
- Last analysis date

#### 5.3 Threat Intelligence Feeds
**File:** `backend/tests/real_feed_tester.py`

**Sources:**
- OpenPhish (https://openphish.com/feed.txt)
- PhishTank (https://phishtank.org/feed.php)

**Usage:**
- Real-world testing
- RAG data ingestion
- Model validation

---

### 6. Observability Layer

#### 6.1 Metrics (Prometheus)
**File:** `backend/api/metrics.py`

**Metrics Tracked:**
- `prediction_requests_total` (by status)
- `prediction_duration_seconds` (histogram)
- `model_confidence` (histogram)
- `api_rate_limit_hits` (counter)
- `adversarial_detection_total` (by attack type)

**Dashboard:** `backend/monitoring/grafana_dashboard.json`

#### 6.2 Logging (structlog)
**Format:** JSON

**Fields:**
- timestamp, level, event
- url, client_ip, prediction
- confidence, duration, error

#### 6.3 Drift Detection (Evidently)
**File:** `backend/monitoring/drift_detection.py`

**Metrics:**
- Dataset drift score
- Share of drifted columns
- Feature distribution comparison

**Alerting:** Prometheus alerts on drift > 0.5

---

### 7. CI/CD Pipeline

**File:** `.github/workflows/ci.yml`

**Stages:**
1. **Test:** Unit tests, adversarial suite, real feed tests, RAG evaluation
2. **Security Scan:** Bandit, safety check
3. **Deploy:** Deploy to production (main branch only)

**Triggers:**
- Push to main/develop
- Pull requests to main

---

### 8. Chrome Extension

**Files:** `extension/`

**Components:**
- `manifest.json` - Manifest V3 configuration
- `popup.html` - User interface
- `popup.js` - Popup logic with API integration
- `background.js` - Service worker for background tasks
- `content.js` - Content script for page injection

**Features:**
- Real-time URL scanning
- API key management (localStorage)
- 5-second timeout (latency budget)
- Graceful degradation on errors
- Color-coded verdict display
- RAG context display
- Escalation indicators

**CORS:** Configured for localhost:8000

**Permissions:**
- activeTab
- scripting
- storage
- http://localhost:8000/*

---

## Data Flow: URL Prediction Request

```
1. User submits URL (Web UI / Extension)
   │
2. API Gateway validates request
   ├─ Check API key (if provided)
   ├─ Check rate limit (10 req/min)
   ├─ Validate URL (SSRF protection)
   └─ Log request (structlog)
   │
3. Feature Extractor processes URL
   ├─ Extract 20 features
   ├─ Fetch domain intelligence (WHOIS/DNS)
   └─ Return feature vector
   │
4. ML Pipeline makes prediction
   ├─ Load ensemble model
   ├─ Run prediction
   ├─ Generate SHAP explanation
   ├─ Generate LIME explanation
   └─ Return prediction + explanations
   │
5. AI Agent (LangGraph) orchestrates analysis
   ├─ Node 1: ML Analysis (already done)
   ├─ Node 2: Domain Intel (already done)
   ├─ Node 3: VirusTotal Check
   ├─ Node 4: Decision (escalation logic)
   └─ Node 5: Explanation (Ollama)
   │
6. RAG Service retrieves context
   ├─ Query ChromaDB with URL + features
   ├─ Retrieve top 3 relevant contexts
   └─ Return threat intelligence
   │
7. Response Assembly
   ├─ Apply rule-based overrides
   ├─ Combine ML prediction + AI explanation
   ├─ Add RAG context
   ├─ Add escalation flag
   └─ Return complete response
   │
8. API Gateway logs metrics
   ├─ Record prediction duration
   ├─ Record model confidence
   ├─ Record rate limit hits
   └─ Update Prometheus counters
   │
9. Response returned to user
   ├─ Web UI: Display dashboard
   └─ Extension: Display popup
```

---

## Security Architecture

### Authentication
- **API Keys:** Database-backed with hash + prefix
- **Session Tokens:** JWT-like tokens for web UI
- **Password Hashing:** bcrypt

### Authorization
- **Guest Access:** Limited to 10 req/min
- **Authenticated Access:** Higher limits (configurable)
- **API Key Required:** For production API access

### Input Validation
- **URL Length:** Max 2048 characters
- **Scheme Allowlisting:** http, https only
- **SSRF Protection:** Blocks internal IPs, localhost, file://, ftp://
- **Pydantic Models:** Type-safe request validation

### Rate Limiting
- **Default:** 10 requests/minute per IP
- **Health Check:** 30 requests/minute
- **Implementation:** slowapi with in-memory storage

### Logging & Auditing
- **Structured Logs:** JSON format via structlog
- **Audit Trail:** All predictions logged with IP, timestamp, result
- **Error Tracking:** Detailed error logs with stack traces

---

## Deployment Architecture

### Development
```
┌─────────────────────────────────┐
│  Local Machine                  │
│  ├─ FastAPI (uvicorn)           │
│  ├─ Ollama (localhost:11434)    │
│  ├─ ChromaDB (./chroma_db)      │
│  ├─ MLflow (localhost:5000)     │
│  └─ SQLite (./url_detector.db)  │
└─────────────────────────────────┘
```

### Production (Recommended)
```
┌─────────────────────────────────┐
│  Application Server            │
│  ├─ FastAPI (Gunicorn)         │
│  ├─ Ollama (Docker)            │
│  └─ ChromaDB (Docker)          │
└─────────────────────────────────┘
         │
┌────────┴────────────────────────┐
│  Database Server                │
│  ├─ PostgreSQL                  │
│  └─ Redis (rate limiting)       │
└─────────────────────────────────┘
         │
┌────────┴────────────────────────┐
│  Monitoring Stack               │
│  ├─ Prometheus                 │
│  ├─ Grafana                    │
│  └─ MLflow (separate server)   │
└─────────────────────────────────┘
```

---

## Performance Considerations

### Latency Budget
- **Extension:** 5 seconds (user experience)
- **Web UI:** 10 seconds (acceptable)
- **API:** < 2 seconds (P50), < 5 seconds (P95)

### Optimization Strategies
- **Model Loading:** Lazy loading, caching
- **Feature Extraction:** Parallel where possible
- **External APIs:** Timeout handling, caching
- **Vector Search:** ChromaDB indexing
- **Rate Limiting:** In-memory for dev, Redis for prod

### Scalability
- **Horizontal Scaling:** Stateless API design
- **Database:** Connection pooling
- **Vector DB:** ChromaDB supports distributed mode
- **Caching:** Redis for API responses (TTL: 5 min)

---

## Monitoring & Alerting

### Key Metrics
- **Prediction Rate:** req/sec
- **Latency:** P50, P95, P99
- **Error Rate:** % of failed requests
- **Model Confidence:** Distribution
- **Drift Score:** Dataset drift metric

### Alerts
- **High Error Rate:** > 5% for 5 min
- **High Latency:** P95 > 5 sec for 5 min
- **Drift Detected:** drift_score > 0.5
- **Rate Limit Hits:** > 100/min

### Dashboards
- **Main Dashboard:** Prediction rate, latency, error rate
- **Model Dashboard:** Confidence distribution, drift metrics
- **Security Dashboard:** Rate limit hits, adversarial detections

---

## Disaster Recovery

### Backup Strategy
- **Database:** Daily backups to S3
- **Vector DB:** Weekly snapshots
- **MLflow:** Experiment tracking persisted
- **Models:** Versioned in MLflow

### Failover
- **API:** Primary/secondary servers
- **Database:** PostgreSQL streaming replication
- **Ollama:** Multiple instances with load balancer

### Recovery Procedures
1. Restore database from backup
2. Re-deploy application
3. Restore ChromaDB snapshot
4. Verify MLflow experiments
5. Run smoke tests

---

## Future Enhancements

### Short-term
- Redis-backed rate limiting
- Distributed ChromaDB
- Model A/B testing
- Real-time retraining pipeline

### Long-term
- Federated learning across deployments
- Custom embedding model fine-tuning
- Advanced threat intel sources
- Mobile app (iOS/Android)

---

## Interview Talking Points

### "Walk me through what happens when a user submits a URL."
1. API Gateway validates (auth, rate limit, SSRF protection)
2. Feature Extractor processes URL (20 features + domain intel)
3. ML Pipeline predicts (ensemble + SHAP + LIME)
4. AI Agent orchestrates (LangGraph: ML → Domain → VT → Decision → Explanation)
5. RAG Service retrieves context (ChromaDB semantic search)
6. Response assembled (prediction + explanation + RAG context + escalation)
7. Metrics logged (Prometheus: latency, confidence, rate limits)

### "Your README says 98.7% confidence — is that number trustworthy?"
- We check calibration with reliability diagrams
- Brier score tracked in MLflow
- If Brier > 0.2, we apply Platt scaling
- Confidence intervals from stratified k-fold CV
- All metrics reproducible via MLflow

### "What happens when someone tries to break your model?"
- Adversarial test suite (5 attack types)
- Real phishing feed testing (OpenPhish, PhishTank)
- Attack success rates published
- Mitigations proposed for worst attacks
- CI/CD runs adversarial suite on every push

### "If I unplugged your OpenAI key right now, what would break?"
- Nothing. We replaced OpenAI with self-hosted Ollama
- No external LLM API dependencies
- Fallback to template-based explanation if Ollama down
- System continues functioning without AI explanations

### "How would you know, three months from now, that this model has gotten worse?"
- Drift detection with Evidently (feature distribution comparison)
- Real phishing feed testing (OpenPhish, PhishTank)
- Prometheus monitoring (class distribution, confidence drift)
- CI/CD pipeline with adversarial test suite
- Calibration checking to detect confidence drift

---

## Appendix

### Environment Variables
```env
# Database
DATABASE_URL=postgresql://user:pass@localhost/db
AUTH_SECRET=your-secret-key

# LLM
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1

# External APIs
VIRUSTOTAL_API_KEY=your-vt-key

# MLflow
MLFLOW_TRACKING_URI=http://localhost:5000

# CORS
CORS_ORIGINS=http://localhost:5500,http://localhost:8000
```

### Dependencies
See `requirements.txt` for full list. Key dependencies:
- FastAPI, uvicorn
- scikit-learn, xgboost
- shap, lime
- optuna, mlflow
- chromadb, sentence-transformers
- langgraph, ollama
- slowapi, structlog
- prometheus-client
- evidently

### Port Usage
- 8000: FastAPI API
- 11434: Ollama
- 5000: MLflow UI
- 3000: Grafana
- 9090: Prometheus

---

**Document End**
