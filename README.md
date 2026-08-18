# URL Detect — AI Security Intelligence Platform

**Digital Softs** | Real-time phishing & malicious URL detection with real, per-prediction explainability.

Paste a URL, get a security verdict backed by a tuned ML model, live domain intelligence (WHOIS/DNS), external threat intelligence (VirusTotal), and an AI-generated explanation grounded in the model's actual reasoning — not just a narrated feature dump.

---

## What makes this different from a typical classroom phishing-detector

- **Real per-prediction explainability.** Every prediction ships with SHAP values computed specifically for that URL — not a single global "feature importance" chart pretending to be explainability.
- **The AI explanation is grounded in the model's actual reasoning.** The AI Security Agent's narrative is conditioned on the real SHAP values for that prediction, not just told to summarize raw JSON.
- **Cross-referenced against real threat intelligence.** VirusTotal's vendor consensus can override a low-confidence ML "safe" verdict — the system doesn't trust the classifier in isolation.
- **Handles the "domain doesn't exist" case explicitly.** A URL pointing at an unregistered/dead domain is flagged as suspicious on its own, regardless of what the ML features say.
- **Verified save/load model artifacts.** The final production model is round-trip tested (save → reload → predict → compare) before being considered deployable.

---

## Architecture

```
User submits URL
        │
        ▼
FastAPI  /predict  endpoint  (api/predict.py)
        │
        ▼
services/prediction_service.py   ← orchestrator
        │
        ├── services/feature_extractor.py   → builds the 20-feature vector
        │       ├── services/domain_intel.py    (WHOIS, DNS, MX/NS/TXT — free)
        │       └── services/page_content.py     (live HTML fetch — free)
        │
        ├── final_model.joblib (Random Forest, tuned)  → prediction + confidence
        ├── shap.TreeExplainer                          → per-prediction SHAP values
        ├── services/virus_check.py                      → VirusTotal free-tier lookup
        └── services/ai_agent.py                         → SHAP-grounded explanation (Groq, free)
        │
        ▼
Combined JSON response → dashboard.html (Digital Softs branded UI)
```

---

## Project structure

```
project/
├── backend/
│   ├── main.py                  # FastAPI app entrypoint
│   ├── api/
│   │   ├── health.py            # GET /health
│   │   └── predict.py           # POST /predict
│   ├── models/
│   │   └── request.py           # Pydantic request schema
│   ├── services/
│   │   ├── prediction_service.py   # main orchestrator
│   │   ├── feature_extractor.py    # 20-feature extraction, matches feature_order.json
│   │   ├── domain_intel.py         # WHOIS/DNS/MX/NS/TXT (free)
│   │   ├── virus_check.py          # VirusTotal free-tier client
│   │   ├── ai_agent.py             # SHAP-grounded AI explanation (Groq, free)
│   │   └── page_content.py         # live page fetch for content-based features
│   ├── tests/
│   │   └── test_api.py          # pytest suite, mocks external services
│   └── requirements.txt
├── model/                       # produced by Notebook 7 — NOT committed with real data, regenerate locally
│   ├── final_model.joblib
│   ├── model_metadata.json
│   └── feature_order.json
├── notebooks/
│   ├── 01_dataset_audit.ipynb
│   ├── 02_exploratory_data_analysis.ipynb
│   ├── 03_feature_selection.ipynb
│   ├── 04_model_benchmark.ipynb
│   ├── 05_hyperparameter_tuning.ipynb
│   ├── 06_model_explainability.ipynb
│   └── 07_final_production_model.ipynb
├── dashboard.html                # frontend (Digital Softs branding)
└── .github/workflows/ci.yml      # CI: runs pytest on every push
```

---

## Setup

### 1. Install dependencies
```bash
cd backend
pip install -r requirements.txt
pip install python-whois dnspython requests beautifulsoup4 shap joblib scikit-learn groq
```

### 2. Environment variables
Copy `backend/.env.example` to `backend/.env` and configure:
```bash
cd backend
cp .env.example .env
```

Required for production:
```bash
PRODUCTION_MODE=true
AUTH_SECRET=your_generated_secret_key
DATABASE_URL=postgresql+psycopg://user:password@host:port/database
```

Optional but recommended:
```bash
VIRUSTOTAL_API_KEY=your_free_virustotal_key
OPENAI_API_KEY=your_openai_key
RATE_LIMIT=10/minute
AUTHENTICATED_RATE_LIMIT=100/minute
VIRUSTOTAL_RATE_LIMIT=4/minute
REDIS_URL=redis://localhost:6379/0
ALLOWED_ORIGINS=https://yourdomain.com
```

**Security Notes:**
- Generate `AUTH_SECRET` with: `python -c "import secrets; print(secrets.token_urlsafe(64))"`
- Never commit `.env` to version control (it's in `.gitignore`)
- Use strong database passwords in production
- Set `ALLOWED_ORIGINS` to specific domains instead of `*` in production

Both VirusTotal and OpenAI integrations **fail soft** — if a key is missing, that feature is skipped rather than crashing the app. Get free keys at [virustotal.com](https://www.virustotal.com/gui/join-us) and [platform.openai.com](https://platform.openai.com/api-keys).

### 3. Generate the model artifacts
Run `notebooks/07_final_production_model.ipynb` end to end. This produces `model/final_model.joblib`, `model/model_metadata.json`, and `model/feature_order.json`, which the backend loads at startup.

### 4. Run the backend
```bash
cd backend
uvicorn main:app --reload --port 8000
```
The app will fail loudly at startup (not silently) if the model artifacts are missing or if the feature count doesn't match `feature_order.json`.

### 5. Open the dashboard
Open `dashboard.html` in a browser. Update the `API_BASE_URL` constant near the top of the `<script>` block to point at your running backend, and enable CORS on the backend for local development:
```python
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
```

---

## Running tests

```bash
cd backend
pytest tests/ -v
```

Tests mock WHOIS/DNS/VirusTotal/Groq calls, so they run without real API keys or network access, and include regression tests for two previously-found bugs:
- VirusTotal vendor consensus must be able to escalate the risk level, even when the ML model alone reports low confidence.
- A domain with no DNS resolution and no WHOIS record must never be reported as "safe."

---

## The 20 model features

`has_www`, `has_mx_record`, `entropy_path`, `HasSocialNet`, `URLSimilarityIndex`, `entropy`, `uses_https`, `has_ns_record`, `HasCopyrightInfo`, `dns_resolves`, `hostname_length`, `entropy_hostname`, `HasDescription`, `url_entropy`, `creation_year`, `has_txt_record`, `has_ip`, `IsHTTPS`, `domain_age_days`, `entropy_url`

Exact order is defined by `model/feature_order.json` — this is the single source of truth for how `services/feature_extractor.py` must order its output vector.

---

## Security & Authentication

### Production Deployment Security

The API includes production-grade security features that can be enabled via environment variables:

#### Authentication
- **API Key Authentication**: Requires `X-API-Key` header for authenticated requests
- **OAuth2 Bearer Token**: Supports OAuth2 client credentials flow via `Authorization: Bearer <token>` header
- **User Registration**: `/auth/signup` endpoint for user registration
- **User Login**: `/auth/login` endpoint that returns session tokens and API keys
- **Production Mode**: Set `PRODUCTION_MODE=true` to enforce authentication on all endpoints

#### Rate Limiting
- **Redis-backed Rate Limiting**: Distributed rate limiting for production scalability
- **In-memory Fallback**: Automatic fallback to slowapi when Redis is unavailable
- **Multi-tier Limits**: Different limits for authenticated vs unauthenticated users
- **VirusTotal Protection**: Specific rate limits to prevent API cost bomb
- **Default Limit**: 10 requests per minute (configurable via `RATE_LIMIT` env var)
- **Authenticated Users**: 100 requests per minute (configurable via `AUTHENTICATED_RATE_LIMIT` env var)
- **VirusTotal Limit**: 4 requests per minute (to prevent API cost bomb)
- **Rate Limit Headers**: Includes `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` headers

#### API Usage Examples

**Unauthenticated Request (Development Mode Only):**
```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com"}'
```

**Authenticated Request (API Key):**
```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -H "X-API-Key: url_live_your_api_key_here" \
  -d '{"url": "http://example.com"}'
```

**Authenticated Request (Bearer Token):**
```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer your_token_here" \
  -d '{"url": "http://example.com"}'
```

**User Registration:**
```bash
curl -X POST http://localhost:8000/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"name": "John Doe", "email": "john@example.com", "password": "secure_password"}'
```

**User Login:**
```bash
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "john@example.com", "password": "secure_password"}'
```

### Security Best Practices

1. **Never expose API publicly without authentication**
   - Always set `PRODUCTION_MODE=true` in production
   - Use strong `AUTH_SECRET` (64+ characters)
   - Configure specific `ALLOWED_ORIGINS` instead of `*`

2. **Database Security**
   - Use strong database passwords
   - Enable SSL/TLS for database connections
   - Regular database backups
   - Consider connection pooling

3. **API Key Management**
   - API keys are shown only once during registration/login
   - Store API keys securely (environment variables, secret managers)
   - Rotate API keys periodically
   - Monitor API key usage

4. **Rate Limiting**
   - Adjust `RATE_LIMIT` based on your traffic patterns
   - Monitor rate limit hits in logs
   - Consider implementing tiered rate limits for different user levels
   - Use Redis for distributed rate limiting in multi-instance deployments
   - Configure `VIRUSTOTAL_RATE_LIMIT` to prevent API cost bomb

5. **CORS Configuration**
   - Set `ALLOWED_ORIGINS` to specific domains in production
   - Avoid using `*` in production environments
   - Regularly audit allowed origins

6. **SSRF Protection**
   - The API includes comprehensive SSRF (Server-Side Request Forgery) protection
   - Internal IP addresses are blocked (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, etc.)
   - Localhost variants are blocked (localhost, 127.0.0.1, ::1, etc.)
   - DNS resolution checks prevent DNS rebinding attacks
   - URL scheme allowlisting (http/https only)
   - URL length limits (max 2048 characters)
   - Character validation (no null bytes or control characters)
   - Dangerous protocols are blocked (file://, ftp://, gopher://, dict://, etc.)
   - All DNS/WHOIS lookups are protected by SSRF checks

---

## Known limitations / open work

- `URLSimilarityIndex` uses a simplified typosquatting-proxy (string similarity against a small curated list of well-known domains), not the full corpus-based method some published datasets use.
- OAuth2 token validation currently treats tokens as API keys - full OAuth2 implementation needed for production use.
- No automated adversarial testing suite yet (character substitution, homoglyph attacks, etc.).
- LIME is not yet implemented alongside SHAP.
- Confidence scores have not yet been calibration-checked (`sklearn.calibration.calibration_curve`) — treat reported percentages as relative signals, not precisely calibrated probabilities, until this is done.

---

## License

Internal project — Digital Softs.
