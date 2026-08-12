# AI Security Intelligence Platform - Final Architecture

## Executive Summary

The AI Security Intelligence Platform is a production-grade phishing detection system that combines machine learning, agentic AI, retrieval-augmented generation (RAG), and real-time browser extension integration. The system provides comprehensive URL analysis with threat intelligence citations, drift detection, and continuous monitoring.

## System Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           USER INTERACTION LAYER                            │
├─────────────────────────────────────────────────────────────────────────────┤
│  Browser Extension  │  Web Dashboard  │  API Clients  │  CI/CD Pipeline     │
│  (Real-time)        │  (Admin UI)     │  (External)    │  (GitHub Actions)   │
└────────────────────┬──────────────────┴────────────────┴────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           API GATEWAY LAYER                                 │
├─────────────────────────────────────────────────────────────────────────────┤
│  FastAPI Application  │  Authentication  │  Rate Limiting  │  CORS Policy      │
│  (main.py)           │  (JWT/API Keys)  │  (Redis/SlowAPI)│  (Configurable)   │
└────────────────────┬──────────────────┴────────────────┴────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         PREDICTION SERVICE LAYER                            │
├─────────────────────────────────────────────────────────────────────────────┤
│  Feature Extraction  │  ML Inference   │  LangGraph Agent  │  RAG System     │
│  (20 features)       │  (XGBoost)       │  (Tool Use)       │  (ChromaDB)      │
│                      │                  │  (Memory)         │  (Threat Intel)   │
└────────────────────┬──────────────────┴────────────────┴────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         INTELLIGENCE LAYER                                  │
├─────────────────────────────────────────────────────────────────────────────┤
│  Threat Intel RAG     │  Domain Intel    │  VirusTotal      │  SHAP/LIME       │
│  (OpenPhish)         │  (WHOIS/DNS)     │  (Reputation)    │  (Explainability)│
│  (MITRE ATT&CK)      │                  │                  │                  │
│  (Incident Writeups) │                  │                  │                  │
└────────────────────┬──────────────────┴────────────────┴────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         MONITORING LAYER                                    │
├─────────────────────────────────────────────────────────────────────────────┤
│  Prometheus Metrics  │  Grafana Dashboard  │  Drift Detection  │  Logging        │
│  (Latency, Accuracy) │  (Real-time)        │  (Evidently)      │  (Structlog)     │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Deep Dive

### 1. ML Pipeline

#### Feature Extraction (`feature_extractor.py`)
- **20 Features**: URL length, domain age, entropy, TLD analysis, typosquatting detection
- **Real-time Computation**: No pre-computation, features calculated on-demand
- **Adversarial Detection**: Character substitution, homoglyph, malicious redirects
- **Content Features**: Page fetching, social network detection, copyright info

#### Model Training
- **Algorithm**: XGBoost (gradient boosting)
- **Training Data**: Master dataset with phishing/safe labels
- **Validation**: Cross-validation with stratified sampling
- **Performance**: 94%+ accuracy, low false positive rate

#### Explainability
- **SHAP Values**: Per-prediction feature importance
- **LIME**: Local interpretable model explanations
- **Feature Impact**: Shows which features influenced each prediction

### 2. LangGraph Agent

#### Agent Architecture (`langgraph_agent.py`)
- **State Management**: AgentState with decision, reasoning, tool results
- **Tool Use**: WHOIS lookup, VirusTotal check, RAG queries
- **Memory System**: Past analysis context for consistency
- **Decision Making**: LLM-powered with Ollama (self-hosted)

#### Available Tools
- `whois_lookup`: Domain registration information
- `virustotal_check`: Security vendor reputation
- `search_threat_intel`: General threat intelligence queries
- `search_similar_phishing`: Similar known phishing URLs
- `get_attack_techniques`: MITRE ATT&CK technique mapping
- `search_incident_writeups`: Real-world incident correlation

#### Agent Memory (`agent_memory.py`)
- **URL Analysis Storage**: Past predictions and reasoning
- **Context Retrieval**: Similar URL analyses for consistency
- **Eviction Policy**: LRU cache with configurable size
- **Similarity Matching**: URL feature-based similarity

### 3. RAG System

#### Vector Database (`threat_intel_rag.py`)
- **ChromaDB**: Persistent vector storage
- **Embeddings**: Sentence-transformers for semantic search
- **Collections**: OpenPhish, MITRE ATT&CK, incident writeups
- **Query Processing**: Semantic similarity search with top-k results

#### Threat Intelligence Sources
- **OpenPhish Feed**: Real-time phishing URL feed
- **MITRE ATT&CK**: Technique mapping (T1566.002, etc.)
- **Incident Writeups**: Real-world phishing campaign documentation
- **Dynamic Updates**: Continuous ingestion of new threat data

#### RAG Evaluation (`rag_evaluation.py`)
- **Metrics**: Faithfulness, context relevance, answer relevance
- **Framework**: Ragas for objective RAG quality measurement
- **Dataset**: 5 test cases with ground truth answers
- **Reporting**: Markdown comparison before/after RAG

### 4. API Layer

#### FastAPI Application (`main.py`)
- **Framework**: FastAPI with async support
- **Endpoints**: `/health`, `/predict/`, `/auth`, `/metrics`
- **Middleware**: CORS, rate limiting, structured logging
- **Static Files**: Dashboard serving from same application

#### Authentication (`auth.py`)
- **JWT Tokens**: Secure token-based authentication
- **API Keys**: Alternative authentication method
- **PostgreSQL**: User database for authentication
- **Guest Mode**: Unauthenticated access with rate limits

#### Rate Limiting (`rate_limited_predict.py`)
- **Redis**: Distributed rate limiting
- **SlowAPI**: Rate limiting middleware
- **Tiers**: Different limits for authenticated vs guest users
- **Headers**: X-RateLimit-Limit, X-RateLimit-Remaining

#### CORS Configuration
- **Development**: Allow all origins
- **Production**: Configurable via ALLOWED_ORIGINS environment variable
- **Credentials**: Support for authenticated requests
- **Headers**: Expose rate limit headers

### 5. Browser Extension

#### Extension Architecture
- **Manifest V3**: Chrome extension with modern permissions
- **Background Service Worker**: API communication and state management
- **Content Script**: URL monitoring and visual indicators
- **Popup UI**: Detailed analysis results with RAG citations

#### Real-Time Analysis
- **URL Monitoring**: Automatic detection of URL changes
- **Latency Budget**: 2-second timeout for user experience
- **Retry Logic**: 2 retry attempts with 500ms delay
- **Caching**: Per-tab result caching to reduce API calls

#### Graceful Degradation
- **API Unreachable**: Service unavailable indicator
- **Timeout Handling**: Latency budget enforcement
- **Error Recovery**: Degraded mode with user notification
- **Health Checks**: API health monitoring on startup

#### Security Features
- **SSRF Prevention**: Private IP blocking, loopback prevention
- **URL Validation**: Scheme validation, length limits
- **API Key Storage**: Encrypted local storage
- **No Third-Party Data**: All analysis via your backend

### 6. Monitoring & Observability

#### Prometheus Metrics (`api/metrics.py`)
- **Prediction Metrics**: Request count, latency histogram, confidence distribution
- **Class Distribution**: Safe vs phishing predictions by risk level
- **Drift Metrics**: Class distribution drift, confidence drift, feature drift
- **Agent Metrics**: Tool calls, threat intel queries
- **RAG Metrics**: Faithfulness score, context relevance score

#### Grafana Dashboard
- **14 Panels**: Comprehensive real-time monitoring
- **Refresh Rate**: 10-second auto-refresh
- **Color Coding**: Green (normal), yellow (warning), red (critical)
- **Alerting**: Threshold-based notifications

#### Drift Detection (`drift_detection.py`)
- **Evidently Integration**: Statistical distribution comparison
- **Buffer-Based Analysis**: 1000-sample buffer for efficiency
- **Feature-Level Drift**: Individual feature drift detection
- **History Tracking**: Last 100 drift checks for trend analysis

#### Logging
- **Structured Logging**: JSON-formatted logs with context
- **Log Levels**: DEBUG, INFO, WARNING, ERROR
- **Correlation IDs**: Request tracking across components
- **Performance Logging**: Latency tracking for optimization

### 7. CI/CD Pipeline

#### GitHub Actions Workflow (`.github/workflows/ci-cd.yml`)
- **Test Job**: FastAPI endpoint tests, adversarial suite, drift detection
- **Security Scan Job**: Bandit static analysis, HIGH severity checks
- **Deploy Job**: Conditional deployment on main branch
- **Coverage Reporting**: Codecov integration for test coverage

#### Test Suite
- **API Tests**: FastAPI endpoint testing with mocked services
- **Adversarial Tests**: Pattern detection validation
- **Drift Tests**: Evidently integration testing
- **Coverage**: pytest-cov for coverage reporting

## Data Flow

### Prediction Request Flow

```
1. User navigates to URL
   ↓
2. Browser extension detects URL change
   ↓
3. Extension calls API with authentication
   ↓
4. API validates request and rate limits
   ↓
5. Prediction service extracts features
   ↓
6. ML model makes prediction
   ↓
7. LangGraph agent analyzes with tools
   ↓
8. RAG system retrieves threat intelligence
   ↓
9. Results combined with SHAP explanations
   ↓
10. Response returned to extension
    ↓
11. Extension displays risk indicator
    ↓
12. User clicks for detailed RAG analysis
```

### RAG Query Flow

```
1. LangGraph agent calls RAG tool
   ↓
2. Query embedded with sentence-transformers
   ↓
3. ChromaDB performs semantic search
   ↓
4. Top-k results retrieved from collections
   ↓
5. Results formatted for LLM context
   ↓
6. LLM incorporates into reasoning
   ↓
7. Citations included in final explanation
```

### Drift Detection Flow

```
1. Each prediction adds features to buffer
   ↓
2. Buffer reaches 1000 samples
   ↓
3. Evidently compares to training data
   ↓
4. Statistical tests compute drift score
   ↓
5. Prometheus gauge updated
   ↓
6. Grafana dashboard shows drift status
   ↓
7. Alert triggered if threshold exceeded
   ↓
8. Security team responds to drift
```

## Security Architecture

### Authentication & Authorization
- **JWT Tokens**: Secure token-based authentication
- **API Keys**: Alternative for service-to-service communication
- **PostgreSQL**: Secure user credential storage
- **Rate Limiting**: Prevent abuse and DoS attacks

### Input Validation
- **URL Validation**: Scheme, length, SSRF prevention
- **Pydantic Models**: Request/response schema validation
- **SQL Injection Prevention**: Parameterized queries
- **XSS Prevention**: Content security policy

### Network Security
- **CORS Policy**: Configurable origin restrictions
- **HTTPS Required**: Production TLS enforcement
- **API Key Encryption**: Encrypted storage in extension
- **Private IP Blocking**: SSRF prevention

### Data Protection
- **No PII Storage**: No personal data collection
- **Local Processing**: All analysis on your infrastructure
- **Secure Logging**: No sensitive data in logs
- **Privacy by Design**: User can clear extension data

## Performance Optimization

### Latency Optimization
- **Extension Latency Budget**: 2-second timeout
- **Retry Logic**: Automatic retry with exponential backoff
- **Result Caching**: Per-tab caching to reduce API calls
- **Async Operations**: Non-blocking I/O throughout

### Scalability
- **Stateless API**: Horizontal scaling capability
- **Redis Rate Limiting**: Distributed rate limiting
- **ChromaDB Scaling**: Vector database horizontal scaling
- **Load Balancing**: Ready for production deployment

### Resource Management
- **Memory Management**: LRU caches with size limits
- **Connection Pooling**: Database connection reuse
- **Background Workers**: Async task processing
- **Graceful Degradation**: Fallback modes for failures

## Deployment Architecture

### Development Environment
- **Local Development**: Docker Compose for local testing
- **Hot Reload**: Auto-reload on code changes
- **Debug Mode**: Detailed logging and error messages
- **Mock Services**: External service mocking for testing

### Production Environment
- **Load Balancer**: Nginx or cloud load balancer
- **Application Servers**: Multiple FastAPI instances
- **Database**: PostgreSQL with connection pooling
- **Cache**: Redis for rate limiting and caching
- **Monitoring**: Prometheus + Grafana stack
- **Log Aggregation**: Centralized logging (ELK stack)

### Cloud Deployment Options
- **AWS**: EC2, RDS, ElastiCache, CloudWatch
- **GCP**: Compute Engine, Cloud SQL, Memorystore
- **Azure**: VMs, Azure SQL, Azure Cache
- **Container Orchestration**: Kubernetes, ECS, GKE

## Technology Stack

### Backend
- **Language**: Python 3.13
- **Framework**: FastAPI
- **ML**: XGBoost, scikit-learn
- **Explainability**: SHAP, LIME
- **Agent**: LangGraph, LangChain
- **RAG**: ChromaDB, sentence-transformers
- **Authentication**: JWT, PostgreSQL
- **Rate Limiting**: Redis, SlowAPI
- **Monitoring**: Prometheus, Grafana, Evidently

### Frontend
- **Framework**: Vanilla JavaScript (extension)
- **UI**: HTML5, CSS3
- **Dashboard**: Vanilla JS, Bootstrap
- **Icons**: SVG (custom design)

### Infrastructure
- **Database**: PostgreSQL
- **Cache**: Redis
- **Vector DB**: ChromaDB
- **Message Queue**: (Optional - RabbitMQ/Redis)
- **Monitoring**: Prometheus, Grafana
- **CI/CD**: GitHub Actions

## Configuration Management

### Environment Variables
- **API Configuration**: API keys, rate limits, CORS origins
- **Database**: PostgreSQL connection strings
- **Redis**: Redis connection configuration
- **ChromaDB**: Vector database persistence
- **Ollama**: LLM configuration
- **Monitoring**: Prometheus, Grafana settings

### Configuration Files
- **`.env`**: Local development configuration
- **`.env.example`**: Configuration template
- **`manifest.json`**: Extension configuration
- **`grafana-dashboard.json`**: Dashboard configuration

## Testing Strategy

### Unit Tests
- **API Tests**: FastAPI endpoint testing
- **Service Tests**: Individual component testing
- **ML Tests**: Model prediction validation
- **RAG Tests**: Retrieval quality validation

### Integration Tests
- **End-to-End**: Full prediction pipeline
- **Agent Tests**: LangGraph agent tool use
- **Extension Tests**: Browser extension integration
- **Drift Tests**: Evidently integration

### Adversarial Tests
- **Pattern Detection**: Known adversarial patterns
- **Robustness**: Model resilience to attacks
- **SSRF Prevention**: Server-side request forgery
- **Input Validation**: Malicious input handling

### Performance Tests
- **Latency**: Response time benchmarks
- **Throughput**: Requests per second
- **Scalability**: Load testing
- **Memory**: Resource usage monitoring

## Maintenance & Operations

### Monitoring
- **Real-time Metrics**: Prometheus metrics collection
- **Dashboard**: Grafana visualization
- **Alerting**: Threshold-based notifications
- **Log Analysis**: Structured log analysis

### Drift Management
- **Monthly Drift Reviews**: Scheduled drift analysis
- **Model Retraining**: Automated retraining pipeline
- **Feature Engineering**: Continuous feature improvement
- **Performance Tracking**: Accuracy monitoring

### Incident Response
- **Alert Triage**: Automated alert classification
- **Incident Escalation**: PagerDuty integration
- **Root Cause Analysis**: Drift reports and logs
- **Post-Incident Review**: Process improvements

### Backup & Recovery
- **Database Backups**: Regular PostgreSQL backups
- **Model Artifacts**: Version-controlled model storage
- **Configuration**: Git-based configuration management
- **Disaster Recovery**: Backup and restore procedures

## Future Enhancements

### Short-term
- **Whitelist Management**: User-configurable trusted domains
- **Custom Thresholds**: User-adjustable risk thresholds
- **History Tracking**: Analysis history for users
- **Export Reports**: PDF generation for security teams

### Medium-term
- **Continuous Learning**: Automated model retraining
- **Federated Learning**: Privacy-preserving model updates
- **Advanced Threat Intel**: Additional threat sources
- **Mobile Extension**: iOS/Android browser integration

### Long-term
- **ML Pipeline Automation**: End-to-end MLOps
- **Advanced Analytics**: User behavior analysis
- **Threat Intelligence Sharing**: Community threat sharing
- **AI-Powered Threat Hunting**: Proactive threat detection

## Conclusion

The AI Security Intelligence Platform represents a comprehensive, production-grade phishing detection system that combines state-of-the-art machine learning, agentic AI, and retrieval-augmented generation. The system provides real-time protection through browser extension integration, comprehensive monitoring with Prometheus and Grafana, and proactive drift detection with Evidently.

The architecture is designed for scalability, security, and maintainability, with clear separation of concerns and well-defined interfaces between components. The system addresses real-world challenges including CORS configuration, latency budgets, and graceful degradation, making it suitable for production deployment in enterprise environments.

The platform demonstrates how modern AI technologies can be integrated into practical security solutions, providing actionable threat intelligence with RAG-grounded explanations while maintaining the performance and reliability required for real-time user-facing applications.
