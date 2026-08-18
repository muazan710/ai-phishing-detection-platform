# Monitoring Setup with Prometheus and Grafana

This directory contains the configuration for running Prometheus and Grafana to monitor the AI Phishing Detection Platform.

## Prerequisites

- Docker and Docker Compose installed
- Backend API running on port 8000

## Quick Start

1. Start the monitoring stack:
```bash
docker-compose up -d
```

2. Access the services:
- **Grafana Dashboard**: http://localhost:3000
  - Username: `admin`
  - Password: `admin`
- **Prometheus**: http://localhost:9090

## Configuration Files

- `docker-compose.yml` - Docker Compose configuration for Prometheus and Grafana
- `prometheus.yml` - Prometheus scrape configuration
- `provisioning/datasources/datasource.yml` - Grafana datasource configuration
- `provisioning/dashboards/dashboard.yml` - Grafana dashboard provisioning
- `grafana-dashboard.json` - Pre-configured Grafana dashboard

## Dashboard Panels

The Grafana dashboard includes the following panels:

1. **Prediction Latency** - Average, 95th, and 99th percentile latency
2. **Prediction Request Rate** - Requests per second by status
3. **Class Distribution Over Time** - Safe vs phishing predictions
4. **Phishing Predictions by Risk Level** - Risk level breakdown
5. **Confidence Score Distribution** - Average and percentiles
6. **Class Distribution Drift** - Drift gauge
7. **Confidence Distribution Drift** - Drift gauge
8. **Agent Tool Calls** - Tool usage rate
9. **Threat Intelligence Queries** - Query rate by source
10. **RAG Faithfulness Score** - RAG quality metric
11. **RAG Context Relevance Score** - RAG relevance metric
12. **Adversarial Pattern Detection** - Attack detection rate
13. **Active Users** - Active user count
14. **Rate Limit Hits** - Rate limit violations

## Metrics Available

The backend exposes the following Prometheus metrics at `/metrics/`:

- `prediction_requests_total` - Total prediction requests
- `prediction_duration_seconds` - Request duration histogram
- `model_confidence` - Model confidence scores
- `class_predictions_total` - Predictions by class
- `class_predictions_phishing` - Phishing predictions by risk level
- `agent_tool_calls_total` - Agent tool calls by tool name
- `threat_intel_queries_total` - Threat intel queries by source
- `rag_faithfulness_score` - RAG faithfulness score
- `rag_context_relevance_score` - RAG context relevance score
- `class_distribution_drift` - Class distribution drift score
- `confidence_distribution_drift` - Confidence distribution drift score
- `feature_drift_score` - Feature drift score
- `active_users_total` - Active users count
- `api_rate_limit_hits` - Rate limit hits
- `adversarial_detection_total` - Adversarial pattern detections

## Stopping the Services

```bash
docker-compose down
```

To remove volumes as well:
```bash
docker-compose down -v
```

## Troubleshooting

### Prometheus not scraping metrics

Check that:
1. Backend API is running on port 8000
2. Prometheus can reach `host.docker.internal:8000`
3. Metrics endpoint is accessible: `curl http://localhost:8000/metrics/`

### Grafana dashboard not loading

Check that:
1. Prometheus datasource is configured correctly
2. Dashboard JSON is valid
3. Check Grafana logs: `docker-compose logs grafana`

### Metrics not appearing

1. Make some prediction requests to generate metrics
2. Check Prometheus targets: http://localhost:9090/targets
3. Verify metrics are being exposed: `curl http://localhost:8000/metrics/`
