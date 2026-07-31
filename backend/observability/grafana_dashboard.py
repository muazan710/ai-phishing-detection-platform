"""
Grafana Dashboard Configuration
--------------------------------
Prometheus dashboard for monitoring the phishing detection system.
"""

GRAFANA_DASHBOARD_JSON = {
    "dashboard": {
        "title": "AI Phishing Detection Platform",
        "panels": [
            {
                "title": "Prediction Requests",
                "targets": [
                    {
                        "expr": "rate(prediction_requests_total[5m])",
                        "legendFormat": "{{status}}"
                    }
                ],
                "type": "graph",
                "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0}
            },
            {
                "title": "Prediction Duration",
                "targets": [
                    {
                        "expr": "histogram_quantile(0.95, rate(prediction_duration_seconds_bucket[5m]))",
                        "legendFormat": "95th percentile"
                    },
                    {
                        "expr": "histogram_quantile(0.50, rate(prediction_duration_seconds_bucket[5m]))",
                        "legendFormat": "50th percentile"
                    }
                ],
                "type": "graph",
                "gridPos": {"h": 8, "w": 12, "x": 12, "y": 0}
            },
            {
                "title": "Model Confidence Distribution",
                "targets": [
                    {
                        "expr": "histogram_quantile(0.95, rate(model_confidence_bucket[5m]))",
                        "legendFormat": "95th percentile"
                    },
                    {
                        "expr": "rate(model_confidence_bucket[5m])",
                        "legendFormat": "{{le}}"
                    }
                ],
                "type": "graph",
                "gridPos": {"h": 8, "w": 12, "x": 0, "y": 8}
            },
            {
                "title": "Adversarial Detections",
                "targets": [
                    {
                        "expr": "rate(adversarial_detection_total[5m])",
                        "legendFormat": "{{attack_type}}"
                    }
                ],
                "type": "graph",
                "gridPos": {"h": 8, "w": 12, "x": 12, "y": 8}
            },
            {
                "title": "Rate Limit Hits",
                "targets": [
                    {
                        "expr": "rate(api_rate_limit_hits[5m])",
                        "legendFormat": "Rate limit hits per second"
                    }
                ],
                "type": "stat",
                "gridPos": {"h": 4, "w": 6, "x": 0, "y": 16}
            },
            {
                "title": "Total Predictions",
                "targets": [
                    {
                        "expr": "sum(prediction_requests_total)",
                        "legendFormat": "Total"
                    }
                ],
                "type": "stat",
                "gridPos": {"h": 4, "w": 6, "x": 6, "y": 16}
            }
        ],
        "refresh": "10s",
        "time": {
            "from": "now-1h",
            "to": "now"
        }
    }
}


def save_grafana_dashboard(output_path: str):
    """Save Grafana dashboard configuration to file."""
    import json
    
    with open(output_path, 'w') as f:
        json.dump(GRAFANA_DASHBOARD_JSON, f, indent=2)
    
    print(f"Grafana dashboard saved to: {output_path}")


if __name__ == "__main__":
    PROJECT_ROOT = Path(__file__).parent.parent.parent
    dashboard_path = PROJECT_ROOT / "config" / "grafana_dashboard.json"
    
    save_grafana_dashboard(str(dashboard_path))
