"""
CloudFuse — Anomaly Scoring (Rule-Based, SageMaker-Compatible Script)
NOTE: This is a lightweight rule-based Z-score + entropy heuristic, NOT a
trained ML model or a deployed SageMaker endpoint. It follows SageMaker's
model_fn / input_fn / predict_fn / output_fn interface so it could be
packaged into a SageMaker container later if needed.
"""

import json


def model_fn(model_dir=None):
    """Load baseline traffic parameters for the CloudFuse anomaly scorer."""
    return {
        "baseline_rpm": 14.0,
        "baseline_rpm_std": 5.0,
        "baseline_cost_per_req": 2.0,
    }


def input_fn(request_body, content_type="application/json"):
    if content_type != "application/json":
        raise ValueError(f"Unsupported content type: {content_type}")
    return json.loads(request_body)


def predict_fn(data, model):
    """
    Compute a 0-100 anomaly risk score from real-time request telemetry:
      - rpm: current requests per minute
      - repetition_pct: % of identical payload hashes in recent window (0-100)
      - ip_entropy: diversity of source IPs (0-100, higher is healthier)
      - estimated_cost: cost per request in INR
    """
    rpm = float(data.get("rpm", 10.0))
    repetition_pct = float(data.get("repetition_pct", 10.0))
    ip_entropy = float(data.get("ip_entropy", 85.0))
    cost = float(data.get("estimated_cost", 1.8))

    z_score = max(0.0, (rpm - model["baseline_rpm"]) / max(1.0, model["baseline_rpm_std"]))
    velocity_component = min(45.0, z_score * 7.0)
    repetition_component = min(30.0, max(0.0, (repetition_pct - 20.0) * 0.4))
    entropy_component = min(15.0, max(0.0, (60.0 - ip_entropy) * 0.3))
    cost_component = min(10.0, max(0.0, (cost - model["baseline_cost_per_req"]) * 2.5))

    score = int(round(min(100.0, max(5.0, velocity_component + repetition_component + entropy_component + cost_component + 8.0))))

    if score >= 78:
        verdict = "CRITICAL_ANOMALY"
    elif score >= 50:
        verdict = "ELEVATED_RISK"
    else:
        verdict = "NORMAL"

    return {
        "anomaly_score": score,
        "velocity_z_score": round(z_score, 2),
        "verdict": verdict,
    }


def output_fn(prediction, accept="application/json"):
    return json.dumps(prediction), accept
