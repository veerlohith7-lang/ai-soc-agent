#!/usr/bin/env python3
"""
API Server — PRJ-10
FastAPI server exposing the SOC agent as a REST API.
This is how a real production SOC tool would be deployed.
Author: Lohith
"""

from fastapi          import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic         import BaseModel
from typing           import Optional, List
import uvicorn
import os
from datetime import datetime

from alert_ingestion    import Alert, generate_sample_alerts
from agent_nodes        import (triage_node, threat_intel_node,
                                investigation_node,
                                severity_scoring_node,
                                action_recommender_node)
from correlation_engine import build_incidents


# ── FastAPI app ───────────────────────────────────────────
app = FastAPI(
    title       = "AI SOC Agent API",
    description = (
        "Agentic AI Security Operations Center — "
        "PRJ-10 by Lohith"
    ),
    version     = "1.0.0"
)


# ── Request/Response models ───────────────────────────────
class AlertRequest(BaseModel):
    alert_id:    str
    source:      str
    severity:    str
    alert_type:  str
    description: str
    source_ip:   Optional[str] = None
    dest_ip:     Optional[str] = None
    user:        Optional[str] = None
    hostname:    Optional[str] = None
    raw_data:    Optional[dict] = {}
    use_ai:      Optional[bool] = False


class BatchAlertRequest(BaseModel):
    alerts:  List[AlertRequest]
    use_ai:  Optional[bool] = False


# ── In-memory storage ─────────────────────────────────────
processed_alerts = {}
incidents        = []


# ── Health check ──────────────────────────────────────────
@app.get("/")
def root():
    return {
        "service":   "AI SOC Agent",
        "version":   "1.0.0",
        "author":    "Lohith — PRJ-10",
        "status":    "running",
        "timestamp": datetime.now().isoformat()
    }


@app.get("/health")
def health():
    api_key_set = bool(os.environ.get("GROQ_API_KEY"))
    return {
        "status":     "healthy",
        "ai_enabled": api_key_set,
        "alerts_processed": len(processed_alerts),
        "incidents":        len(incidents)
    }


# ── Single alert analysis ─────────────────────────────────
@app.post("/analyze")
def analyze_alert(request: AlertRequest):
    """
    Analyze a single security alert.
    Runs through all 5 agent nodes.
    """
    alert = Alert(
        alert_id    = request.alert_id,
        source      = request.source,
        severity    = request.severity,
        alert_type  = request.alert_type,
        description = request.description,
        source_ip   = request.source_ip,
        dest_ip     = request.dest_ip,
        user        = request.user,
        hostname    = request.hostname,
        raw_data    = request.raw_data or {}
    )

    # Run all agent nodes
    triage      = triage_node(alert)
    intel       = threat_intel_node(alert)
    investigation = (investigation_node(
        alert, triage, intel
    ) if request.use_ai else {
        "alert_id":        alert.alert_id,
        "analysis":        "AI disabled",
        "is_true_positive":intel.get("malicious_found", False)
    })
    scoring = severity_scoring_node(
        alert, triage, intel, investigation
    )
    actions = (action_recommender_node(
        alert, investigation, scoring
    ) if request.use_ai else {
        "alert_id": alert.alert_id,
        "playbook": "Enable AI for specific playbook"
    })

    result = {
        "alert_id":      request.alert_id,
        "triage":        triage,
        "intel":         intel,
        "investigation": investigation,
        "scoring":       scoring,
        "actions":       actions,
        "processed_at":  datetime.now().isoformat()
    }

    processed_alerts[request.alert_id] = result
    return JSONResponse(content=result)


# ── Batch alert analysis ──────────────────────────────────
@app.post("/analyze/batch")
def analyze_batch(request: BatchAlertRequest):
    """Analyze multiple alerts and correlate them."""
    alert_objects = []
    results       = []

    for req in request.alerts:
        alert = Alert(
            alert_id    = req.alert_id,
            source      = req.source,
            severity    = req.severity,
            alert_type  = req.alert_type,
            description = req.description,
            source_ip   = req.source_ip,
            dest_ip     = req.dest_ip,
            user        = req.user,
            hostname    = req.hostname,
            raw_data    = req.raw_data or {}
        )
        alert_objects.append(alert)

        triage = triage_node(alert)
        intel  = threat_intel_node(alert)
        investigation = {
            "alert_id":        alert.alert_id,
            "analysis":        "Batch mode",
            "is_true_positive":intel.get("malicious_found")
        }
        scoring = severity_scoring_node(
            alert, triage, intel, investigation
        )

        results.append({
            "alert_id": req.alert_id,
            "triage":   triage,
            "scoring":  scoring
        })

    correlated = build_incidents(alert_objects)
    inc_summaries = [{
        "incident_id": i["incident_id"],
        "severity":    i["severity"],
        "alert_count": i["alert_count"],
        "alert_ids":   i["alert_ids"]
    } for i in correlated]

    return JSONResponse(content={
        "processed":  len(results),
        "results":    results,
        "incidents":  inc_summaries
    })


# ── Demo endpoint ─────────────────────────────────────────
@app.get("/demo")
def run_demo():
    """Run the agent on sample alerts."""
    alerts  = generate_sample_alerts()
    summary = []
    for a in alerts:
        triage = triage_node(a)
        intel  = threat_intel_node(a)
        summary.append({
            "alert_id":   a.alert_id,
            "type":       a.alert_type,
            "severity":   a.severity,
            "triage":     triage["action"],
            "risk_score": intel.get("risk_score", 0)
        })
    return JSONResponse(content={
        "alert_count": len(alerts),
        "summary":     summary
    })


# ── Get results ───────────────────────────────────────────
@app.get("/alerts")
def list_alerts():
    """List all processed alerts."""
    return JSONResponse(content={
        "count":  len(processed_alerts),
        "alerts": list(processed_alerts.keys())
    })


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str):
    """Get analysis results for a specific alert."""
    if alert_id not in processed_alerts:
        raise HTTPException(
            status_code=404,
            detail=f"Alert {alert_id} not found"
        )
    return JSONResponse(
        content=processed_alerts[alert_id]
    )


if __name__ == "__main__":
    print("\n" + "=" * 55)
    print("  AI SOC Agent API Server — PRJ-10")
    print("  Author: Lohith | GMU Cybersecurity")
    print("=" * 55)
    print("\n  Starting server at http://127.0.0.1:8000")
    print("  API docs at  http://127.0.0.1:8000/docs")
    print("  Press Ctrl+C to stop\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)
