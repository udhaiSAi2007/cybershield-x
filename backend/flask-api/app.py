"""Small, provider-neutral explainability service for CyberShield X.

It consumes already-authorized, normalized context from the Node API. It never
accepts credentials, executes actions, or contacts a target from the context.
"""
from datetime import datetime, timezone
import os
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins=os.getenv("FRONTEND_ORIGIN", "http://localhost:5173"))


def answer_for(context: dict) -> str:
    event = context.get("event") or {}
    dashboard = context.get("dashboard") or {}
    if event:
        evidence_count = len(event.get("evidence") or [])
        return (
            f"This {event.get('source_module', 'security')} finding is "
            f"{str(event.get('severity', 'info')).upper()} with a risk score of "
            f"{event.get('risk_score', 0)}/100 and "
            f"{round(float(event.get('confidence', 0)) * 100)}% confidence. "
            f"The score is supported by {evidence_count} evidence item(s). "
            f"{event.get('explanation', '')} Recommended next step: "
            f"{event.get('recommended_action', 'review the evidence and confirm authorization')}"
        )
    return (
        f"The workspace currently has {dashboard.get('openIncidents', 0)} open incident(s) "
        f"and {len(dashboard.get('recentEvents') or [])} recent normalized event(s). "
        "Select an alert or run an authorized scan for a more specific explanation."
    )


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "cybershield-flask-ai", "timestamp": datetime.now(timezone.utc).isoformat()})


@app.post("/analyze")
def analyze():
    context = request.get_json(silent=True) or {}
    return jsonify({"answer": answer_for(context), "provider": "flask-rule-engine"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("FLASK_PORT", "5001")), debug=False)
