from backend.database import (
    get_user_history,
    get_or_create_user_profile,
    update_user_profile,
    insert_incident_report,
    update_event_verdict,
    get_recent_incidents
)
import json
from datetime import datetime

def fetch_user_history(user_id: str, limit: int = 10) -> dict:
    history = get_user_history(user_id, limit=limit)
    profile = get_or_create_user_profile(user_id)

    if history:
        scores = [h["similarity_score"] for h in history]
        devices = list(set([h["device_id"] for h in history]))
        locations = list(set([h["location"] for h in history]))

        return {
            "user_id": user_id,
            "profile": profile,
            "recent_attempts": history,
            "stats": {
                "avg_score": round(sum(scores) / len(scores), 4),
                "min_score": min(scores),
                "max_score": max(scores),
                "known_devices": devices,
                "known_locations": locations,
                "total_attempts": len(history)
            }
        }

    return {
        "user_id": user_id,
        "profile": profile,
        "recent_attempts": [],
        "stats": {
            "avg_score": None,
            "min_score": None,
            "max_score": None,
            "known_devices": [],
            "known_locations": [],
            "total_attempts": 0
        }
    }

def save_incident(
    event_id: int,
    user_id: str,
    anomaly_type: str,
    verdict: str,
    risk_score: float,
    action_taken: str,
    decided_by: str,
    reasoning: str,
    rag_context: str,
    full_report: str
) -> int:
    report = {
        "event_id": event_id,
        "user_id": user_id,
        "anomaly_type": anomaly_type,
        "verdict": verdict,
        "risk_score": risk_score,
        "action_taken": action_taken,
        "decided_by": decided_by,
        "reasoning": reasoning,
        "rag_context": rag_context,
        "full_report": full_report
    }
    report_id = insert_incident_report(report)
    update_event_verdict(event_id, verdict, risk_score)
    return report_id

def update_risk_profile(user_id: str, risk_increment: float, flagged: bool = False):
    profile = get_or_create_user_profile(user_id)
    new_risk = min(10.0, round(profile["risk_score"] + risk_increment, 2))
    updates = {
        "risk_score": new_risk,
        "total_attempts": profile["total_attempts"] + 1,
        "last_seen": datetime.utcnow().isoformat()
    }
    if flagged:
        updates["flagged_attempts"] = profile["flagged_attempts"] + 1
    update_user_profile(user_id, updates)

def query_past_incidents(limit: int = 10) -> list:
    return get_recent_incidents(limit=limit)

def format_history_summary(history_data: dict) -> str:
    stats = history_data["stats"]
    profile = history_data["profile"]

    if stats["total_attempts"] == 0:
        return f"User {history_data['user_id']} has no previous authentication history in the system."

    lines = [
        f"User ID: {history_data['user_id']}",
        f"Risk Score: {profile['risk_score']}",
        f"Total past attempts: {stats['total_attempts']}",
        f"Flagged attempts: {profile['flagged_attempts']}",
        f"Average similarity score: {stats['avg_score']}",
        f"Score range: {stats['min_score']} - {stats['max_score']}",
        f"Known devices: {', '.join(stats['known_devices']) if stats['known_devices'] else 'none'}",
        f"Known locations: {', '.join(stats['known_locations']) if stats['known_locations'] else 'none'}"
    ]
    return "\n".join(lines)