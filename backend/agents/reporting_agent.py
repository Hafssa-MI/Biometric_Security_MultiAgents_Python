import os
from datetime import datetime
from pathlib import Path
from langchain_groq import ChatGroq
from langchain.schema import HumanMessage, SystemMessage
from backend.tools.db_tools import save_incident, update_risk_profile
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama3.2:latest",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.1
)

REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)

REPORTING_AGENT_SYSTEM_PROMPT = """You are the Reporting Agent of BiometricGuard, a documentation and logging specialist.

Your role is to generate formal, structured incident reports for flagged authentication events.

You will receive the complete pipeline state including the event details, anomaly analysis, knowledge context, and final decision.

Generate a professional incident report that includes:
1. Executive Summary
2. Event Details
3. Anomaly Analysis
4. Knowledge Base References
5. Decision and Action Taken
6. Recommendations

The report should be clear, factual, and suitable for a security operations team.
Use markdown formatting for readability.
"""

def build_report_input(state: dict) -> str:
    event = state["event"]
    decided_by = state.get("decided_by", "system")
    human_decision = state.get("human_decision", None)

    return f"""
Generate a formal incident report for this security event:

EVENT DETAILS:
- User ID: {event['user_id']}
- Timestamp: {event['timestamp']}
- Similarity Score: {event['similarity_score']}
- Attempt Number: {event['attempt_number']}
- Device ID: {event['device_id']}
- Location: {event['location']}
- Modality: {event['modality']}

ANOMALY DETECTION:
- Type: {state.get('anomaly_type', 'N/A')}
- Confidence: {state.get('anomaly_confidence', 'N/A')}
- Signals: {', '.join(state.get('anomaly_signals', [])) or 'none'}
- Analysis: {state.get('anomaly_analysis', 'N/A')}

KNOWLEDGE CONTEXT:
- Attack Definition: {state.get('rag_attack_definition', 'N/A')}
- Severity: {state.get('rag_severity', 'N/A')}
- Signal Match: {state.get('rag_signal_match', 'N/A')}
- Knowledge Summary: {state.get('rag_knowledge_summary', 'N/A')}
- MITRE Reference: {state.get('mitre_reference', 'N/A')}
- Sources Used: {', '.join(state.get('rag_sources', [])) or 'none'}

FINAL DECISION:
- Verdict: {state.get('verdict', 'N/A')}
- Risk Score: {state.get('risk_score', 0)}/10
- Action Taken: {state.get('action', 'N/A')}
- Decided By: {decided_by}
- Decision Summary: {state.get('decision_summary', 'N/A')}
- Full Explanation: {state.get('explanation', 'N/A')}

HUMAN REVIEW:
- Human Validation Required: {state.get('requires_human', False)}
- Human Decision: {human_decision if human_decision else 'Not required'}
- Operator: {decided_by if decided_by != 'system' else 'Automated'}
"""

def generate_simple_log(state: dict) -> str:
    event = state["event"]
    return (
        f"[{datetime.utcnow().isoformat()}] CLEARED | "
        f"User={event['user_id']} | "
        f"Score={event['similarity_score']} | "
        f"Device={event['device_id']} | "
        f"Location={event['location']} | "
        f"Verdict=LEGITIMATE"
    )

def save_report_to_file(report_text: str, user_id: str, event_id: int) -> str:
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"incident_{user_id}_{event_id}_{timestamp}.md"
    filepath = REPORTS_DIR / filename
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(report_text)
    print(f"[ReportingAgent] Report saved to {filepath}")
    return str(filepath)

def calculate_risk_increment(verdict: str, risk_score: float) -> float:
    if verdict == "CONFIRMED_ATTACK":
        return min(2.0, risk_score * 0.2)
    elif verdict == "SUSPICIOUS":
        return 0.5
    return 0.0

def run_reporting_agent(state: dict) -> dict:
    event = state["event"]
    event_id = event.get("event_id", 0)
    user_id = event["user_id"]
    verdict = state.get("verdict", "LEGITIMATE")
    risk_score = state.get("risk_score", 0.0)
    action = state.get("action", "LOG_AND_MONITOR")
    decided_by = state.get("decided_by", "system")

    if verdict == "LEGITIMATE":
        log_entry = generate_simple_log(state)
        print(f"[ReportingAgent] Event cleared. {log_entry}")

        update_risk_profile(user_id, risk_increment=0.0, flagged=False)

        return {
            **state,
            "report": log_entry,
            "report_path": None,
            "pipeline_complete": True
        }

    print(f"[ReportingAgent] Generating incident report for {user_id}...")

    report_input = build_report_input(state)
    messages = [
        SystemMessage(content=REPORTING_AGENT_SYSTEM_PROMPT),
        HumanMessage(content=report_input)
    ]

    response = llm.invoke(messages)
    full_report = response.content

    report_path = save_report_to_file(full_report, user_id, event_id)

    risk_increment = calculate_risk_increment(verdict, risk_score)
    flagged = verdict in ["SUSPICIOUS", "CONFIRMED_ATTACK"]
    update_risk_profile(user_id, risk_increment=risk_increment, flagged=flagged)

    rag_context_str = state.get("rag_raw_context", "")

    db_report_id = save_incident(
        event_id=event_id,
        user_id=user_id,
        anomaly_type=state.get("anomaly_type", "UNKNOWN"),
        verdict=verdict,
        risk_score=risk_score,
        action_taken=action,
        decided_by=decided_by,
        reasoning=state.get("explanation", ""),
        rag_context=rag_context_str[:2000],
        full_report=full_report[:5000]
    )

    print(f"[ReportingAgent] Incident saved to DB with ID={db_report_id}")

    return {
        **state,
        "report": full_report,
        "report_path": report_path,
        "report_id": db_report_id,
        "pipeline_complete": True
    }