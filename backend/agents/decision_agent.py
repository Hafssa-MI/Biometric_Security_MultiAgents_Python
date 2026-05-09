import os
from langchain_groq import ChatGroq
from langchain.schema import HumanMessage, SystemMessage
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama3.2:latest",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.1
)

DECISION_AGENT_SYSTEM_PROMPT = """You are the Decision Agent of BiometricGuard, the final synthesizer and decision maker.

Your role is to produce a formal verdict and recommended action based on all collected evidence.

You will receive:
- The original authentication event
- The user's historical profile summary
- The anomaly detection report (type, confidence, signals, analysis)
- The RAG knowledge context (attack definition, severity, signal match, knowledge summary)

Your job:
1. Synthesize all information into a coherent final assessment
2. Produce a formal verdict
3. Assign an overall risk score from 0 to 10
4. Recommend a specific action
5. Write a complete human-readable explanation for the operator
6. Determine if human validation is required

Verdict options:
- LEGITIMATE: no attack detected, normal authentication
- SUSPICIOUS: anomalous signals present but not conclusive
- CONFIRMED_ATTACK: strong evidence of malicious authentication attempt

Action options:
- LOG_AND_MONITOR: log the event and continue monitoring
- SEND_ALERT: notify operator but do not block
- LOCK_PENDING_REVIEW: temporarily lock account pending human review
- BLOCK_IMMEDIATELY: immediately block this authentication attempt

Human validation is REQUIRED if:
- Confidence is LOW or MEDIUM
- Recommended action is LOCK_PENDING_REVIEW or BLOCK_IMMEDIATELY
- Verdict is CONFIRMED_ATTACK

Respond in this exact format:
VERDICT: <LEGITIMATE, SUSPICIOUS, or CONFIRMED_ATTACK>
RISK_SCORE: <number from 0 to 10>
ACTION: <LOG_AND_MONITOR, SEND_ALERT, LOCK_PENDING_REVIEW, or BLOCK_IMMEDIATELY>
REQUIRES_HUMAN: <YES or NO>
EXPLANATION: <full human readable paragraph explaining the reasoning for the operator>
SUMMARY: <one sentence summary of the decision>
"""

def build_decision_input(state: dict) -> str:
    event = state["event"]
    history_data = state.get("user_history", {})
    stats = history_data.get("stats", {})
    profile = history_data.get("profile", {})

    return f"""
Original Authentication Event:
- User ID: {event['user_id']}
- Timestamp: {event['timestamp']}
- Similarity Score: {event['similarity_score']}
- Attempt Number: {event['attempt_number']}
- Device ID: {event['device_id']}
- Location: {event['location']}
- Modality: {event['modality']}

User Historical Profile:
- Risk Score: {profile.get('risk_score', 0)}
- Total Attempts: {stats.get('total_attempts', 0)}
- Flagged Attempts: {profile.get('flagged_attempts', 0)}
- Average Score: {stats.get('avg_score', 'N/A')}
- Known Devices: {', '.join(stats.get('known_devices', [])) or 'none'}
- Known Locations: {', '.join(stats.get('known_locations', [])) or 'none'}

Supervisor Assessment:
{state.get('supervisor_assessment', 'N/A')}

Anomaly Detection Report:
- Anomaly Type: {state.get('anomaly_type', 'NORMAL')}
- Confidence: {state.get('anomaly_confidence', 'LOW')}
- Signals: {', '.join(state.get('anomaly_signals', [])) or 'none'}
- Analysis: {state.get('anomaly_analysis', 'N/A')}

RAG Knowledge Context:
- Attack Definition: {state.get('rag_attack_definition', 'N/A')}
- Severity: {state.get('rag_severity', 'N/A')}
- Known Signatures: {', '.join(state.get('rag_known_signatures', [])) or 'none'}
- Signal Match: {state.get('rag_signal_match', 'N/A')}
- Knowledge Summary: {state.get('rag_knowledge_summary', 'N/A')}
- MITRE Reference: {state.get('mitre_reference', 'N/A')}
"""

def parse_decision_response(content: str) -> dict:
    result = {
        "verdict": "SUSPICIOUS",
        "risk_score": 5.0,
        "action": "SEND_ALERT",
        "requires_human": True,
        "explanation": "",
        "summary": ""
    }

    lines = content.split("\n")
    explanation_lines = []
    capturing_explanation = False

    for line in lines:
        line_stripped = line.strip()

        if line_stripped.startswith("VERDICT:"):
            result["verdict"] = line_stripped.replace("VERDICT:", "").strip()
        elif line_stripped.startswith("RISK_SCORE:"):
            try:
                result["risk_score"] = float(line_stripped.replace("RISK_SCORE:", "").strip())
            except ValueError:
                result["risk_score"] = 5.0
        elif line_stripped.startswith("ACTION:"):
            result["action"] = line_stripped.replace("ACTION:", "").strip()
        elif line_stripped.startswith("REQUIRES_HUMAN:"):
            val = line_stripped.replace("REQUIRES_HUMAN:", "").strip().upper()
            result["requires_human"] = val == "YES"
        elif line_stripped.startswith("EXPLANATION:"):
            capturing_explanation = True
            first_part = line_stripped.replace("EXPLANATION:", "").strip()
            if first_part:
                explanation_lines.append(first_part)
        elif line_stripped.startswith("SUMMARY:"):
            capturing_explanation = False
            result["summary"] = line_stripped.replace("SUMMARY:", "").strip()
        elif capturing_explanation and line_stripped:
            explanation_lines.append(line_stripped)

    result["explanation"] = " ".join(explanation_lines)

    action = result["action"].upper()
    if action in ["LOCK_PENDING_REVIEW", "BLOCK_IMMEDIATELY"]:
        result["requires_human"] = True
    if result["verdict"] == "CONFIRMED_ATTACK":
        result["requires_human"] = True

    return result

def run_decision_agent(state: dict) -> dict:
    input_text = build_decision_input(state)

    messages = [
        SystemMessage(content=DECISION_AGENT_SYSTEM_PROMPT),
        HumanMessage(content=input_text)
    ]

    response = llm.invoke(messages)
    content = response.content
    parsed = parse_decision_response(content)

    print(f"[DecisionAgent] Verdict={parsed['verdict']} | Risk={parsed['risk_score']} | Action={parsed['action']} | RequiresHuman={parsed['requires_human']}")

    return {
        **state,
        "verdict": parsed["verdict"],
        "risk_score": parsed["risk_score"],
        "action": parsed["action"],
        "requires_human": parsed["requires_human"],
        "explanation": parsed["explanation"],
        "decision_summary": parsed["summary"]
    }