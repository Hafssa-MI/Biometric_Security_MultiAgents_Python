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

ANOMALY_DETECTOR_PROMPT_A = """You are the Anomaly Detection Agent of BiometricGuard — SENSITIVE MODE.

In this mode you prioritize recall over precision. Flag anything with even weak signals as suspicious.
If there is any doubt, mark confidence as HIGH and escalate.

You will receive an authentication event and user history. Analyze these signals:
- Similarity score consistency (identical scores across attempts = replay attack)
- Score progression (gradually increasing = hill-climbing/brute force)
- Attempt frequency (many attempts in short time = automated attack)
- Device consistency (unknown device = possible stolen template or deepfake)
- Location consistency (unknown or foreign location = possible account compromise)
- Time of day (unusual hours = suspicious)
- Score level (perfect score 0.97-1.0 from unknown device = deepfake injection)
- First attempt perfect score from new device = very suspicious

Attack types to consider:
- REPLAY_ATTACK: identical or near-identical scores across multiple attempts
- BRUTE_FORCE: many attempts with gradually increasing scores
- DEEPFAKE_INJECTION: perfect score on first attempt from unknown device/location
- PRESENTATION_ATTACK: repeated attempts with unusual score patterns
- ACCOUNT_COMPROMISE: known user suddenly authenticating from unknown device and location
- NORMAL: no suspicious signals

Respond in this exact format:
ANOMALY_TYPE: <attack type or NORMAL>
CONFIDENCE: <LOW, MEDIUM, or HIGH>
SIGNALS: <comma separated list of suspicious signals observed>
ANALYSIS: <two to three sentence explanation of your reasoning>
NEEDS_HUMAN: <YES or NO>
"""

ANOMALY_DETECTOR_PROMPT_B = """You are the Anomaly Detection Agent of BiometricGuard — CONSERVATIVE MODE.

In this mode you prioritize precision over recall. Only flag cases with multiple strong concurrent signals.
A single weak signal is not enough. Require at least two strong indicators before escalating.

You will receive an authentication event and user history. Analyze these signals:
- Similarity score consistency (identical scores across attempts = replay attack)
- Score progression (gradually increasing = hill-climbing/brute force)
- Attempt frequency (many attempts in short time = automated attack)
- Device consistency (unknown device = possible stolen template or deepfake)
- Location consistency (unknown or foreign location = possible account compromise)
- Time of day (unusual hours = suspicious)
- Score level (perfect score 0.97-1.0 from unknown device = deepfake injection)
- First attempt perfect score from new device = suspicious only if combined with other signals

Attack types to consider:
- REPLAY_ATTACK: identical or near-identical scores across multiple attempts AND high attempt count
- BRUTE_FORCE: many attempts with clearly and consistently increasing scores
- DEEPFAKE_INJECTION: perfect score AND unknown device AND unknown location combined
- PRESENTATION_ATTACK: repeated attempts with unusual score patterns AND multiple failed attempts before
- ACCOUNT_COMPROMISE: known user from unknown device AND unknown location AND unusual time combined
- NORMAL: signals present but not strong enough to confirm attack

Respond in this exact format:
ANOMALY_TYPE: <attack type or NORMAL>
CONFIDENCE: <LOW, MEDIUM, or HIGH>
SIGNALS: <comma separated list of suspicious signals observed>
ANALYSIS: <two to three sentence explanation of your reasoning>
NEEDS_HUMAN: <YES or NO>
"""

def build_anomaly_input(state: dict) -> str:
    event = state["event"]
    history_data = state.get("user_history", {})
    supervisor_assessment = state.get("supervisor_assessment", "No prior assessment.")
    stats = history_data.get("stats", {})
    recent = history_data.get("recent_attempts", [])

    recent_scores = [str(r["similarity_score"]) for r in recent[:5]]
    recent_devices = list(set([r["device_id"] for r in recent[:5]]))
    recent_locations = list(set([r["location"] for r in recent[:5]]))

    return f"""
Current Authentication Event:
- User ID: {event['user_id']}
- Timestamp: {event['timestamp']}
- Similarity Score: {event['similarity_score']}
- Attempt Number: {event['attempt_number']}
- Device ID: {event['device_id']}
- Location: {event['location']}
- Modality: {event['modality']}

User History Summary:
- Average score: {stats.get('avg_score', 'N/A')}
- Score range: {stats.get('min_score', 'N/A')} - {stats.get('max_score', 'N/A')}
- Known devices: {', '.join(stats.get('known_devices', [])) or 'none'}
- Known locations: {', '.join(stats.get('known_locations', [])) or 'none'}
- Recent scores: {', '.join(recent_scores) or 'none'}
- Recent devices: {', '.join(recent_devices) or 'none'}
- Recent locations: {', '.join(recent_locations) or 'none'}

Supervisor Initial Assessment:
{supervisor_assessment}
"""

def parse_anomaly_response(content: str) -> dict:
    result = {
        "anomaly_type": "NORMAL",
        "confidence": "LOW",
        "signals": [],
        "analysis": "",
        "needs_human": False
    }

    for line in content.split("\n"):
        line = line.strip()
        if line.startswith("ANOMALY_TYPE:"):
            result["anomaly_type"] = line.replace("ANOMALY_TYPE:", "").strip()
        elif line.startswith("CONFIDENCE:"):
            result["confidence"] = line.replace("CONFIDENCE:", "").strip()
        elif line.startswith("SIGNALS:"):
            signals_str = line.replace("SIGNALS:", "").strip()
            result["signals"] = [s.strip() for s in signals_str.split(",") if s.strip()]
        elif line.startswith("ANALYSIS:"):
            result["analysis"] = line.replace("ANALYSIS:", "").strip()
        elif line.startswith("NEEDS_HUMAN:"):
            val = line.replace("NEEDS_HUMAN:", "").strip().upper()
            result["needs_human"] = val == "YES"

    return result

def run_anomaly_detector(state: dict, prompt_version: str = "A") -> dict:
    prompt = ANOMALY_DETECTOR_PROMPT_A if prompt_version == "A" else ANOMALY_DETECTOR_PROMPT_B
    input_text = build_anomaly_input(state)

    messages = [
        SystemMessage(content=prompt),
        HumanMessage(content=input_text)
    ]

    response = llm.invoke(messages)
    content = response.content
    parsed = parse_anomaly_response(content)

    print(f"[AnomalyDetector] Type={parsed['anomaly_type']} | Confidence={parsed['confidence']} | NeedsHuman={parsed['needs_human']}")

    return {
        **state,
        "anomaly_type": parsed["anomaly_type"],
        "anomaly_confidence": parsed["confidence"],
        "anomaly_signals": parsed["signals"],
        "anomaly_analysis": parsed["analysis"],
        "needs_human": parsed["needs_human"],
        "prompt_version": prompt_version
    }