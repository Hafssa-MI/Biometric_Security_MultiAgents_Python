import os
from langchain_groq import ChatGroq
from langchain.schema import HumanMessage, SystemMessage
from backend.tools.db_tools import fetch_user_history, format_history_summary
from dotenv import load_dotenv

load_dotenv()

llm = ChatGroq(
    model="llama3.2:latest",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.1
)

SUPERVISOR_SYSTEM_PROMPT = """You are the Supervisor Agent of BiometricGuard, a biometric authentication security system.

Your role is to perform a first-pass assessment of incoming authentication events and decide whether they need deeper investigation.

You will receive:
- A biometric authentication event (user_id, timestamp, similarity_score, attempt_number, device_id, location, modality)
- The user's historical authentication profile

Your job:
1. Compare the current event against the user's history
2. Check for obvious anomalies: unusual score, unknown device, unknown location, unusual time, high attempt count
3. Make a routing decision: CLEAR or INVESTIGATE

Respond in this exact format:
ASSESSMENT: <one paragraph summary of what you observed>
ROUTING: <CLEAR or INVESTIGATE>
REASON: <one sentence explaining your routing decision>
"""

def run_supervisor(state: dict) -> dict:
    event = state["event"]
    user_id = event["user_id"]

    history_data = fetch_user_history(user_id, limit=10)
    history_summary = format_history_summary(history_data)

    event_str = f"""
Current Authentication Event:
- User ID: {event['user_id']}
- Timestamp: {event['timestamp']}
- Similarity Score: {event['similarity_score']}
- Attempt Number: {event['attempt_number']}
- Device ID: {event['device_id']}
- Location: {event['location']}
- Modality: {event['modality']}

User Historical Profile:
{history_summary}
"""

    messages = [
        SystemMessage(content=SUPERVISOR_SYSTEM_PROMPT),
        HumanMessage(content=event_str)
    ]

    response = llm.invoke(messages)
    content = response.content

    routing = "INVESTIGATE"
    assessment = ""
    reason = ""

    for line in content.split("\n"):
        if line.startswith("ROUTING:"):
            routing_value = line.replace("ROUTING:", "").strip()
            if "CLEAR" in routing_value.upper():
                routing = "CLEAR"
            else:
                routing = "INVESTIGATE"
        elif line.startswith("ASSESSMENT:"):
            assessment = line.replace("ASSESSMENT:", "").strip()
        elif line.startswith("REASON:"):
            reason = line.replace("REASON:", "").strip()

    print(f"[Supervisor] User={user_id} | Routing={routing} | Reason={reason}")

    return {
        **state,
        "user_history": history_data,
        "supervisor_assessment": assessment,
        "supervisor_reason": reason,
        "routing": routing
    }